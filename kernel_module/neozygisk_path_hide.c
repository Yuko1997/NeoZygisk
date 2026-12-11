// SPDX-License-Identifier: GPL-2.0
/*
 * NeoZygisk path-hide LKM.
 *
 * Hide one target directory (and traversal into its subpaths) from ordinary
 * application UIDs without modifying kernel text or SELinux policy:
 *
 *   1. vfs_getattr() kretprobe: hides stat/lstat/statx/fstatat on the target
 *      inode (and its direct children), rewriting 0, -EACCES, and -EPERM to
 *      -ENOENT so SELinux denials cannot leak existence.
 *   2. inode_permission() kretprobe: hides access/faccessat/chdir/openat and
 *      blocks path traversal into /target/<subpath> with -ENOENT.
 *
 * Control interface:
 *   /proc/soc_info/chip_id
 *
 * Commands accepted by write():
 *   on | enable=1
 *   off | enable=0
 *   refresh
 *   min_uid=<uid>
 */

#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/proc_fs.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/stat.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/workqueue.h>

#include "neozygisk_kernel.h"

#define NZ_HIDE_DEFAULT_MIN_UID 10000u
#define NZ_HIDE_MAXACTIVE 128
#define NZ_HIDE_RETRIES 60
#define NZ_HIDE_RETRY_INTERVAL HZ
#define NZ_HIDE_PATH_LEN 256

/*
 * kern_path() is exported in the VFS-internal namespace on this kernel.
 * The probes reach vfs_getattr() and inode_permission() through kretprobes,
 * avoiding direct text patching or CFI hazards.
 */
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);

static char nz_target_path[NZ_HIDE_PATH_LEN] = "/data/system/neozygisk";
module_param_string(target_path, nz_target_path, sizeof(nz_target_path), 0400);
MODULE_PARM_DESC(target_path,
                 "Absolute path to hide from application VFS calls");

bool nz_path_hide_enabled;
module_param_named(path_hide, nz_path_hide_enabled, bool, 0600);
MODULE_PARM_DESC(path_hide, "Hide the target by default (default: false)");

static unsigned int nz_hide_min_uid = NZ_HIDE_DEFAULT_MIN_UID;
module_param_named(min_uid, nz_hide_min_uid, uint, 0600);
MODULE_PARM_DESC(min_uid,
                 "Minimum UID hidden from target_path (default: 10000)");

static struct path __rcu *nz_target;
static DEFINE_MUTEX(nz_target_lock);
static DEFINE_MUTEX(nz_refresh_lock);
static struct delayed_work nz_resolve_work;
static unsigned int nz_resolve_retries;
static atomic_t nz_auto_refresh_queued = ATOMIC_INIT(0);

static struct proc_dir_entry *nz_proc;
static bool nz_path_hide_active;
static bool nz_perm_probe_active;
static atomic64_t nz_hidden = ATOMIC64_INIT(0);
static atomic64_t nz_perm_hidden = ATOMIC64_INIT(0);
static atomic64_t nz_allowed = ATOMIC64_INIT(0);
static atomic64_t nz_errors = ATOMIC64_INIT(0);
static atomic64_t nz_refresh_failures = ATOMIC64_INIT(0);
static atomic_t nz_last_errno = ATOMIC_INIT(0);

struct nz_hide_instance {
    bool hide;
};

static bool nz_uid_hidden(uid_t uid) {
    return uid >= READ_ONCE(nz_hide_min_uid);
}

static struct path *nz_target_get(void) { return rcu_dereference(nz_target); }

static void nz_maybe_schedule_auto_refresh(const struct path *target) {
    if (!target || !target->dentry) return;
    if (!d_unhashed(target->dentry)) return;
    if (atomic_cmpxchg(&nz_auto_refresh_queued, 0, 1) == 0)
        schedule_delayed_work(&nz_resolve_work, NZ_HIDE_RETRY_INTERVAL);
}

static int nz_resolve_target(void) {
    struct path *new_target;
    struct path *old_target;
    int ret;

    new_target = kzalloc(sizeof(*new_target), GFP_KERNEL);
    if (!new_target) return -ENOMEM;

    ret = kern_path(nz_target_path, LOOKUP_FOLLOW, new_target);
    if (ret) {
        kfree(new_target);
        atomic64_inc(&nz_refresh_failures);
        atomic_set(&nz_last_errno, -ret);
        return ret;
    }

    if (!new_target->dentry || !d_inode(new_target->dentry)) {
        path_put(new_target);
        kfree(new_target);
        atomic64_inc(&nz_refresh_failures);
        atomic_set(&nz_last_errno, ENOENT);
        return -ENOENT;
    }

    mutex_lock(&nz_target_lock);
    old_target =
        rcu_dereference_protected(nz_target, lockdep_is_held(&nz_target_lock));
    rcu_assign_pointer(nz_target, new_target);
    mutex_unlock(&nz_target_lock);

    /*
     * Probes only read through RCU. Wait for existing readers before
     * dropping the old path reference.
     */
    synchronize_rcu();
    if (old_target) {
        path_put(old_target);
        kfree(old_target);
    }

    atomic_set(&nz_last_errno, 0);
    nz_pr_info("neozygisk_path_hide: hiding %s ino=%lu\n", nz_target_path,
               d_inode(new_target->dentry)->i_ino);
    return 0;
}

static void nz_resolve_work_fn(struct work_struct *work) {
    int ret;

    (void) work;

    mutex_lock(&nz_refresh_lock);
    atomic_set(&nz_auto_refresh_queued, 0);

    ret = nz_resolve_target();
    if (!ret) {
        nz_resolve_retries = 0;
        mutex_unlock(&nz_refresh_lock);
        return;
    }

    if (++nz_resolve_retries >= NZ_HIDE_RETRIES) {
        nz_pr_warn("neozygisk_path_hide: giving up on %s after %u retries: %d\n",
                   nz_target_path, nz_resolve_retries, ret);
        nz_resolve_retries = 0;
        mutex_unlock(&nz_refresh_lock);
        return;
    }

    schedule_delayed_work(&nz_resolve_work, NZ_HIDE_RETRY_INTERVAL);
    mutex_unlock(&nz_refresh_lock);
}

static bool nz_should_rewrite_errno(int ret) {
    return ret == 0 || ret == -EACCES || ret == -EPERM;
}

static int nz_stat_entry(struct kretprobe_instance *ri, struct pt_regs *regs) {
    const struct path *path = (const struct path *) regs->regs[0];
    struct nz_hide_instance *instance = (struct nz_hide_instance *) ri->data;
    struct path *target;
    struct dentry *dentry;
    struct dentry *parent;
    struct inode *inode;
    struct inode *target_inode;
    bool matched = false;
    uid_t uid;

    instance->hide = false;

    if (!READ_ONCE(nz_path_hide_enabled)) return 1;
    if (!path || !path->dentry) return 1;

    dentry = path->dentry;
    inode = d_inode(dentry);
    if (!inode) return 1;

    rcu_read_lock();
    target = nz_target_get();
    if (!target || !target->dentry) {
        rcu_read_unlock();
        return 1;
    }
    target_inode = d_inode(target->dentry);
    if (target_inode == inode) {
        matched = true;
    } else {
        parent = READ_ONCE(dentry->d_parent);
        if (parent && parent != dentry && d_inode(parent) == target_inode)
            matched = true;
    }
    if (d_unhashed(target->dentry)) nz_maybe_schedule_auto_refresh(target);
    rcu_read_unlock();

    if (!matched) return 1;

    uid = from_kuid_munged(&init_user_ns, current_fsuid());
    if (!nz_uid_hidden(uid)) {
        atomic64_inc(&nz_allowed);
        return 1;
    }

    instance->hide = true;
    return 0;
}

static int nz_stat_return(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct nz_hide_instance *instance = (struct nz_hide_instance *) ri->data;
    int ret;

    if (!instance->hide) return 0;

    /* vfs_getattr() returns 32-bit int; narrow to sign-extend w0 on arm64. */
    ret = (int) regs_return_value(regs);
    if (!nz_should_rewrite_errno(ret)) {
        atomic64_inc(&nz_errors);
        atomic_set(&nz_last_errno, ret < 0 ? -ret : ret);
        return 0;
    }

    regs_set_return_value(regs, (unsigned long) -ENOENT);
    atomic64_inc(&nz_hidden);
    return 0;
}

static int nz_perm_entry(struct kretprobe_instance *ri, struct pt_regs *regs) {
    const struct inode *inode = (const struct inode *) regs->regs[1];
    struct nz_hide_instance *instance = (struct nz_hide_instance *) ri->data;
    struct path *target;
    bool matched;
    uid_t uid;

    instance->hide = false;

    if (!READ_ONCE(nz_path_hide_enabled)) return 1;
    if (!inode) return 1;

    rcu_read_lock();
    target = nz_target_get();
    matched = target && target->dentry && d_inode(target->dentry) == inode;
    if (target && d_unhashed(target->dentry))
        nz_maybe_schedule_auto_refresh(target);
    rcu_read_unlock();

    if (!matched) return 1;

    uid = from_kuid_munged(&init_user_ns, current_fsuid());
    if (!nz_uid_hidden(uid)) {
        atomic64_inc(&nz_allowed);
        return 1;
    }

    instance->hide = true;
    return 0;
}

static int nz_perm_return(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct nz_hide_instance *instance = (struct nz_hide_instance *) ri->data;
    int ret;

    if (!instance->hide) return 0;

    /* inode_permission() returns 32-bit int; narrow to sign-extend w0 on arm64. */
    ret = (int) regs_return_value(regs);
    if (!nz_should_rewrite_errno(ret)) {
        atomic64_inc(&nz_errors);
        atomic_set(&nz_last_errno, ret < 0 ? -ret : ret);
        return 0;
    }

    regs_set_return_value(regs, (unsigned long) -ENOENT);
    atomic64_inc(&nz_perm_hidden);
    return 0;
}

static struct kretprobe nz_stat_probe = {
    .entry_handler = nz_stat_entry,
    .handler = nz_stat_return,
    .data_size = sizeof(struct nz_hide_instance),
    .maxactive = NZ_HIDE_MAXACTIVE,
    .kp.symbol_name = "vfs_getattr",
};

static struct kretprobe nz_perm_probe = {
    .entry_handler = nz_perm_entry,
    .handler = nz_perm_return,
    .data_size = sizeof(struct nz_hide_instance),
    .maxactive = NZ_HIDE_MAXACTIVE,
    .kp.symbol_name = "inode_permission",
};

static int nz_proc_show(struct seq_file *m, void *v) {
    struct path *target;
    bool resolved;

    (void) v;

    rcu_read_lock();
    target = nz_target_get();
    resolved = target != NULL && target->dentry != NULL &&
               !d_unhashed(target->dentry);
    rcu_read_unlock();

    seq_printf(m, "state=%s\n", resolved ? "resolved" : "waiting");
    seq_printf(m, "enabled=%u\n", READ_ONCE(nz_path_hide_enabled) ? 1 : 0);
    seq_printf(m, "path=%s\n", nz_target_path);
    seq_printf(m, "resolved=%u\n", resolved ? 1 : 0);
    seq_printf(m, "perm_active=%u\n", nz_perm_probe_active ? 1 : 0);
    seq_printf(m, "hidden=%llu\n", atomic64_read(&nz_hidden));
    seq_printf(m, "perm_hidden=%llu\n", atomic64_read(&nz_perm_hidden));
    seq_printf(m, "allowed=%llu\n", atomic64_read(&nz_allowed));
    seq_printf(m, "errors=%llu\n", atomic64_read(&nz_errors));
    seq_printf(m, "nmissed=%d\n", nz_stat_probe.nmissed);
    seq_printf(m, "perm_nmissed=%d\n",
               nz_perm_probe_active ? nz_perm_probe.nmissed : 0);
    seq_printf(m, "refresh_failures=%llu\n",
               atomic64_read(&nz_refresh_failures));
    seq_printf(m, "last_errno=%d\n", atomic_read(&nz_last_errno));
    seq_printf(m, "min_uid=%u\n", READ_ONCE(nz_hide_min_uid));
    seq_printf(m, "abi=1\n");
    return 0;
}

static int nz_proc_open(struct inode *inode, struct file *file) {
    int ret;

    if (!nz_module_get()) return -ENODEV;
    ret = single_open(file, nz_proc_show, NULL);
    if (ret) nz_module_put();
    return ret;
}

static int nz_proc_release(struct inode *inode, struct file *file) {
    const int ret = single_release(inode, file);

    nz_module_put();
    return ret;
}

static ssize_t nz_proc_write(struct file *file, const char __user *buf,
                             size_t count, loff_t *ppos) {
    char command[48];
    char *cmd;
    size_t len;
    unsigned int uid_val;

    (void) file;
    (void) ppos;

    if (count >= sizeof(command)) return -EINVAL;

    len = count;
    if (copy_from_user(command, buf, len)) return -EFAULT;
    command[len] = '\0';
    cmd = strim(command);

    if (!strcmp(cmd, "on") || !strcmp(cmd, "enable=1")) {
        WRITE_ONCE(nz_path_hide_enabled, true);
    } else if (!strcmp(cmd, "off") || !strcmp(cmd, "enable=0")) {
        WRITE_ONCE(nz_path_hide_enabled, false);
    } else if (!strcmp(cmd, "refresh")) {
        int ret;

        cancel_delayed_work_sync(&nz_resolve_work);
        mutex_lock(&nz_refresh_lock);
        atomic_set(&nz_auto_refresh_queued, 0);
        nz_resolve_retries = 0;
        ret = nz_resolve_target();
        if (ret)
            schedule_delayed_work(&nz_resolve_work, NZ_HIDE_RETRY_INTERVAL);
        mutex_unlock(&nz_refresh_lock);
        if (ret) return ret;
    } else if (!strncmp(cmd, "min_uid=", 8)) {
        if (kstrtouint(cmd + 8, 10, &uid_val)) return -EINVAL;
        WRITE_ONCE(nz_hide_min_uid, uid_val);
    } else {
        return -EINVAL;
    }

    return count;
}

static const struct proc_ops nz_proc_ops = {
    .proc_open = nz_proc_open,
    .proc_read = seq_read,
    .proc_lseek = seq_lseek,
    .proc_release = nz_proc_release,
    .proc_write = nz_proc_write,
};

int nz_path_hide_init(void) {
    size_t len;
    int ret;

    if (nz_path_hide_active) return 0;

    len = strlen(nz_target_path);
    while (len > 1 && nz_target_path[len - 1] == '/')
        nz_target_path[--len] = '\0';

    INIT_DELAYED_WORK(&nz_resolve_work, nz_resolve_work_fn);

    nz_proc = proc_create("chip_id", 0600, nz_proc_root, &nz_proc_ops);
    if (!nz_proc) {
        nz_pr_err("neozygisk_path_hide: failed to create proc entry\n");
        return -ENOMEM;
    }

    ret = register_kretprobe(&nz_stat_probe);
    if (ret) {
        nz_pr_err("neozygisk_path_hide: vfs_getattr kretprobe failed: %d\n",
                  ret);
        proc_remove(nz_proc);
        nz_proc = NULL;
        return ret;
    }

    ret = register_kretprobe(&nz_perm_probe);
    if (ret) {
        nz_perm_probe_active = false;
        nz_pr_warn("neozygisk_path_hide: inode_permission kretprobe unavailable: %d\n",
                   ret);
    } else {
        nz_perm_probe_active = true;
    }

    ret = nz_resolve_target();
    if (ret) {
        nz_pr_warn("neozygisk_path_hide: %s is not available yet: %d\n",
                   nz_target_path, ret);
        schedule_delayed_work(&nz_resolve_work, NZ_HIDE_RETRY_INTERVAL);
    }

    nz_path_hide_active = true;
    nz_pr_info("neozygisk_path_hide: loaded, path_hide=%u perm=%u min_uid=%u "
               "control=/proc/soc_info/chip_id\n",
               nz_path_hide_enabled ? 1 : 0, nz_perm_probe_active ? 1 : 0,
               READ_ONCE(nz_hide_min_uid));
    return 0;
}

void nz_path_hide_exit(void) {
    struct path *target;

    if (!nz_path_hide_active) return;

    cancel_delayed_work_sync(&nz_resolve_work);
    if (nz_perm_probe_active) {
        unregister_kretprobe(&nz_perm_probe);
        nz_perm_probe_active = false;
    }
    unregister_kretprobe(&nz_stat_probe);
    proc_remove(nz_proc);
    nz_proc = NULL;

    mutex_lock(&nz_target_lock);
    target =
        rcu_dereference_protected(nz_target, lockdep_is_held(&nz_target_lock));
    RCU_INIT_POINTER(nz_target, NULL);
    mutex_unlock(&nz_target_lock);

    synchronize_rcu();
    if (target) {
        path_put(target);
        kfree(target);
    }

    nz_path_hide_active = false;
    nz_pr_info("neozygisk_path_hide: unloaded\n");
}
