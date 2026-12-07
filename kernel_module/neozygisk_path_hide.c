// SPDX-License-Identifier: GPL-2.0
/*
 * NeoZygisk path-hide LKM.
 *
 * Hide one path from stat-like syscall results for ordinary application UIDs.
 * The match is made on the target inode, so bind-mounted or otherwise aliased
 * spellings of the same object are hidden too. The module does not touch
 * kernel text, does not change files, and only rewrites the return value of
 * vfs_getattr() for the matching caller.
 *
 * Control interface:
 *   /proc/neozygisk_path_hide
 *
 * Commands accepted by write():
 *   on | enable=1
 *   off | enable=0
 *   refresh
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

#define NZ_HIDE_MIN_UID 10000
#define NZ_HIDE_MAXACTIVE 128
#define NZ_HIDE_RETRIES 60
#define NZ_HIDE_RETRY_INTERVAL HZ
#define NZ_HIDE_PATH_LEN 256

/*
 * kern_path() is exported in the VFS-internal namespace on this kernel.
 * The probe itself reaches vfs_getattr() through kprobes, so it has no link
 * dependency on that symbol.
 */
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);

static char nz_target_path[NZ_HIDE_PATH_LEN] = "/data/system/neozygisk";
module_param_string(target_path, nz_target_path, sizeof(nz_target_path), 0444);
MODULE_PARM_DESC(target_path, "Absolute path to hide from application stat calls");

bool nz_path_hide_enabled;
module_param_named(path_hide, nz_path_hide_enabled, bool, 0644);
MODULE_PARM_DESC(path_hide, "Hide the target by default (default: false)");

static struct path *nz_target;
static DEFINE_MUTEX(nz_target_lock);
static struct delayed_work nz_resolve_work;
static unsigned int nz_resolve_retries;

static struct proc_dir_entry *nz_proc;
static bool nz_path_hide_active;
static bool nz_newfstatat_registered;
static bool nz_statx_registered;
static atomic64_t nz_hidden = ATOMIC64_INIT(0);
static atomic64_t nz_fallback_hidden = ATOMIC64_INIT(0);
static atomic64_t nz_allowed = ATOMIC64_INIT(0);
static atomic64_t nz_errors = ATOMIC64_INIT(0);
static atomic64_t nz_refresh_failures = ATOMIC64_INIT(0);
static atomic_t nz_last_errno = ATOMIC_INIT(0);

struct nz_hide_instance {
    bool hide;
    bool fallback;
};

static bool nz_uid_hidden(uid_t uid) { return uid >= NZ_HIDE_MIN_UID; }

static struct path *nz_target_get(void) { return rcu_dereference(nz_target); }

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
    old_target = rcu_dereference_protected(nz_target, lockdep_is_held(&nz_target_lock));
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
    pr_info("neozygisk_path_hide: hiding %s ino=%lu\n", nz_target_path,
            d_inode(new_target->dentry)->i_ino);
    return 0;
}

static void nz_resolve_work_fn(struct work_struct *work) {
    int ret;

    ret = nz_resolve_target();
    if (!ret) {
        nz_resolve_retries = 0;
        return;
    }

    if (++nz_resolve_retries >= NZ_HIDE_RETRIES) {
        pr_warn("neozygisk_path_hide: giving up on %s after %u retries: %d\n", nz_target_path,
                nz_resolve_retries, ret);
        nz_resolve_retries = 0;
        return;
    }

    schedule_delayed_work(&nz_resolve_work, NZ_HIDE_RETRY_INTERVAL);
}

static int nz_stat_entry(struct kretprobe_instance *ri, struct pt_regs *regs) {
    const struct path *path = (const struct path *) regs->regs[0];
    struct nz_hide_instance *instance = (struct nz_hide_instance *) ri->data;
    struct path *target;
    struct inode *inode;
    uid_t uid;

    instance->hide = false;
    instance->fallback = false;

    if (!READ_ONCE(nz_path_hide_enabled)) return 1;
    if (!path || !path->dentry) return 1;

    inode = d_inode(path->dentry);
    if (!inode) return 1;

    rcu_read_lock();
    target = nz_target_get();
    if (!target || d_inode(target->dentry) != inode) {
        rcu_read_unlock();
        return 1;
    }
    rcu_read_unlock();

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
    long ret;

    if (!instance->hide) return 0;

    ret = (long) regs_return_value(regs);
    if (ret) {
        /*
         * The syscall fallback also runs when the inode probe already turned
         * the same call into -ENOENT; do not report that as an original error.
         */
        if (!(instance->fallback && ret == -ENOENT)) {
            atomic64_inc(&nz_errors);
            atomic_set(&nz_last_errno, ret < 0 ? (int) -ret : (int) ret);
        }
        return 0;
    }

    regs_set_return_value(regs, (unsigned long) -ENOENT);
    if (instance->fallback)
        atomic64_inc(&nz_fallback_hidden);
    else
        atomic64_inc(&nz_hidden);
    return 0;
}

static struct kretprobe nz_stat_probe = {
    .entry_handler = nz_stat_entry,
    .handler = nz_stat_return,
    .data_size = sizeof(struct nz_hide_instance),
    .maxactive = NZ_HIDE_MAXACTIVE,
    .kp.symbol_name = "vfs_getattr",
};

/*
 * ThinLTO can inline vfs_getattr() into vfs_statx() on some Android GKI
 * builds, leaving the exported symbol alive but never called. These syscall
 * entry probes are the fallback for that case. They compare the user path
 * string, which is safe here because the probe only runs when the caller
 * already passed a valid pathname.
 */
static bool nz_user_path_matches(const char __user *filename) {
    char buf[NZ_HIDE_PATH_LEN];
    long len;
    size_t target_len;

    if (!filename) return false;

    len = strncpy_from_user(buf, filename, sizeof(buf));
    if (len <= 0 || len >= (long) sizeof(buf)) return false;

    buf[len] = '\0';
    target_len = strlen(nz_target_path);
    if (target_len == 0 || strncmp(buf, nz_target_path, target_len)) return false;

    return buf[target_len] == '\0' || (buf[target_len] == '/' && buf[target_len + 1] == '\0');
}

static int nz_sys_stat_entry(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct nz_hide_instance *instance = (struct nz_hide_instance *) ri->data;
    struct pt_regs *user_regs = (struct pt_regs *) regs->regs[0];
    uid_t uid;

    instance->hide = false;
    instance->fallback = true;

    if (!READ_ONCE(nz_path_hide_enabled)) return 1;
    if (!user_regs) return 1;

    uid = from_kuid_munged(&init_user_ns, current_fsuid());
    if (!nz_uid_hidden(uid)) return 1;

    if (nz_user_path_matches((const char __user *) user_regs->regs[1])) instance->hide = true;

    return instance->hide ? 0 : 1;
}

static struct kretprobe nz_newfstatat_probe = {
    .entry_handler = nz_sys_stat_entry,
    .handler = nz_stat_return,
    .data_size = sizeof(struct nz_hide_instance),
    .maxactive = NZ_HIDE_MAXACTIVE,
    .kp.symbol_name = "__arm64_sys_newfstatat",
};

static struct kretprobe nz_statx_probe = {
    .entry_handler = nz_sys_stat_entry,
    .handler = nz_stat_return,
    .data_size = sizeof(struct nz_hide_instance),
    .maxactive = NZ_HIDE_MAXACTIVE,
    .kp.symbol_name = "__arm64_sys_statx",
};

static int nz_proc_show(struct seq_file *m, void *v) {
    struct path *target;
    bool resolved;

    rcu_read_lock();
    target = nz_target_get();
    resolved = target != NULL;
    seq_printf(m, "state=%s\n", resolved ? "resolved" : "waiting");
    rcu_read_unlock();

    seq_printf(m, "enabled=%u\n", READ_ONCE(nz_path_hide_enabled) ? 1 : 0);
    seq_printf(m, "path=%s\n", nz_target_path);
    seq_printf(m, "resolved=%u\n", resolved ? 1 : 0);
    seq_printf(m, "hidden=%llu\n", atomic64_read(&nz_hidden));
    seq_printf(m, "fallback_hidden=%llu\n", atomic64_read(&nz_fallback_hidden));
    seq_printf(m, "allowed=%llu\n", atomic64_read(&nz_allowed));
    seq_printf(m, "errors=%llu\n", atomic64_read(&nz_errors));
    seq_printf(m, "refresh_failures=%llu\n", atomic64_read(&nz_refresh_failures));
    seq_printf(m, "last_errno=%d\n", atomic_read(&nz_last_errno));
    seq_printf(m, "min_uid=%u\n", NZ_HIDE_MIN_UID);
    seq_printf(m, "abi=1\n");
    return 0;
}

static int nz_proc_open(struct inode *inode, struct file *file) {
    int ret;

    if (!try_module_get(THIS_MODULE)) return -ENODEV;
    ret = single_open(file, nz_proc_show, NULL);
    if (ret) module_put(THIS_MODULE);
    return ret;
}

static int nz_proc_release(struct inode *inode, struct file *file) {
    const int ret = single_release(inode, file);

    module_put(THIS_MODULE);
    return ret;
}

static ssize_t nz_proc_write(struct file *file, const char __user *buf, size_t count,
                             loff_t *ppos) {
    char command[32];
    size_t len;

    if (count >= sizeof(command)) return -EINVAL;

    len = count;
    if (copy_from_user(command, buf, len)) return -EFAULT;
    command[len] = '\0';
    strim(command);

    if (!strcmp(command, "on") || !strcmp(command, "enable=1")) {
        WRITE_ONCE(nz_path_hide_enabled, true);
    } else if (!strcmp(command, "off") || !strcmp(command, "enable=0")) {
        WRITE_ONCE(nz_path_hide_enabled, false);
    } else if (!strcmp(command, "refresh")) {
        cancel_delayed_work_sync(&nz_resolve_work);
        nz_resolve_retries = 0;
        nz_resolve_target();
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
    while (len > 1 && nz_target_path[len - 1] == '/') nz_target_path[--len] = '\0';

    INIT_DELAYED_WORK(&nz_resolve_work, nz_resolve_work_fn);

    nz_proc = proc_create("neozygisk_path_hide", 0600, NULL, &nz_proc_ops);
    if (!nz_proc) {
        pr_err("neozygisk_path_hide: failed to create proc entry\n");
        return -ENOMEM;
    }

    ret = register_kretprobe(&nz_stat_probe);
    if (ret) {
        pr_err("neozygisk_path_hide: vfs_getattr kretprobe failed: %d\n", ret);
        proc_remove(nz_proc);
        nz_proc = NULL;
        return ret;
    }

    ret = register_kretprobe(&nz_newfstatat_probe);
    if (ret) {
        pr_warn("neozygisk_path_hide: newfstatat fallback unavailable: %d\n", ret);
    } else {
        nz_newfstatat_registered = true;
    }

    ret = register_kretprobe(&nz_statx_probe);
    if (ret) {
        pr_warn("neozygisk_path_hide: statx fallback unavailable: %d\n", ret);
    } else {
        nz_statx_registered = true;
    }

    ret = nz_resolve_target();
    if (ret) {
        pr_warn("neozygisk_path_hide: %s is not available yet: %d\n", nz_target_path, ret);
        schedule_delayed_work(&nz_resolve_work, NZ_HIDE_RETRY_INTERVAL);
    }

    nz_path_hide_active = true;
    pr_info("neozygisk_path_hide: loaded, path_hide=%u control=/proc/neozygisk_path_hide\n",
            nz_path_hide_enabled ? 1 : 0);
    return 0;
}

void nz_path_hide_exit(void) {
    struct path *target;

    if (!nz_path_hide_active) return;

    cancel_delayed_work_sync(&nz_resolve_work);
    if (nz_statx_registered) unregister_kretprobe(&nz_statx_probe);
    if (nz_newfstatat_registered) unregister_kretprobe(&nz_newfstatat_probe);
    unregister_kretprobe(&nz_stat_probe);
    proc_remove(nz_proc);

    mutex_lock(&nz_target_lock);
    target = rcu_dereference_protected(nz_target, lockdep_is_held(&nz_target_lock));
    RCU_INIT_POINTER(nz_target, NULL);
    mutex_unlock(&nz_target_lock);

    synchronize_rcu();
    if (target) {
        path_put(target);
        kfree(target);
    }

    nz_path_hide_active = false;
    pr_info("neozygisk_path_hide: unloaded\n");
}
