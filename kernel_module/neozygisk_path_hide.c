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
 *   prctl stealth channel (NZ_CTL_TARGET_PATH_HIDE)
 *
 * Commands accepted:
 *   on | enable=1
 *   off | enable=0
 *   refresh
 *   min_uid=<uid>
 */

#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/dirent.h>
#include <linux/errno.h>
#include <linux/fdtable.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/ktime.h>
#include <linux/math64.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/proc_fs.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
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
#define NZ_HIDE_MAX_EXTRA_PATHS 16

struct nz_extra_path {
    struct list_head list;
    struct list_head free_list;
    struct rcu_head rcu;
    char path_str[NZ_HIDE_PATH_LEN];
    struct path path;
    bool resolved;
};

static LIST_HEAD(nz_extra_paths);
static atomic_t nz_extra_count = ATOMIC_INIT(0);
static LIST_HEAD(nz_extra_free_queue);
static DEFINE_SPINLOCK(nz_extra_free_lock);
static struct work_struct nz_extra_free_work;

/*
 * kern_path() is exported in the VFS-internal namespace on this kernel.
 * The probes reach vfs_getattr() and inode_permission() through kretprobes,
 * avoiding direct text patching or CFI hazards.
 */
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);

static char nz_target_path[NZ_HIDE_PATH_LEN] = "/data/system_de/neozygisk";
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

static bool nz_path_hide_active;
static bool nz_stat_probe_active;
static bool nz_perm_probe_active;
#if defined(__aarch64__)
static bool nz_fstatat_probe_active;
static bool nz_statx_probe_active;
static bool nz_getdents64_probe_active;
#endif
static bool nz_path_probe_stats;
static DEFINE_MUTEX(nz_path_probe_lock);
static atomic64_t nz_path_probe_calls = ATOMIC64_INIT(0);
static atomic64_t nz_path_probe_matches = ATOMIC64_INIT(0);
static atomic64_t nz_path_skipped_disabled = ATOMIC64_INIT(0);
static atomic64_t nz_path_skipped_no_rule = ATOMIC64_INIT(0);
static atomic64_t nz_path_probe_ns = ATOMIC64_INIT(0);
static atomic64_t nz_path_probe_total_us = ATOMIC64_INIT(0);
static atomic64_t nz_path_probe_max_us = ATOMIC64_INIT(0);
static atomic_t nz_path_last_pid = ATOMIC_INIT(0);
static atomic64_t nz_hidden = ATOMIC64_INIT(0);

static void nz_path_note_elapsed(u64 start_ns) {
    u64 elapsed_us;

    if (!start_ns) return;
    elapsed_us = div_u64(ktime_get_ns() - start_ns, NSEC_PER_USEC);
    atomic64_inc(&nz_path_probe_ns);
    atomic64_add(elapsed_us, &nz_path_probe_total_us);
    for (;;) {
        s64 old = atomic64_read(&nz_path_probe_max_us);
        if ((s64) elapsed_us <= old ||
            atomic64_cmpxchg(&nz_path_probe_max_us, old, (s64) elapsed_us) == old)
            break;
    }
}
static atomic64_t nz_perm_hidden = ATOMIC64_INIT(0);
static atomic64_t nz_allowed = ATOMIC64_INIT(0);
static atomic64_t nz_errors = ATOMIC64_INIT(0);
static atomic64_t nz_refresh_failures = ATOMIC64_INIT(0);
static atomic_t nz_last_errno = ATOMIC_INIT(0);

struct nz_hide_instance {
    bool hide;
    void __user *user_buf;
    size_t user_buf_size;
};

static bool nz_uid_hidden(uid_t uid) {
    return uid >= READ_ONCE(nz_hide_min_uid);
}

static struct path *nz_target_get(void) { return rcu_dereference(nz_target); }

static void nz_maybe_schedule_auto_refresh(const struct path *target) {
    if (!READ_ONCE(nz_path_hide_active)) return;
    if (!target || !target->dentry) return;
    if (!d_unhashed(target->dentry)) return;
    if (atomic_cmpxchg(&nz_auto_refresh_queued, 0, 1) == 0 &&
        READ_ONCE(nz_path_hide_active)) {
        schedule_delayed_work(&nz_resolve_work, NZ_HIDE_RETRY_INTERVAL);
    }
}

static int nz_resolve_target(void) {
    struct path *new_target;
    struct path *old_target;
    int ret;

    new_target = kzalloc(sizeof(*new_target), GFP_KERNEL);
    if (!new_target) return -ENOMEM;

    ret = nz_compat_kern_path(nz_target_path, LOOKUP_FOLLOW, new_target);
    if (ret) {
        kfree(new_target);
        atomic64_inc(&nz_refresh_failures);
        atomic_set(&nz_last_errno, -ret);
        return ret;
    }

    if (!new_target->dentry || !d_inode(new_target->dentry)) {
        nz_compat_path_put(new_target);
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
        nz_compat_path_put(old_target);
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

    if (!READ_ONCE(nz_path_hide_active)) return;

    mutex_lock(&nz_refresh_lock);
    atomic_set(&nz_auto_refresh_queued, 0);

    if (!READ_ONCE(nz_path_hide_active)) {
        mutex_unlock(&nz_refresh_lock);
        return;
    }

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

    if (READ_ONCE(nz_path_hide_active))
        schedule_delayed_work(&nz_resolve_work, NZ_HIDE_RETRY_INTERVAL);
    mutex_unlock(&nz_refresh_lock);
}

static bool nz_should_rewrite_errno(int ret) {
    return ret == 0 || ret == -EACCES || ret == -EPERM;
}

static bool nz_inode_matches_path(const struct path *target,
                                  const struct inode *inode,
                                  const struct dentry *dentry) {
    const struct dentry *parent;
    const struct inode *target_inode;

    if (!target || !target->dentry || !inode) return false;
    target_inode = d_inode(target->dentry);
    if (!target_inode) return false;
    if (target_inode == inode) return true;
    if (target_inode->i_sb == inode->i_sb &&
        target_inode->i_ino == inode->i_ino)
        return true;
    if (!dentry) return false;
    parent = READ_ONCE(dentry->d_parent);
    return parent && parent != dentry && d_inode(parent) == target_inode;
}

static void nz_extra_free_work_fn(struct work_struct *work) {
    LIST_HEAD(local);
    struct nz_extra_path *entry, *tmp;
    unsigned long flags;

    (void) work;

    spin_lock_irqsave(&nz_extra_free_lock, flags);
    list_splice_init(&nz_extra_free_queue, &local);
    spin_unlock_irqrestore(&nz_extra_free_lock, flags);

    list_for_each_entry_safe(entry, tmp, &local, free_list) {
        list_del(&entry->free_list);
        if (entry->resolved) nz_compat_path_put(&entry->path);
        kfree(entry);
    }
}

static void nz_extra_path_free_rcu(struct rcu_head *head) {
    struct nz_extra_path *entry = container_of(head, struct nz_extra_path, rcu);
    unsigned long flags;

    /* path_put() may sleep via dput()/evict(); defer to process context. */
    spin_lock_irqsave(&nz_extra_free_lock, flags);
    list_add_tail(&entry->free_list, &nz_extra_free_queue);
    spin_unlock_irqrestore(&nz_extra_free_lock, flags);

    schedule_work(&nz_extra_free_work);
}

static int nz_add_extra_path(const char *raw) {
    struct nz_extra_path *entry, *cur;
    size_t len;
    int ret;

    if (!raw || raw[0] != '/') return -EINVAL;
    if (strchr(raw, '\n') || strchr(raw, '\r')) return -EINVAL;
    if (strlen(raw) >= NZ_HIDE_PATH_LEN) return -ENAMETOOLONG;

    entry = kzalloc(sizeof(*entry), GFP_KERNEL);
    if (!entry) return -ENOMEM;

    strscpy(entry->path_str, raw, sizeof(entry->path_str));
    len = strlen(entry->path_str);
    while (len > 1 && entry->path_str[len - 1] == '/')
        entry->path_str[--len] = '\0';

    ret = nz_compat_kern_path(entry->path_str, LOOKUP_FOLLOW, &entry->path);
    if (ret || !entry->path.dentry || !d_inode(entry->path.dentry)) {
        if (!ret) nz_compat_path_put(&entry->path);
        kfree(entry);
        return ret ? ret : -ENOENT;
    }
    entry->resolved = true;

    mutex_lock(&nz_target_lock);
    list_for_each_entry(cur, &nz_extra_paths, list) {
        if (!strcmp(cur->path_str, entry->path_str)) {
            mutex_unlock(&nz_target_lock);
            nz_compat_path_put(&entry->path);
            kfree(entry);
            return 0;
        }
    }
    if (atomic_read(&nz_extra_count) >= NZ_HIDE_MAX_EXTRA_PATHS) {
        mutex_unlock(&nz_target_lock);
        nz_compat_path_put(&entry->path);
        kfree(entry);
        return -ENOSPC;
    }
    list_add_tail_rcu(&entry->list, &nz_extra_paths);
    atomic_inc(&nz_extra_count);
    mutex_unlock(&nz_target_lock);
    return 0;
}

static int nz_del_extra_path(const char *raw) {
    struct nz_extra_path *cur, *tmp;
    char norm[NZ_HIDE_PATH_LEN];
    size_t len;

    if (!raw || raw[0] != '/') return -EINVAL;
    if (strlen(raw) >= NZ_HIDE_PATH_LEN) return -ENAMETOOLONG;
    strscpy(norm, raw, sizeof(norm));
    len = strlen(norm);
    while (len > 1 && norm[len - 1] == '/') norm[--len] = '\0';

    mutex_lock(&nz_target_lock);
    list_for_each_entry_safe(cur, tmp, &nz_extra_paths, list) {
        if (!strcmp(cur->path_str, norm)) {
            list_del_rcu(&cur->list);
            atomic_dec(&nz_extra_count);
            call_rcu(&cur->rcu, nz_extra_path_free_rcu);
            break;
        }
    }
    mutex_unlock(&nz_target_lock);
    return 0;
}

static void nz_clear_extra_paths(void) {
    struct nz_extra_path *cur, *tmp;

    mutex_lock(&nz_target_lock);
    list_for_each_entry_safe(cur, tmp, &nz_extra_paths, list) {
        list_del_rcu(&cur->list);
        atomic_dec(&nz_extra_count);
        call_rcu(&cur->rcu, nz_extra_path_free_rcu);
    }
    mutex_unlock(&nz_target_lock);
}

static int nz_stat_entry(struct kretprobe_instance *ri, struct pt_regs *regs) {
    const struct path *path = (const struct path *) regs->regs[0];
    struct nz_hide_instance *instance = (struct nz_hide_instance *) ri->data;
    struct path *target;
    struct nz_extra_path *extra;
    struct dentry *dentry;
    struct inode *inode;
    bool matched = false;
    bool hidden_uid;
    uid_t uid;

    bool stats = READ_ONCE(nz_path_probe_stats);
    u64 start_ns = 0;

    instance->hide = false;

    if (!READ_ONCE(nz_path_hide_enabled)) {
        if (stats) {
            atomic64_inc(&nz_path_probe_calls);
            atomic64_inc(&nz_path_skipped_disabled);
        }
        return 1;
    }
    if (!path || !path->dentry) return 1;
    if (stats) {
        start_ns = ktime_get_ns();
        atomic64_inc(&nz_path_probe_calls);
    }

    dentry = path->dentry;
    inode = d_inode(dentry);
    if (!inode) {
        nz_path_note_elapsed(start_ns);
        return 1;
    }

    uid = from_kuid_munged(&init_user_ns, current_fsuid());
    hidden_uid = nz_uid_hidden(uid);

    rcu_read_lock();
    target = nz_target_get();
    if ((!target || !target->dentry) && atomic_read(&nz_extra_count) == 0) {
        rcu_read_unlock();
        if (stats) atomic64_inc(&nz_path_skipped_no_rule);
        nz_path_note_elapsed(start_ns);
        return 1;
    }
    if (target && target->dentry) {
        matched = nz_inode_matches_path(target, inode, dentry);
        if (d_unhashed(target->dentry)) nz_maybe_schedule_auto_refresh(target);
    }
    if (!matched && hidden_uid && atomic_read(&nz_extra_count) > 0) {
        list_for_each_entry_rcu(extra, &nz_extra_paths, list) {
            if (extra->resolved &&
                nz_inode_matches_path(&extra->path, inode, dentry)) {
                matched = true;
                break;
            }
        }
    }
    rcu_read_unlock();

    if (!matched) {
        nz_path_note_elapsed(start_ns);
        return 1;
    }

    if (!hidden_uid) {
        atomic64_inc(&nz_allowed);
        nz_path_note_elapsed(start_ns);
        return 1;
    }

    if (stats) {
        atomic64_inc(&nz_path_probe_matches);
        atomic_set(&nz_path_last_pid, current->tgid);
    }
    nz_path_note_elapsed(start_ns);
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
    struct nz_extra_path *extra;
    bool matched = false;
    bool hidden_uid;
    uid_t uid;

    bool stats = READ_ONCE(nz_path_probe_stats);
    u64 start_ns = 0;

    instance->hide = false;

    if (!READ_ONCE(nz_path_hide_enabled)) {
        if (stats) {
            atomic64_inc(&nz_path_probe_calls);
            atomic64_inc(&nz_path_skipped_disabled);
        }
        return 1;
    }
    if (!inode) return 1;
    if (stats) {
        start_ns = ktime_get_ns();
        atomic64_inc(&nz_path_probe_calls);
    }

    uid = from_kuid_munged(&init_user_ns, current_fsuid());
    hidden_uid = nz_uid_hidden(uid);

    rcu_read_lock();
    target = nz_target_get();
    if ((!target || !target->dentry) && atomic_read(&nz_extra_count) == 0) {
        rcu_read_unlock();
        if (stats) atomic64_inc(&nz_path_skipped_no_rule);
        nz_path_note_elapsed(start_ns);
        return 1;
    }
    if (target && target->dentry) {
        matched = d_inode(target->dentry) == inode;
        if (d_unhashed(target->dentry)) nz_maybe_schedule_auto_refresh(target);
    }
    if (!matched && hidden_uid && atomic_read(&nz_extra_count) > 0) {
        list_for_each_entry_rcu(extra, &nz_extra_paths, list) {
            if (extra->resolved && extra->path.dentry &&
                d_inode(extra->path.dentry) == inode) {
                matched = true;
                break;
            }
        }
    }
    rcu_read_unlock();

    if (!matched) {
        nz_path_note_elapsed(start_ns);
        return 1;
    }

    if (!hidden_uid) {
        atomic64_inc(&nz_allowed);
        nz_path_note_elapsed(start_ns);
        return 1;
    }

    if (stats) {
        atomic64_inc(&nz_path_probe_matches);
        atomic_set(&nz_path_last_pid, current->tgid);
    }
    nz_path_note_elapsed(start_ns);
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

#if defined(__aarch64__)
static void nz_normalize_abs_path(char *path) {
    char *dst = path;
    char *src = path;

    if (!path || path[0] != '/') return;
    while (*src) {
        if (src[0] == '/') {
            *dst++ = '/';
            while (*src == '/') src++;
            if (src[0] == '.' && (src[1] == '/' || src[1] == '\0')) {
                src++;
                while (*src == '/') src++;
            }
            continue;
        }
        *dst++ = *src++;
    }
    *dst = '\0';
    while (dst > path + 1 && dst[-1] == '/') *--dst = '\0';
}

static bool nz_hidden_path_matches(const char *path, const char *hidden_path) {
    size_t len = strlen(hidden_path);

    if (!len) return false;
    return !strncmp(path, hidden_path, len) &&
           (path[len] == '\0' || path[len] == '/');
}

static bool nz_syscall_path_hidden(const struct pt_regs *syscall_regs) {
    const void __user *filename;
    struct nz_extra_path *extra;
    char path[NZ_HIDE_PATH_LEN];
    long copied;
    bool stats = READ_ONCE(nz_path_probe_stats);
    bool matched = false;

    if (!READ_ONCE(nz_path_hide_enabled) || !syscall_regs) return false;
    if (stats) atomic64_inc(&nz_path_probe_calls);
    if (!nz_uid_hidden(current_fsuid().val)) return false;

    filename = (const void __user *) syscall_regs->regs[1];
    if (!filename) return false;
    copied = nz_compat_strncpy_from_user_nofault(path, filename, sizeof(path));
    if (copied <= 0 || copied >= sizeof(path)) return false;

    nz_normalize_abs_path(path);

    rcu_read_lock();
    if (nz_hidden_path_matches(path, nz_target_path)) matched = true;
    if (!matched && atomic_read(&nz_extra_count) > 0) {
        list_for_each_entry_rcu(extra, &nz_extra_paths, list) {
            if (nz_hidden_path_matches(path, extra->path_str)) {
                matched = true;
                break;
            }
        }
    }
    rcu_read_unlock();

    if (matched && stats) {
        atomic64_inc(&nz_path_probe_matches);
        atomic_set(&nz_path_last_pid, current->tgid);
    }
    return matched;
}

static int nz_fstatat_entry(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct nz_hide_instance *instance = (struct nz_hide_instance *) ri->data;
    const struct pt_regs *syscall_regs = (const struct pt_regs *) regs->regs[0];

    instance->hide = nz_syscall_path_hidden(syscall_regs);
    if (!instance->hide) return 1;
    instance->user_buf = (void __user *) syscall_regs->regs[2];
    instance->user_buf_size = sizeof(struct stat);
    return 0;
}

static int nz_statx_entry(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct nz_hide_instance *instance = (struct nz_hide_instance *) ri->data;
    const struct pt_regs *syscall_regs = (const struct pt_regs *) regs->regs[0];

    instance->hide = nz_syscall_path_hidden(syscall_regs);
    if (!instance->hide) return 1;
    instance->user_buf = (void __user *) syscall_regs->regs[4];
    instance->user_buf_size = sizeof(struct statx);
    return 0;
}

static int nz_syscall_hide_return(struct kretprobe_instance *ri,
                                  struct pt_regs *regs) {
    struct nz_hide_instance *instance = (struct nz_hide_instance *) ri->data;
    int ret;

    if (!instance->hide) return 0;
    ret = (int) regs_return_value(regs);
    if (!nz_should_rewrite_errno(ret)) {
        atomic64_inc(&nz_errors);
        atomic_set(&nz_last_errno, ret < 0 ? -ret : ret);
        return 0;
    }
    if (ret == 0 && instance->user_buf && instance->user_buf_size) {
        int clear_ret = nz_compat_clear_user_nofault(instance->user_buf,
                                                     instance->user_buf_size);
        if (clear_ret) {
            atomic64_inc(&nz_errors);
            atomic_set(&nz_last_errno,
                       clear_ret < 0 ? -clear_ret : clear_ret);
        }
    }
    regs_set_return_value(regs, (unsigned long) -ENOENT);
    atomic64_inc(&nz_hidden);
    return 0;
}

static struct kretprobe nz_fstatat_probe = {
    .entry_handler = nz_fstatat_entry,
    .handler = nz_syscall_hide_return,
    .data_size = sizeof(struct nz_hide_instance),
    .maxactive = NZ_HIDE_MAXACTIVE,
    .kp.symbol_name = "__arm64_sys_newfstatat",
};

static struct kretprobe nz_statx_probe = {
    .entry_handler = nz_statx_entry,
    .handler = nz_syscall_hide_return,
    .data_size = sizeof(struct nz_hide_instance),
    .maxactive = NZ_HIDE_MAXACTIVE,
    .kp.symbol_name = "__arm64_sys_statx",
};

struct nz_getdents_instance {
    bool active;
    bool self_hidden;
    struct inode *dir_inode;
    void __user *user_buf;
};

static bool nz_dir_has_hidden_child_rcu(const struct inode *dir_inode,
                                        bool *is_self) {
    struct path *target;
    struct nz_extra_path *extra;
    struct dentry *td;
    struct inode *ti;

    *is_self = false;
    target = nz_target_get();
    if (target && target->dentry) {
        td = target->dentry;
        ti = d_inode(td);
        if (ti && ti == dir_inode) {
            *is_self = true;
            return true;
        }
        if (td->d_parent && d_inode(td->d_parent) == dir_inode) return true;
    }

    if (atomic_read(&nz_extra_count) > 0) {
        list_for_each_entry_rcu(extra, &nz_extra_paths, list) {
            if (!extra->resolved || !extra->path.dentry) continue;
            td = extra->path.dentry;
            ti = d_inode(td);
            if (ti && ti == dir_inode) {
                *is_self = true;
                return true;
            }
            if (td->d_parent && d_inode(td->d_parent) == dir_inode)
                return true;
        }
    }
    return false;
}

static bool nz_dirent_matches_hidden_rcu(const struct inode *dir_inode,
                                         u64 d_ino, const char *name,
                                         size_t name_max) {
    struct path *target;
    struct nz_extra_path *extra;
    struct dentry *td;
    struct inode *ti;
    size_t name_len = strnlen(name, name_max);

    if (name_len == 0 || name_len >= name_max) return false;

    target = nz_target_get();
    if (target && target->dentry) {
        td = target->dentry;
        if (td->d_parent && d_inode(td->d_parent) == dir_inode) {
            ti = d_inode(td);
            if ((ti && ti->i_ino == d_ino) ||
                (td->d_name.len == name_len &&
                 !memcmp(td->d_name.name, name, name_len)))
                return true;
        }
    }

    if (atomic_read(&nz_extra_count) > 0) {
        list_for_each_entry_rcu(extra, &nz_extra_paths, list) {
            if (!extra->resolved || !extra->path.dentry) continue;
            td = extra->path.dentry;
            if (td->d_parent && d_inode(td->d_parent) == dir_inode) {
                ti = d_inode(td);
                if ((ti && ti->i_ino == d_ino) ||
                    (td->d_name.len == name_len &&
                     !memcmp(td->d_name.name, name, name_len)))
                    return true;
            }
        }
    }
    return false;
}

static int nz_getdents64_entry(struct kretprobe_instance *ri,
                               struct pt_regs *regs) {
    struct nz_getdents_instance *inst =
        (struct nz_getdents_instance *) ri->data;
    const struct pt_regs *syscall_regs = (const struct pt_regs *) regs->regs[0];
    unsigned int fd;
    struct file *f;
    struct inode *dir_inode;
    bool self_hidden = false;
    bool match = false;
    uid_t uid;

    inst->active = false;
    inst->self_hidden = false;
    inst->dir_inode = NULL;
    inst->user_buf = NULL;

    if (!READ_ONCE(nz_path_hide_enabled)) return 1;
    uid = from_kuid_munged(&init_user_ns, current_fsuid());
    if (!nz_uid_hidden(uid)) return 1;
    if (!current->files || !syscall_regs) return 1;

    fd = (unsigned int) syscall_regs->regs[0];
    inst->user_buf = (void __user *) syscall_regs->regs[1];
    if (!inst->user_buf) return 1;

    rcu_read_lock();
    f = files_lookup_fd_rcu(current->files, fd);
    if (f && f->f_path.dentry) {
        dir_inode = d_inode(f->f_path.dentry);
        if (dir_inode) {
            match = nz_dir_has_hidden_child_rcu(dir_inode, &self_hidden);
            if (match) inst->dir_inode = dir_inode;
        }
    }
    rcu_read_unlock();

    if (!match) return 1;
    inst->active = true;
    inst->self_hidden = self_hidden;
    return 0;
}

static int nz_getdents64_return(struct kretprobe_instance *ri,
                                struct pt_regs *regs) {
    struct nz_getdents_instance *inst =
        (struct nz_getdents_instance *) ri->data;
    long ret;
    u8 *kbuf;
    size_t pos = 0;
    size_t out_pos = 0;
    bool modified = false;

    if (!inst->active || !READ_ONCE(nz_path_hide_enabled)) return 0;

    ret = (long) regs_return_value(regs);
    if (ret <= 0) return 0;

    if (inst->self_hidden) {
        regs_set_return_value(regs, (unsigned long) -ENOENT);
        atomic64_inc(&nz_hidden);
        return 0;
    }

    if ((size_t) ret > 131072) return 0;
    kbuf = kmalloc((size_t) ret, GFP_ATOMIC);
    if (!kbuf) return 0;

    if (nz_compat_copy_from_user_nofault(kbuf, inst->user_buf, (size_t) ret)) {
        kfree(kbuf);
        return 0;
    }

    rcu_read_lock();
    while (pos + offsetof(struct linux_dirent64, d_name) < (size_t) ret) {
        struct linux_dirent64 *d = (struct linux_dirent64 *) (kbuf + pos);
        unsigned short reclen = d->d_reclen;
        size_t name_max;
        bool hide_entry;

        if (reclen < offsetof(struct linux_dirent64, d_name) + 1 ||
            pos + reclen > (size_t) ret) {
            modified = false;
            break;
        }

        name_max = reclen - offsetof(struct linux_dirent64, d_name);
        hide_entry = nz_dirent_matches_hidden_rcu(inst->dir_inode, d->d_ino,
                                                  d->d_name, name_max);
        if (hide_entry) {
            modified = true;
        } else {
            if (out_pos != pos) memmove(kbuf + out_pos, kbuf + pos, reclen);
            out_pos += reclen;
        }
        pos += reclen;
    }
    rcu_read_unlock();

    if (modified) {
        if (out_pos == 0 ||
            nz_compat_copy_to_user_nofault(inst->user_buf, kbuf, out_pos) ==
                0) {
            regs_set_return_value(regs, (unsigned long) out_pos);
            atomic64_inc(&nz_hidden);
        }
    }

    kfree(kbuf);
    return 0;
}

static struct kretprobe nz_getdents64_probe = {
    .entry_handler = nz_getdents64_entry,
    .handler = nz_getdents64_return,
    .data_size = sizeof(struct nz_getdents_instance),
    .maxactive = NZ_HIDE_MAXACTIVE,
    .kp.symbol_name = "__arm64_sys_getdents64",
};
#endif

int nz_path_hide_format_status(struct nz_strbuf *sb) {
    struct path *target;
    bool resolved;

    if (!READ_ONCE(nz_path_hide_active)) return -ENODEV;

    rcu_read_lock();
    target = nz_target_get();
    resolved = target != NULL && target->dentry != NULL &&
               !d_unhashed(target->dentry);
    rcu_read_unlock();

    nz_sb_printf(sb, "state=%s\n", resolved ? "resolved" : "waiting");
    nz_sb_printf(sb, "enabled=%u\n", READ_ONCE(nz_path_hide_enabled) ? 1 : 0);
    nz_sb_printf(sb, "path=%s\n", nz_target_path);
    nz_sb_printf(sb, "resolved=%u\n", resolved ? 1 : 0);
    nz_sb_printf(sb, "probe_active=%u\n", nz_stat_probe_active ? 1 : 0);
    nz_sb_printf(sb, "perm_active=%u\n", nz_perm_probe_active ? 1 : 0);
#if defined(__aarch64__)
    nz_sb_printf(sb, "fstatat_active=%u\n", nz_fstatat_probe_active ? 1 : 0);
    nz_sb_printf(sb, "statx_active=%u\n", nz_statx_probe_active ? 1 : 0);
    nz_sb_printf(sb, "getdents64_active=%u\n",
                 nz_getdents64_probe_active ? 1 : 0);
#endif
    nz_sb_printf(sb, "probe_stats=%u\n", READ_ONCE(nz_path_probe_stats) ? 1 : 0);
    nz_sb_printf(sb, "probe_calls=%llu\n", atomic64_read(&nz_path_probe_calls));
    nz_sb_printf(sb, "probe_matches=%llu\n", atomic64_read(&nz_path_probe_matches));
    nz_sb_printf(sb, "skipped_disabled=%llu\n",
                 atomic64_read(&nz_path_skipped_disabled));
    nz_sb_printf(sb, "skipped_no_rule=%llu\n",
                 atomic64_read(&nz_path_skipped_no_rule));
    nz_sb_printf(sb, "probe_ns=%llu\n", atomic64_read(&nz_path_probe_ns));
    nz_sb_printf(sb, "probe_total_us=%llu\n",
                 atomic64_read(&nz_path_probe_total_us));
    nz_sb_printf(sb, "probe_max_us=%llu\n",
                 atomic64_read(&nz_path_probe_max_us));
    nz_sb_printf(sb, "last_pid=%d\n", atomic_read(&nz_path_last_pid));
    nz_sb_printf(sb, "hidden=%llu\n", atomic64_read(&nz_hidden));
    nz_sb_printf(sb, "perm_hidden=%llu\n", atomic64_read(&nz_perm_hidden));
    nz_sb_printf(sb, "allowed=%llu\n", atomic64_read(&nz_allowed));
    nz_sb_printf(sb, "errors=%llu\n", atomic64_read(&nz_errors));
    nz_sb_printf(sb, "nmissed=%d\n",
                 nz_stat_probe_active ? nz_stat_probe.nmissed : 0);
    nz_sb_printf(sb, "perm_nmissed=%d\n",
                 nz_perm_probe_active ? nz_perm_probe.nmissed : 0);
    nz_sb_printf(sb, "refresh_failures=%llu\n",
                 atomic64_read(&nz_refresh_failures));
    nz_sb_printf(sb, "last_errno=%d\n", atomic_read(&nz_last_errno));
    nz_sb_printf(sb, "min_uid=%u\n", READ_ONCE(nz_hide_min_uid));
    nz_sb_printf(sb, "extra_paths=%d\n", atomic_read(&nz_extra_count));
    nz_sb_printf(sb, "abi=1\n");
    return 0;
}

static int nz_path_register_probes_locked(void) {
    int ret;

    if (!nz_stat_probe_active) {
        nz_stat_probe.kp.addr = NULL;
        nz_stat_probe.kp.flags = 0;
        ret = register_kretprobe(&nz_stat_probe);
        if (ret) {
            nz_pr_err("neozygisk_path_hide: vfs_getattr kretprobe failed: %d\n",
                      ret);
            return ret;
        }
        nz_stat_probe_active = true;
    }
    if (!nz_perm_probe_active) {
        nz_perm_probe.kp.addr = NULL;
        nz_perm_probe.kp.flags = 0;
        ret = register_kretprobe(&nz_perm_probe);
        if (ret) {
            nz_perm_probe_active = false;
            nz_pr_warn("neozygisk_path_hide: inode_permission kretprobe unavailable: %d\n",
                       ret);
        } else {
            nz_perm_probe_active = true;
        }
    }
#if defined(__aarch64__)
    if (!nz_fstatat_probe_active) {
        nz_fstatat_probe.kp.addr = NULL;
        nz_fstatat_probe.kp.flags = 0;
        ret = register_kretprobe(&nz_fstatat_probe);
        if (ret) {
            nz_fstatat_probe_active = false;
            nz_pr_warn("neozygisk_path_hide: newfstatat kretprobe unavailable: %d\n",
                       ret);
        } else {
            nz_fstatat_probe_active = true;
        }
    }
    if (!nz_statx_probe_active) {
        nz_statx_probe.kp.addr = NULL;
        nz_statx_probe.kp.flags = 0;
        ret = register_kretprobe(&nz_statx_probe);
        if (ret) {
            nz_statx_probe_active = false;
            nz_pr_warn("neozygisk_path_hide: statx kretprobe unavailable: %d\n",
                       ret);
        } else {
            nz_statx_probe_active = true;
        }
    }
    if (!nz_getdents64_probe_active) {
        nz_getdents64_probe.kp.addr = NULL;
        nz_getdents64_probe.kp.flags = 0;
        ret = register_kretprobe(&nz_getdents64_probe);
        if (ret) {
            nz_getdents64_probe_active = false;
            nz_pr_warn(
                "neozygisk_path_hide: getdents64 kretprobe unavailable: %d\n",
                ret);
        } else {
            nz_getdents64_probe_active = true;
        }
    }
#endif
    return 0;
}

static void nz_path_unregister_probes_locked(void) {
#if defined(__aarch64__)
    if (nz_getdents64_probe_active) {
        unregister_kretprobe(&nz_getdents64_probe);
        nz_getdents64_probe_active = false;
    }
    if (nz_statx_probe_active) {
        unregister_kretprobe(&nz_statx_probe);
        nz_statx_probe_active = false;
    }
    if (nz_fstatat_probe_active) {
        unregister_kretprobe(&nz_fstatat_probe);
        nz_fstatat_probe_active = false;
    }
#endif
    if (nz_perm_probe_active) {
        unregister_kretprobe(&nz_perm_probe);
        nz_perm_probe_active = false;
    }
    if (nz_stat_probe_active) {
        unregister_kretprobe(&nz_stat_probe);
        nz_stat_probe_active = false;
    }
}

int nz_path_hide_handle_cmd(char *cmd) {
    unsigned int uid_val;

    if (!READ_ONCE(nz_path_hide_active)) return -ENODEV;

    if (!strcmp(cmd, "on") || !strcmp(cmd, "enable=1")) {
        int ret;
        mutex_lock(&nz_path_probe_lock);
        ret = nz_path_register_probes_locked();
        WRITE_ONCE(nz_path_hide_enabled, ret == 0);
        mutex_unlock(&nz_path_probe_lock);
        if (ret) return ret;
    } else if (!strcmp(cmd, "off") || !strcmp(cmd, "enable=0")) {
        mutex_lock(&nz_path_probe_lock);
        WRITE_ONCE(nz_path_hide_enabled, false);
        smp_mb();
        nz_path_unregister_probes_locked();
        mutex_unlock(&nz_path_probe_lock);
    } else if (!strcmp(cmd, "probe_stats on") || !strcmp(cmd, "probe_stats=1")) {
        WRITE_ONCE(nz_path_probe_stats, true);
    } else if (!strcmp(cmd, "probe_stats off") || !strcmp(cmd, "probe_stats=0")) {
        WRITE_ONCE(nz_path_probe_stats, false);
    } else if (!strcmp(cmd, "probe_stats reset")) {
        atomic64_set(&nz_path_probe_calls, 0);
        atomic64_set(&nz_path_probe_matches, 0);
        atomic64_set(&nz_path_skipped_disabled, 0);
        atomic64_set(&nz_path_skipped_no_rule, 0);
        atomic64_set(&nz_path_probe_ns, 0);
        atomic64_set(&nz_path_probe_total_us, 0);
        atomic64_set(&nz_path_probe_max_us, 0);
        atomic_set(&nz_path_last_pid, 0);
    } else if (!strcmp(cmd, "refresh")) {
        int ret;

        cancel_delayed_work_sync(&nz_resolve_work);
        mutex_lock(&nz_refresh_lock);
        atomic_set(&nz_auto_refresh_queued, 0);
        nz_resolve_retries = 0;
        ret = nz_resolve_target();
        if (ret && READ_ONCE(nz_path_hide_active))
            schedule_delayed_work(&nz_resolve_work, NZ_HIDE_RETRY_INTERVAL);
        mutex_unlock(&nz_refresh_lock);
        if (ret) return ret;
    } else if (!strncmp(cmd, "min_uid=", 8)) {
        if (kstrtouint(cmd + 8, 10, &uid_val)) return -EINVAL;
        WRITE_ONCE(nz_hide_min_uid, uid_val);
    } else if (!strncmp(cmd, "add_path=", 9)) {
        int ret = nz_add_extra_path(cmd + 9);
        if (ret) return ret;
    } else if (!strncmp(cmd, "del_path=", 9)) {
        int ret = nz_del_extra_path(cmd + 9);
        if (ret) return ret;
    } else if (!strcmp(cmd, "clear_paths")) {
        nz_clear_extra_paths();
    } else {
        return -EINVAL;
    }

    return 0;
}

int nz_path_hide_init(void) {
    size_t len;
    int ret;

    if (nz_path_hide_active) return 0;

    ret = nz_compat_path_init();
    if (ret) return ret;

    len = strlen(nz_target_path);
    while (len > 1 && nz_target_path[len - 1] == '/')
        nz_target_path[--len] = '\0';

    INIT_DELAYED_WORK(&nz_resolve_work, nz_resolve_work_fn);
    INIT_WORK(&nz_extra_free_work, nz_extra_free_work_fn);

    if (READ_ONCE(nz_path_hide_enabled)) {
        mutex_lock(&nz_path_probe_lock);
        ret = nz_path_register_probes_locked();
        mutex_unlock(&nz_path_probe_lock);
        if (ret) return ret;
    }

    ret = nz_resolve_target();
    if (ret) {
        nz_pr_warn("neozygisk_path_hide: %s is not available yet: %d\n",
                   nz_target_path, ret);
        schedule_delayed_work(&nz_resolve_work, NZ_HIDE_RETRY_INTERVAL);
    }

    nz_path_hide_active = true;
    nz_pr_info("neozygisk_path_hide: loaded, path_hide=%u perm=%u min_uid=%u "
               "ctl=prctl\n",
               nz_path_hide_enabled ? 1 : 0, nz_perm_probe_active ? 1 : 0,
               READ_ONCE(nz_hide_min_uid));
    return 0;
}

void nz_path_hide_exit(void) {
    struct path *target;

    if (!READ_ONCE(nz_path_hide_active)) return;

    WRITE_ONCE(nz_path_hide_active, false);
    smp_mb();

    mutex_lock(&nz_path_probe_lock);
    nz_path_unregister_probes_locked();
    mutex_unlock(&nz_path_probe_lock);

    /* Cancel only after probes and proc writers are gone so it cannot re-arm. */
    cancel_delayed_work_sync(&nz_resolve_work);

    mutex_lock(&nz_target_lock);
    target =
        rcu_dereference_protected(nz_target, lockdep_is_held(&nz_target_lock));
    RCU_INIT_POINTER(nz_target, NULL);
    mutex_unlock(&nz_target_lock);

    synchronize_rcu();
    if (target) {
        nz_compat_path_put(target);
        kfree(target);
    }

    nz_clear_extra_paths();
    rcu_barrier();
    flush_work(&nz_extra_free_work);

    nz_pr_info("neozygisk_path_hide: unloaded\n");
}
