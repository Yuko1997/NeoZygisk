// SPDX-License-Identifier: GPL-2.0
/*
 * NeoZygisk privileged-FD hide & SO_PEERCRED sanitization LKM.
 *
 * 1. Sanitizes sk->sk_peer_pid and sk->sk_peer_cred on registered AF_UNIX
 *    sockets so getsockopt(SO_PEERCRED) / SO_PEERPIDFD no longer exposes
 *    uid=0 (zygiskd / companion) to the target app process.
 * 2. Intercepts proc_fd_link() via kretprobe to return -ENOENT for
 *    registered (tgid, fd) pairs on readlink/open/stat of /proc/<pid>/fd/<fd>
 *    (and /proc/<pid>/task/<tid>/fd/<fd>), deferring path_put() safely to a
 *    workqueue outside atomic kretprobe context.
 * 3. Automatically retires rules when the owning process exits (and via
 *    periodic GC even if lifecycle tracking is disabled).
 *
 * Control interface:
 *   prctl stealth channel (NZ_CTL_TARGET_FD_HIDE)
 *
 * Commands accepted:
 *   on | enable=1
 *   off | enable=0
 *   sanitize <tgid> <fd>
 *   add <tgid> <fd>        (hide /proc/<pid>/fd/<fd> + sanitize SO_PEERCRED)
 *   del <tgid> <fd>
 *   clear_pid <tgid>
 *   clear
 */

#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/errno.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/hashtable.h>
#include <linux/kprobes.h>
#include <linux/ktime.h>
#include <linux/list.h>
#include <linux/math64.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/net.h>
#include <linux/path.h>
#include <linux/pid.h>
#include <linux/proc_fs.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/socket.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/workqueue.h>
#include <net/sock.h>

#include "neozygisk_kernel.h"

#define NZ_FD_MAXACTIVE 128
#define NZ_FD_MAX_RULES 512
#define NZ_FD_HT_BITS 6
#define NZ_FD_PUT_RING_SIZE 512
#define NZ_FD_GC_INTERVAL (5 * HZ)

struct nz_fd_rule {
    struct hlist_node hnode;
    struct list_head free_list;
    struct rcu_head rcu;
    pid_t tgid;
    struct pid *tgid_pid;
    unsigned int fd;
};

struct nz_fd_probe_inst {
    bool hide;
    struct path *path;
};

bool nz_fd_hide_enabled;
module_param_named(fd_hide, nz_fd_hide_enabled, bool, 0600);
MODULE_PARM_DESC(fd_hide,
                 "Hide registered FDs in procfs and sanitize SO_PEERCRED (default: false)");

static DEFINE_HASHTABLE(nz_fd_ht, NZ_FD_HT_BITS);
static DEFINE_SPINLOCK(nz_fd_lock);

static LIST_HEAD(nz_fd_free_queue);
static DEFINE_SPINLOCK(nz_fd_free_lock);
static struct work_struct nz_fd_free_work;

static struct path nz_fd_put_ring[NZ_FD_PUT_RING_SIZE];
static unsigned int nz_fd_put_head;
static unsigned int nz_fd_put_tail;
static unsigned int nz_fd_put_count;
static DEFINE_SPINLOCK(nz_fd_put_lock);
static struct work_struct nz_fd_put_work;

static struct delayed_work nz_fd_gc_work;

static bool nz_fd_probe_stats;
static atomic_t nz_fd_rule_count = ATOMIC_INIT(0);
static atomic64_t nz_fd_probe_calls = ATOMIC64_INIT(0);
static atomic64_t nz_fd_probe_matches = ATOMIC64_INIT(0);
static atomic64_t nz_fd_skipped_disabled = ATOMIC64_INIT(0);
static atomic64_t nz_fd_skipped_no_rule = ATOMIC64_INIT(0);
static atomic64_t nz_fd_skipped_not_fd_path = ATOMIC64_INIT(0);
static atomic64_t nz_fd_probe_ns = ATOMIC64_INIT(0);
static atomic64_t nz_fd_probe_total_us = ATOMIC64_INIT(0);
static atomic64_t nz_fd_probe_max_us = ATOMIC64_INIT(0);
static atomic_t nz_fd_last_pid = ATOMIC_INIT(0);
static DEFINE_MUTEX(nz_fd_probe_lock);

static void nz_fd_note_elapsed(u64 start_ns) {
    u64 elapsed_us;

    if (!start_ns) return;
    elapsed_us = div_u64(ktime_get_ns() - start_ns, NSEC_PER_USEC);
    atomic64_inc(&nz_fd_probe_ns);
    atomic64_add(elapsed_us, &nz_fd_probe_total_us);
    for (;;) {
        s64 old = atomic64_read(&nz_fd_probe_max_us);
        if ((s64) elapsed_us <= old ||
            atomic64_cmpxchg(&nz_fd_probe_max_us, old, (s64) elapsed_us) == old)
            break;
    }
}
static atomic64_t nz_fd_hidden = ATOMIC64_INIT(0);
static atomic64_t nz_fd_sanitized = ATOMIC64_INIT(0);
static atomic64_t nz_fd_put_dropped = ATOMIC64_INIT(0);
static bool nz_fd_active;
static bool nz_fd_probe_active;

static void nz_fd_put_work_fn(struct work_struct *work) {
    struct path batch[32];
    unsigned int n;
    unsigned int i;
    unsigned long flags;

    (void) work;

    for (;;) {
        n = 0;
        spin_lock_irqsave(&nz_fd_put_lock, flags);
        while (nz_fd_put_count > 0 && n < ARRAY_SIZE(batch)) {
            batch[n++] = nz_fd_put_ring[nz_fd_put_tail];
            nz_fd_put_tail = (nz_fd_put_tail + 1) % NZ_FD_PUT_RING_SIZE;
            nz_fd_put_count--;
        }
        spin_unlock_irqrestore(&nz_fd_put_lock, flags);

        if (n == 0) break;
        for (i = 0; i < n; i++) nz_compat_path_put(&batch[i]);
    }
}

static void nz_fd_free_work_fn(struct work_struct *work) {
    LIST_HEAD(local);
    struct nz_fd_rule *rule, *tmp;
    unsigned long flags;

    (void) work;

    spin_lock_irqsave(&nz_fd_free_lock, flags);
    list_splice_init(&nz_fd_free_queue, &local);
    spin_unlock_irqrestore(&nz_fd_free_lock, flags);

    list_for_each_entry_safe(rule, tmp, &local, free_list) {
        list_del(&rule->free_list);
        if (rule->tgid_pid) put_pid(rule->tgid_pid);
        kfree(rule);
    }
}

static void nz_fd_rule_free_rcu(struct rcu_head *head) {
    struct nz_fd_rule *rule = container_of(head, struct nz_fd_rule, rcu);
    unsigned long flags;

    spin_lock_irqsave(&nz_fd_free_lock, flags);
    list_add_tail(&rule->free_list, &nz_fd_free_queue);
    spin_unlock_irqrestore(&nz_fd_free_lock, flags);

    schedule_work(&nz_fd_free_work);
}

static void nz_fd_retire_rule_locked(struct nz_fd_rule *rule) {
    hash_del_rcu(&rule->hnode);
    atomic_dec(&nz_fd_rule_count);
    call_rcu(&rule->rcu, nz_fd_rule_free_rcu);
}

static void nz_fd_gc_dead_locked(void) {
    int bkt;
    struct hlist_node *tmp;
    struct nz_fd_rule *rule;

    hash_for_each_safe(nz_fd_ht, bkt, tmp, rule, hnode) {
        bool alive;

        rcu_read_lock();
        alive = rule->tgid_pid && pid_task(rule->tgid_pid, PIDTYPE_PID) != NULL;
        rcu_read_unlock();

        if (!alive) nz_fd_retire_rule_locked(rule);
    }
}

static void nz_fd_gc_work_fn(struct work_struct *work) {
    unsigned long flags;

    (void) work;
    if (!READ_ONCE(nz_fd_active)) return;

    if (atomic_read(&nz_fd_rule_count) > 0) {
        spin_lock_irqsave(&nz_fd_lock, flags);
        nz_fd_gc_dead_locked();
        spin_unlock_irqrestore(&nz_fd_lock, flags);
    }

    if (READ_ONCE(nz_fd_active) && atomic_read(&nz_fd_rule_count) > 0)
        schedule_delayed_work(&nz_fd_gc_work, NZ_FD_GC_INTERVAL);
}

void nz_fd_hide_on_exit(struct task_struct *task) {
    if (!READ_ONCE(nz_fd_active) || !task) return;
    if (atomic_read(&nz_fd_rule_count) == 0) return;

    /*
     * Defer briefly so multi-threaded processes keep their rules until the
     * entire thread group has exited and been reaped.
     */
    mod_delayed_work(system_wq, &nz_fd_gc_work, msecs_to_jiffies(100));
}

static int nz_fd_sanitize_peercred(pid_t tgid, unsigned int fd) {
    struct pid *pid_struct;
    struct task_struct *task;
    struct files_struct *files;
    struct file *file = NULL;
    struct socket *sock;
    struct sock *sk;
    const struct cred *new_cred, *old_cred;
    struct pid *new_pid, *old_pid;
    int err = 0;

    rcu_read_lock();
    pid_struct = find_vpid(tgid);
    task = pid_struct ? pid_task(pid_struct, PIDTYPE_PID) : NULL;
    if (task) get_task_struct(task);
    rcu_read_unlock();

    if (!task) return -ESRCH;

    task_lock(task);
    files = task->files;
    if (files) {
        spin_lock(&files->file_lock);
        file = files_lookup_fd_locked(files, fd);
        if (file && !get_file_rcu(file)) file = NULL;
        spin_unlock(&files->file_lock);
    }
    task_unlock(task);

    if (!file) {
        put_task_struct(task);
        return -EBADF;
    }

    sock = nz_compat_sock_from_file(file);
    if (!sock || !sock->sk) {
        fput(file);
        put_task_struct(task);
        return -ENOTSOCK;
    }

    sk = sock->sk;
    if (sk->sk_family != AF_UNIX) {
        fput(file);
        put_task_struct(task);
        return -EAFNOSUPPORT;
    }

    new_cred = nz_compat_get_task_cred(task);
    if (!new_cred) {
        fput(file);
        put_task_struct(task);
        return -ENOENT;
    }
    rcu_read_lock();
    new_pid = get_pid(task_tgid(task));
    rcu_read_unlock();

    spin_lock(&sk->sk_peer_lock);
    old_pid = sk->sk_peer_pid;
    old_cred = sk->sk_peer_cred;
    sk->sk_peer_pid = new_pid;
    sk->sk_peer_cred = new_cred;
    spin_unlock(&sk->sk_peer_lock);

    if (old_pid) put_pid(old_pid);
    if (old_cred) nz_compat_put_cred(old_cred);

    fput(file);
    put_task_struct(task);
    atomic64_inc(&nz_fd_sanitized);
    return err;
}

static int nz_fd_add_rule(pid_t tgid, unsigned int fd) {
    struct pid *pid_struct;
    struct pid *tgid_pid = NULL;
    struct task_struct *task;
    struct nz_fd_rule *rule, *cur;
    struct hlist_node *tmp;
    unsigned long flags;
    pid_t resolved_tgid = 0;

    if (tgid <= 0) return -EINVAL;

    rcu_read_lock();
    pid_struct = find_vpid(tgid);
    task = pid_struct ? pid_task(pid_struct, PIDTYPE_PID) : NULL;
    if (task) {
        resolved_tgid = task->tgid;
        tgid_pid = get_pid(task_tgid(task));
    }
    rcu_read_unlock();

    if (!task || !tgid_pid || resolved_tgid <= 0) {
        if (tgid_pid) put_pid(tgid_pid);
        return -ESRCH;
    }

    /* Sanitize SO_PEERCRED if the fd happens to be an AF_UNIX socket. */
    {
        int ret = nz_fd_sanitize_peercred(resolved_tgid, fd);
        if (ret != 0 && ret != -ENOTSOCK && ret != -EAFNOSUPPORT) {
            put_pid(tgid_pid);
            return ret;
        }
    }

    rule = kzalloc(sizeof(*rule), GFP_KERNEL);
    if (!rule) {
        put_pid(tgid_pid);
        return -ENOMEM;
    }

    rule->tgid = resolved_tgid;
    rule->tgid_pid = tgid_pid;
    rule->fd = fd;

    spin_lock_irqsave(&nz_fd_lock, flags);
    if (atomic_read(&nz_fd_rule_count) >= NZ_FD_MAX_RULES)
        nz_fd_gc_dead_locked();

    hash_for_each_possible_safe(nz_fd_ht, cur, tmp, hnode,
                                (u32) resolved_tgid) {
        if (cur->tgid == resolved_tgid && cur->fd == fd) {
            bool alive;

            rcu_read_lock();
            alive = cur->tgid_pid && pid_task(cur->tgid_pid, PIDTYPE_PID) != NULL;
            rcu_read_unlock();

            if (alive) {
                spin_unlock_irqrestore(&nz_fd_lock, flags);
                put_pid(tgid_pid);
                kfree(rule);
                return 0;
            }
            /* PID was reused before GC reaped the dead entry; retire the stale rule. */
            nz_fd_retire_rule_locked(cur);
        }
    }

    if (atomic_read(&nz_fd_rule_count) >= NZ_FD_MAX_RULES) {
        spin_unlock_irqrestore(&nz_fd_lock, flags);
        put_pid(tgid_pid);
        kfree(rule);
        return -ENOSPC;
    }

    hash_add_rcu(nz_fd_ht, &rule->hnode, (u32) resolved_tgid);
    atomic_inc(&nz_fd_rule_count);
    spin_unlock_irqrestore(&nz_fd_lock, flags);

    if (READ_ONCE(nz_fd_active))
        schedule_delayed_work(&nz_fd_gc_work, NZ_FD_GC_INTERVAL);
    return 0;
}

static void nz_fd_del_rule(pid_t tgid, unsigned int fd) {
    struct nz_fd_rule *rule;
    struct hlist_node *tmp;
    unsigned long flags;

    spin_lock_irqsave(&nz_fd_lock, flags);
    hash_for_each_possible_safe(nz_fd_ht, rule, tmp, hnode, (u32) tgid) {
        if (rule->tgid == tgid && rule->fd == fd)
            nz_fd_retire_rule_locked(rule);
    }
    spin_unlock_irqrestore(&nz_fd_lock, flags);
}

static void nz_fd_clear_pid(pid_t tgid) {
    struct nz_fd_rule *rule;
    struct hlist_node *tmp;
    unsigned long flags;

    spin_lock_irqsave(&nz_fd_lock, flags);
    hash_for_each_possible_safe(nz_fd_ht, rule, tmp, hnode, (u32) tgid) {
        if (rule->tgid == tgid) nz_fd_retire_rule_locked(rule);
    }
    spin_unlock_irqrestore(&nz_fd_lock, flags);
}

static void nz_fd_clear_all(void) {
    int bkt;
    struct hlist_node *tmp;
    struct nz_fd_rule *rule;
    unsigned long flags;

    spin_lock_irqsave(&nz_fd_lock, flags);
    hash_for_each_safe(nz_fd_ht, bkt, tmp, rule, hnode) {
        nz_fd_retire_rule_locked(rule);
    }
    spin_unlock_irqrestore(&nz_fd_lock, flags);
}

static int nz_fd_link_entry(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct dentry *dentry = (struct dentry *) regs->regs[0];
    struct path *path = (struct path *) regs->regs[1];
    struct nz_fd_probe_inst *inst = (struct nz_fd_probe_inst *) ri->data;
    struct dentry *dir_fd, *dir_pid, *dir_parent;
    struct nz_fd_rule *rule;
    unsigned int fd = 0;
    int tgid = 0;
    bool stats = READ_ONCE(nz_fd_probe_stats);
    u64 start_ns = 0;

    inst->hide = false;
    inst->path = NULL;

    if (!READ_ONCE(nz_fd_hide_enabled)) {
        if (stats) {
            atomic64_inc(&nz_fd_probe_calls);
            atomic64_inc(&nz_fd_skipped_disabled);
        }
        return 1;
    }
    if (atomic_read(&nz_fd_rule_count) == 0) {
        if (stats) {
            atomic64_inc(&nz_fd_probe_calls);
            atomic64_inc(&nz_fd_skipped_no_rule);
        }
        return 1;
    }
    if (stats) {
        start_ns = ktime_get_ns();
        atomic64_inc(&nz_fd_probe_calls);
    }
    if (!dentry || !path) {
        nz_fd_note_elapsed(start_ns);
        return 1;
    }

    if (kstrtouint(dentry->d_name.name, 10, &fd)) {
        nz_fd_note_elapsed(start_ns);
        return 1;
    }

    rcu_read_lock();
    dir_fd = READ_ONCE(dentry->d_parent);
    dir_pid = dir_fd ? READ_ONCE(dir_fd->d_parent) : NULL;
    if (!dir_fd || !dir_pid || strcmp(dir_fd->d_name.name, "fd") != 0 ||
        kstrtoint(dir_pid->d_name.name, 10, &tgid) || tgid <= 0) {
        if (stats) atomic64_inc(&nz_fd_skipped_not_fd_path);
        rcu_read_unlock();
        nz_fd_note_elapsed(start_ns);
        return 1;
    }

    /* Handle /proc/<tgid>/task/<tid>/fd/<fd> as well as /proc/<tgid>/fd/<fd>. */
    dir_parent = READ_ONCE(dir_pid->d_parent);
    if (dir_parent && strcmp(dir_parent->d_name.name, "task") == 0) {
        struct dentry *dir_tgid = READ_ONCE(dir_parent->d_parent);
        int real_tgid = 0;

        if (dir_tgid && !kstrtoint(dir_tgid->d_name.name, 10, &real_tgid) &&
            real_tgid > 0) {
            tgid = real_tgid;
        }
    }

    hash_for_each_possible_rcu(nz_fd_ht, rule, hnode, (u32) tgid) {
        if (rule->tgid == tgid && rule->fd == fd &&
            rule->tgid_pid && pid_task(rule->tgid_pid, PIDTYPE_PID) != NULL) {
            if (stats) {
                atomic64_inc(&nz_fd_probe_matches);
                atomic_set(&nz_fd_last_pid, current->tgid);
            }
            inst->hide = true;
            inst->path = path;
            rcu_read_unlock();
            nz_fd_note_elapsed(start_ns);
            return 0;
        }
    }
    rcu_read_unlock();
    nz_fd_note_elapsed(start_ns);
    return 1;
}

static int nz_fd_link_return(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct nz_fd_probe_inst *inst = (struct nz_fd_probe_inst *) ri->data;
    int ret;
    unsigned long flags;
    bool queued = false;

    if (!inst->hide) return 0;

    ret = (int) regs_return_value(regs);
    if (ret == 0 && inst->path && inst->path->mnt && inst->path->dentry) {
        /*
         * path_put() can call dput()->evict() and sleep; defer it out of the
         * atomic kretprobe handler via a preallocated ring and workqueue.
         */
        spin_lock_irqsave(&nz_fd_put_lock, flags);
        if (nz_fd_put_count < NZ_FD_PUT_RING_SIZE) {
            nz_fd_put_ring[nz_fd_put_head] = *inst->path;
            nz_fd_put_head = (nz_fd_put_head + 1) % NZ_FD_PUT_RING_SIZE;
            nz_fd_put_count++;
            inst->path->mnt = NULL;
            inst->path->dentry = NULL;
            queued = true;
        }
        spin_unlock_irqrestore(&nz_fd_put_lock, flags);

        if (queued) {
            schedule_work(&nz_fd_put_work);
            regs_set_return_value(regs, (unsigned long) -ENOENT);
            atomic64_inc(&nz_fd_hidden);
        } else {
            atomic64_inc(&nz_fd_put_dropped);
        }
    }
    return 0;
}

static struct kretprobe nz_fd_link_probe = {
    .entry_handler = nz_fd_link_entry,
    .handler = nz_fd_link_return,
    .data_size = sizeof(struct nz_fd_probe_inst),
    .maxactive = NZ_FD_MAXACTIVE,
    .kp.symbol_name = "proc_fd_link",
};

bool nz_fd_hide_is_probe_active(void) {
    return READ_ONCE(nz_fd_probe_active);
}

int nz_fd_hide_format_status(struct nz_strbuf *sb) {
    if (!READ_ONCE(nz_fd_active)) return -ENODEV;

    nz_sb_printf(sb, "enabled=%u\n", READ_ONCE(nz_fd_hide_enabled) ? 1 : 0);
    nz_sb_printf(sb, "probe_active=%u\n", nz_fd_probe_active ? 1 : 0);
    nz_sb_printf(sb, "rules=%d\n", atomic_read(&nz_fd_rule_count));
    nz_sb_printf(sb, "probe_calls=%llu\n", atomic64_read(&nz_fd_probe_calls));
    nz_sb_printf(sb, "probe_matches=%llu\n", atomic64_read(&nz_fd_probe_matches));
    nz_sb_printf(sb, "skipped_disabled=%llu\n",
                 atomic64_read(&nz_fd_skipped_disabled));
    nz_sb_printf(sb, "skipped_no_rule=%llu\n",
                 atomic64_read(&nz_fd_skipped_no_rule));
    nz_sb_printf(sb, "skipped_not_fd_path=%llu\n",
                 atomic64_read(&nz_fd_skipped_not_fd_path));
    nz_sb_printf(sb, "probe_stats=%u\n", READ_ONCE(nz_fd_probe_stats) ? 1 : 0);
    nz_sb_printf(sb, "probe_ns=%llu\n", atomic64_read(&nz_fd_probe_ns));
    nz_sb_printf(sb, "probe_total_us=%llu\n",
                 atomic64_read(&nz_fd_probe_total_us));
    nz_sb_printf(sb, "probe_max_us=%llu\n",
                 atomic64_read(&nz_fd_probe_max_us));
    nz_sb_printf(sb, "last_pid=%d\n", atomic_read(&nz_fd_last_pid));
    nz_sb_printf(sb, "hidden=%llu\n", atomic64_read(&nz_fd_hidden));
    nz_sb_printf(sb, "sanitized=%llu\n", atomic64_read(&nz_fd_sanitized));
    nz_sb_printf(sb, "put_dropped=%llu\n", atomic64_read(&nz_fd_put_dropped));
    nz_sb_printf(sb, "nmissed=%d\n", nz_fd_probe_active ? nz_fd_link_probe.nmissed : 0);
    nz_sb_printf(sb, "abi=1\n");
    return 0;
}

static int nz_fd_register_probe_locked(void) {
    int ret;

    if (nz_fd_probe_active) return 0;
    nz_fd_link_probe.kp.addr = NULL;
    nz_fd_link_probe.kp.flags = 0;
    ret = register_kretprobe(&nz_fd_link_probe);
    if (ret) {
        nz_fd_probe_active = false;
        nz_pr_warn("neozygisk_fd_hide: proc_fd_link kretprobe unavailable: %d\n",
                   ret);
        return ret;
    }
    nz_fd_probe_active = true;
    return 0;
}

static void nz_fd_unregister_probe_locked(void) {
    if (nz_fd_probe_active) {
        unregister_kretprobe(&nz_fd_link_probe);
        nz_fd_probe_active = false;
    }
}

int nz_fd_hide_handle_cmd(char *p) {
    char *tok;

    if (!READ_ONCE(nz_fd_active)) return -ENODEV;

    if (!strcmp(p, "on") || !strcmp(p, "enable=1")) {
        int reg_ret;

        mutex_lock(&nz_fd_probe_lock);
        reg_ret = nz_fd_register_probe_locked();
        WRITE_ONCE(nz_fd_hide_enabled, reg_ret == 0);
        mutex_unlock(&nz_fd_probe_lock);
        if (reg_ret) return reg_ret;
    } else if (!strcmp(p, "off") || !strcmp(p, "enable=0")) {
        mutex_lock(&nz_fd_probe_lock);
        WRITE_ONCE(nz_fd_hide_enabled, false);
        smp_mb();
        nz_fd_unregister_probe_locked();
        mutex_unlock(&nz_fd_probe_lock);
    } else if (!strcmp(p, "probe_stats on") || !strcmp(p, "probe_stats=1")) {
        WRITE_ONCE(nz_fd_probe_stats, true);
    } else if (!strcmp(p, "probe_stats off") || !strcmp(p, "probe_stats=0")) {
        WRITE_ONCE(nz_fd_probe_stats, false);
    } else if (!strcmp(p, "probe_stats reset")) {
        atomic64_set(&nz_fd_probe_calls, 0);
        atomic64_set(&nz_fd_probe_matches, 0);
        atomic64_set(&nz_fd_skipped_disabled, 0);
        atomic64_set(&nz_fd_skipped_no_rule, 0);
        atomic64_set(&nz_fd_skipped_not_fd_path, 0);
        atomic64_set(&nz_fd_probe_ns, 0);
        atomic64_set(&nz_fd_probe_total_us, 0);
        atomic64_set(&nz_fd_probe_max_us, 0);
        atomic_set(&nz_fd_last_pid, 0);
    } else if (!strcmp(p, "clear")) {
        nz_fd_clear_all();
    } else if (!strncmp(p, "clear_pid ", 10)) {
        int tgid = 0;
        if (kstrtoint(strim(p + 10), 10, &tgid) || tgid <= 0) return -EINVAL;
        nz_fd_clear_pid(tgid);
    } else if (!strncmp(p, "sanitize ", 9)) {
        int tgid = 0;
        unsigned int fd = 0;
        char *cursor = p + 9;
        int ret;

        tok = strsep(&cursor, " \t");
        if (!tok || kstrtoint(tok, 10, &tgid) || tgid <= 0) return -EINVAL;
        tok = strsep(&cursor, " \t");
        if (!tok || kstrtouint(tok, 10, &fd)) return -EINVAL;
        ret = nz_fd_sanitize_peercred(tgid, fd);
        if (ret) return ret;
    } else if (!strncmp(p, "add ", 4)) {
        int tgid = 0;
        unsigned int fd = 0;
        char *cursor = p + 4;
        int ret;

        tok = strsep(&cursor, " \t");
        if (!tok || kstrtoint(tok, 10, &tgid) || tgid <= 0) return -EINVAL;
        tok = strsep(&cursor, " \t");
        if (!tok || kstrtouint(tok, 10, &fd)) return -EINVAL;
        ret = nz_fd_add_rule(tgid, fd);
        if (ret) return ret;
    } else if (!strncmp(p, "del ", 4)) {
        int tgid = 0;
        unsigned int fd = 0;
        char *cursor = p + 4;

        tok = strsep(&cursor, " \t");
        if (!tok || kstrtoint(tok, 10, &tgid) || tgid <= 0) return -EINVAL;
        tok = strsep(&cursor, " \t");
        if (!tok || kstrtouint(tok, 10, &fd)) return -EINVAL;
        nz_fd_del_rule(tgid, fd);
    } else {
        return -EINVAL;
    }

    return 0;
}

int nz_fd_hide_init(void) {
    int ret;

    if (nz_fd_active) return 0;

    ret = nz_compat_fd_init();
    if (ret) return ret;

    hash_init(nz_fd_ht);
    INIT_WORK(&nz_fd_free_work, nz_fd_free_work_fn);
    INIT_WORK(&nz_fd_put_work, nz_fd_put_work_fn);
    INIT_DELAYED_WORK(&nz_fd_gc_work, nz_fd_gc_work_fn);
    nz_fd_put_head = 0;
    nz_fd_put_tail = 0;
    nz_fd_put_count = 0;

    if (READ_ONCE(nz_fd_hide_enabled)) {
        int reg_ret;

        mutex_lock(&nz_fd_probe_lock);
        reg_ret = nz_fd_register_probe_locked();
        if (reg_ret) WRITE_ONCE(nz_fd_hide_enabled, false);
        mutex_unlock(&nz_fd_probe_lock);
    }

    WRITE_ONCE(nz_fd_active, true);
    nz_pr_info("neozygisk_fd_hide: loaded, fd_hide=%u proc_probe=%u ctl=prctl\n",
               nz_fd_hide_enabled ? 1 : 0, nz_fd_probe_active ? 1 : 0);
    return 0;
}

void nz_fd_hide_exit(void) {
    if (!READ_ONCE(nz_fd_active)) return;

    WRITE_ONCE(nz_fd_active, false);
    smp_mb();

    mutex_lock(&nz_fd_probe_lock);
    nz_fd_unregister_probe_locked();
    mutex_unlock(&nz_fd_probe_lock);
    flush_work(&nz_fd_put_work);

    /* Cancel delayed GC only after all probes, tracepoints, and proc writers are gone. */
    cancel_delayed_work_sync(&nz_fd_gc_work);

    nz_fd_clear_all();
    rcu_barrier();
    flush_work(&nz_fd_free_work);

    nz_pr_info("neozygisk_fd_hide: unloaded\n");
}
