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
 *   /proc/soc_info/io_stat
 *
 * Commands accepted by write():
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
#include <linux/list.h>
#include <linux/module.h>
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

static atomic_t nz_fd_rule_count = ATOMIC_INIT(0);
static atomic64_t nz_fd_hidden = ATOMIC64_INIT(0);
static atomic64_t nz_fd_sanitized = ATOMIC64_INIT(0);
static atomic64_t nz_fd_put_dropped = ATOMIC64_INIT(0);
static bool nz_fd_active;
static bool nz_fd_probe_active;
static struct proc_dir_entry *nz_fd_proc;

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
        for (i = 0; i < n; i++) path_put(&batch[i]);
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

    sock = sock_from_file(file);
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

    new_cred = get_task_cred(task);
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
    if (old_cred) put_cred(old_cred);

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

    inst->hide = false;
    inst->path = NULL;

    if (!READ_ONCE(nz_fd_hide_enabled)) return 1;
    if (atomic_read(&nz_fd_rule_count) == 0) return 1;
    if (!dentry || !path) return 1;

    if (kstrtouint(dentry->d_name.name, 10, &fd)) return 1;

    rcu_read_lock();
    dir_fd = READ_ONCE(dentry->d_parent);
    dir_pid = dir_fd ? READ_ONCE(dir_fd->d_parent) : NULL;
    if (!dir_fd || !dir_pid || strcmp(dir_fd->d_name.name, "fd") != 0 ||
        kstrtoint(dir_pid->d_name.name, 10, &tgid) || tgid <= 0) {
        rcu_read_unlock();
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
            inst->hide = true;
            inst->path = path;
            rcu_read_unlock();
            return 0;
        }
    }
    rcu_read_unlock();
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

static int nz_fd_proc_show(struct seq_file *m, void *v) {
    (void) v;

    seq_printf(m, "enabled=%u\n", READ_ONCE(nz_fd_hide_enabled) ? 1 : 0);
    seq_printf(m, "probe_active=%u\n", nz_fd_probe_active ? 1 : 0);
    seq_printf(m, "rules=%d\n", atomic_read(&nz_fd_rule_count));
    seq_printf(m, "hidden=%llu\n", atomic64_read(&nz_fd_hidden));
    seq_printf(m, "sanitized=%llu\n", atomic64_read(&nz_fd_sanitized));
    seq_printf(m, "put_dropped=%llu\n", atomic64_read(&nz_fd_put_dropped));
    seq_printf(m, "nmissed=%d\n", nz_fd_probe_active ? nz_fd_link_probe.nmissed : 0);
    seq_printf(m, "abi=1\n");
    return 0;
}

static int nz_fd_proc_open(struct inode *inode, struct file *file) {
    int ret;

    (void) inode;
    if (!nz_module_get()) return -ENODEV;
    ret = single_open(file, nz_fd_proc_show, NULL);
    if (ret) nz_module_put();
    return ret;
}

static int nz_fd_proc_release(struct inode *inode, struct file *file) {
    const int ret = single_release(inode, file);

    (void) inode;
    nz_module_put();
    return ret;
}

static ssize_t nz_fd_proc_write(struct file *file, const char __user *buf,
                                size_t count, loff_t *ppos) {
    char command[96];
    char *p, *tok;
    size_t len;

    (void) file;
    (void) ppos;

    if (count == 0 || count >= sizeof(command)) return -EINVAL;
    len = count;
    if (copy_from_user(command, buf, len)) return -EFAULT;
    command[len] = '\0';
    p = strim(command);

    if (!strcmp(p, "on") || !strcmp(p, "enable=1")) {
        WRITE_ONCE(nz_fd_hide_enabled, true);
    } else if (!strcmp(p, "off") || !strcmp(p, "enable=0")) {
        WRITE_ONCE(nz_fd_hide_enabled, false);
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

    return count;
}

static const struct proc_ops nz_fd_proc_ops = {
    .proc_open = nz_fd_proc_open,
    .proc_read = seq_read,
    .proc_lseek = seq_lseek,
    .proc_release = nz_fd_proc_release,
    .proc_write = nz_fd_proc_write,
};

int nz_fd_hide_init(void) {
    int ret;

    if (nz_fd_active) return 0;

    hash_init(nz_fd_ht);
    INIT_WORK(&nz_fd_free_work, nz_fd_free_work_fn);
    INIT_WORK(&nz_fd_put_work, nz_fd_put_work_fn);
    INIT_DELAYED_WORK(&nz_fd_gc_work, nz_fd_gc_work_fn);
    nz_fd_put_head = 0;
    nz_fd_put_tail = 0;
    nz_fd_put_count = 0;

    nz_fd_proc = proc_create("io_stat", 0600, nz_proc_root, &nz_fd_proc_ops);
    if (!nz_fd_proc) {
        nz_pr_err("neozygisk_fd_hide: failed to create proc entry\n");
        return -ENOMEM;
    }

    ret = register_kretprobe(&nz_fd_link_probe);
    if (ret) {
        nz_fd_probe_active = false;
        nz_pr_warn("neozygisk_fd_hide: proc_fd_link kretprobe unavailable: %d\n", ret);
    } else {
        nz_fd_probe_active = true;
    }

    WRITE_ONCE(nz_fd_active, true);
    nz_pr_info("neozygisk_fd_hide: loaded, fd_hide=%u proc_probe=%u control=/proc/soc_info/io_stat\n",
               nz_fd_hide_enabled ? 1 : 0, nz_fd_probe_active ? 1 : 0);
    return 0;
}

void nz_fd_hide_exit(void) {
    if (!READ_ONCE(nz_fd_active)) return;

    WRITE_ONCE(nz_fd_active, false);
    smp_mb();

    if (nz_fd_probe_active) {
        unregister_kretprobe(&nz_fd_link_probe);
        nz_fd_probe_active = false;
    }
    flush_work(&nz_fd_put_work);
    proc_remove(nz_fd_proc);
    nz_fd_proc = NULL;

    /* Cancel delayed GC only after all probes, tracepoints, and proc writers are gone. */
    cancel_delayed_work_sync(&nz_fd_gc_work);

    nz_fd_clear_all();
    rcu_barrier();
    flush_work(&nz_fd_free_work);

    nz_pr_info("neozygisk_fd_hide: unloaded\n");
}
