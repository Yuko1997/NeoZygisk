// SPDX-License-Identifier: GPL-2.0
/*
 * NeoZygisk lifecycle event source.
 *
 * Exposes sched_process_fork / sched_process_exec / sched_process_free as a
 * fixed-size event ring on /proc/neozygisk_lifecycle. The monitor opens the
 * file with O_NONBLOCK, polls it from its epoll loop, and uses the fork event
 * to seize an init child before it execs, which removes most of the
 * post-detach recovery window.
 *
 * The fork filter deliberately covers init and stub zygotes only. A zygote's
 * ordinary app forks are not reported: those processes are handled by the
 * Java zygote hooks, and seizing every app child would add a second, unrelated
 * injection path. Set track_zygote_forks=1 to include tracked zygote pids for
 * diagnostics on unusual boot chains.
 */

#include <linux/atomic.h>
#include <linux/binfmts.h>
#include <linux/cred.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/module.h>
#include <linux/pid.h>
#include <linux/poll.h>
#include <linux/proc_fs.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/tracepoint.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/wait.h>
#include <trace/events/sched.h>

#include "neozygisk_kernel.h"
#include "neozygisk_lifecycle_uapi.h"

#define NZ_LIFE_MAX_EVENTS 1024
#define NZ_LIFE_MAX_TRACKED 64
#define NZ_LIFE_READ_BATCH 32

struct nz_tracked_zygote {
    pid_t pid;
    u64 start_boottime;
};

static struct nz_lifecycle_event nz_ring[NZ_LIFE_MAX_EVENTS];
static u32 nz_head;
static u32 nz_tail;
static u32 nz_count;
static u64 nz_seq;
static DEFINE_SPINLOCK(nz_ring_lock);
static DECLARE_WAIT_QUEUE_HEAD(nz_wait);

static struct nz_tracked_zygote nz_tracked[NZ_LIFE_MAX_TRACKED];
static DEFINE_SPINLOCK(nz_tracked_lock);

static struct tracepoint *nz_fork_tp;
static struct tracepoint *nz_exec_tp;
static struct tracepoint *nz_free_tp;

static struct proc_dir_entry *nz_event_proc;
static struct proc_dir_entry *nz_status_proc;
static bool nz_lifecycle_active;

static atomic64_t nz_fork_events = ATOMIC64_INIT(0);
static atomic64_t nz_exec_events = ATOMIC64_INIT(0);
static atomic64_t nz_exit_events = ATOMIC64_INIT(0);
static atomic64_t nz_dropped = ATOMIC64_INIT(0);
static atomic64_t nz_track_dropped = ATOMIC64_INIT(0);

bool nz_lifecycle_enabled = true;
module_param_named(lifecycle, nz_lifecycle_enabled, bool, 0644);
MODULE_PARM_DESC(lifecycle, "Emit lifecycle events (default: true)");

static bool nz_track_zygote_forks;
module_param_named(track_zygote_forks, nz_track_zygote_forks, bool, 0644);
MODULE_PARM_DESC(track_zygote_forks, "Also report forks from tracked zygote pids (default: false)");

static_assert(sizeof(struct nz_lifecycle_event) == NZ_LIFECYCLE_EVENT_SIZE,
              "lifecycle event ABI size mismatch");

/* nz_tracked_lock must be held. */
static bool nz_is_tracked_locked(pid_t pid) {
    unsigned int i;

    for (i = 0; i < NZ_LIFE_MAX_TRACKED; i++) {
        if (nz_tracked[i].pid == pid) return true;
    }
    return false;
}

static void nz_track_locked(pid_t pid, u64 start_boottime) {
    int free_slot = -1;
    int i;

    if (pid <= 0) return;

    for (i = 0; i < NZ_LIFE_MAX_TRACKED; i++) {
        if (nz_tracked[i].pid == pid) {
            nz_tracked[i].start_boottime = start_boottime;
            return;
        }
        if (free_slot < 0 && nz_tracked[i].pid == 0) free_slot = i;
    }

    if (free_slot < 0) {
        atomic64_inc(&nz_track_dropped);
        return;
    }

    nz_tracked[free_slot].pid = pid;
    nz_tracked[free_slot].start_boottime = start_boottime;
}

static void nz_track(pid_t pid, u64 start_boottime) {
    unsigned long flags;

    spin_lock_irqsave(&nz_tracked_lock, flags);
    nz_track_locked(pid, start_boottime);
    spin_unlock_irqrestore(&nz_tracked_lock, flags);
}

static bool nz_untrack(pid_t pid, u64 start_boottime) {
    unsigned long flags;
    bool removed = false;
    int i;

    spin_lock_irqsave(&nz_tracked_lock, flags);
    for (i = 0; i < NZ_LIFE_MAX_TRACKED; i++) {
        if (nz_tracked[i].pid != pid) continue;
        if (start_boottime && nz_tracked[i].start_boottime != start_boottime) continue;
        nz_tracked[i].pid = 0;
        nz_tracked[i].start_boottime = 0;
        removed = true;
        break;
    }
    spin_unlock_irqrestore(&nz_tracked_lock, flags);
    return removed;
}

static bool nz_is_zygote_exec(const char *filename) {
    if (!filename) return false;
    if (!strncmp(filename, "/system/bin/zygote", 18)) return true;
    if (strstr(filename, "stub_zygote")) return true;
    if (strstr(filename, "app_zygote")) return true;
    return false;
}

static void nz_emit(u16 type, struct task_struct *task, struct task_struct *parent, u32 old_pid,
                    const char *filename) {
    struct nz_lifecycle_event event = {};
    const struct cred *cred;
    unsigned long flags;
    bool wake = false;

    event.magic = NZ_LIFECYCLE_ABI_MAGIC;
    event.version = NZ_LIFECYCLE_ABI_VERSION;
    event.type = type;
    event.ts_ns = ktime_get_ns();
    event.pid = task->pid;
    event.tgid = task->tgid;
    event.ppid = parent ? parent->pid : 0;
    event.old_pid = old_pid;
    memcpy(event.comm, task->comm, TASK_COMM_LEN);
    if (parent) memcpy(event.parent_comm, parent->comm, TASK_COMM_LEN);
    if (filename) strscpy(event.filename, filename, sizeof(event.filename));

    if (type != NZ_LIFECYCLE_EVENT_EXIT) {
        rcu_read_lock();
        cred = __task_cred(task);
        if (cred) {
            event.uid = from_kuid_munged(&init_user_ns, cred->uid);
            event.gid = from_kgid_munged(&init_user_ns, cred->gid);
        }
        rcu_read_unlock();
    }

    spin_lock_irqsave(&nz_ring_lock, flags);
    if (nz_count == NZ_LIFE_MAX_EVENTS) {
        nz_tail = (nz_tail + 1) % NZ_LIFE_MAX_EVENTS;
        nz_count--;
        atomic64_inc(&nz_dropped);
    }
    event.seq = ++nz_seq;
    nz_ring[nz_head] = event;
    nz_head = (nz_head + 1) % NZ_LIFE_MAX_EVENTS;
    nz_count++;
    if (nz_count == 1) wake = true;
    spin_unlock_irqrestore(&nz_ring_lock, flags);

    if (wake) wake_up_interruptible(&nz_wait);
}

static void nz_on_fork(void *data, struct task_struct *parent, struct task_struct *child) {
    bool lifecycle_parent;

    (void) data;

    if (!READ_ONCE(nz_lifecycle_enabled)) return;
    if (child->pid != child->tgid) return;

    lifecycle_parent = parent->pid == 1 || strstr(parent->comm, "stub_zygote") != NULL;
    if (!lifecycle_parent && READ_ONCE(nz_track_zygote_forks)) {
        unsigned long flags;

        spin_lock_irqsave(&nz_tracked_lock, flags);
        lifecycle_parent = nz_is_tracked_locked(parent->pid);
        spin_unlock_irqrestore(&nz_tracked_lock, flags);
    }
    if (!lifecycle_parent) return;

    nz_emit(NZ_LIFECYCLE_EVENT_FORK, child, parent, 0, NULL);
    atomic64_inc(&nz_fork_events);
}

static void nz_on_exec(void *data, struct task_struct *task, pid_t old_pid,
                       struct linux_binprm *bprm) {
    const char *filename = bprm ? bprm->filename : NULL;

    (void) data;

    if (!READ_ONCE(nz_lifecycle_enabled) || !nz_is_zygote_exec(filename)) return;

    nz_track(task->pid, task->start_boottime);
    nz_emit(NZ_LIFECYCLE_EVENT_EXEC, task, NULL, (u32) old_pid, filename);
    atomic64_inc(&nz_exec_events);
}

static void nz_on_free(void *data, struct task_struct *task) {
    (void) data;

    if (!READ_ONCE(nz_lifecycle_enabled) || task->pid != task->tgid) return;
    if (!nz_untrack(task->pid, task->start_boottime)) return;

    nz_emit(NZ_LIFECYCLE_EVENT_EXIT, task, NULL, 0, NULL);
    atomic64_inc(&nz_exit_events);
}

static void nz_on_fork_probe(void *data, struct task_struct *parent,
                            struct task_struct *child) {
    nz_on_fork(data, parent, child);
}

static void nz_on_exec_probe(void *data, struct task_struct *task,
                             pid_t old_pid, struct linux_binprm *bprm) {
    nz_on_exec(data, task, old_pid, bprm);
}

static void nz_on_free_probe(void *data, struct task_struct *task) {
    nz_on_free(data, task);
}

static void nz_tp_find(struct tracepoint *tp, void *priv);

struct nz_tp_lookup {
    const char *name;
    struct tracepoint *tp;
};


static void nz_tp_find(struct tracepoint *tp, void *priv) {
    struct nz_tp_lookup *lookup = priv;

    if (!lookup->tp && tp->name && !strcmp(tp->name, lookup->name)) lookup->tp = tp;
}

static struct tracepoint *nz_lookup_tracepoint(const char *name) {
    struct nz_tp_lookup lookup = {
        .name = name,
    };

    for_each_kernel_tracepoint(nz_tp_find, &lookup);
    return lookup.tp;
}

static int nz_register(struct tracepoint **slot, const char *name, void *probe) {
    struct tracepoint *tp;
    int ret;

    tp = nz_lookup_tracepoint(name);
    if (!tp) return -ENOENT;

    ret = tracepoint_probe_register(tp, probe, NULL);
    if (ret) return ret;

    *slot = tp;
    return 0;
}

static void nz_unregister(struct tracepoint **slot, void *probe) {
    int ret;

    if (!*slot) return;

    ret = tracepoint_probe_unregister(*slot, probe, NULL);
    if (ret) {
        pr_emerg("neozygisk_lifecycle: tracepoint unregister failed: %d; "
                 "refusing to unload, reboot required\n", ret);
        while (1) msleep(1000);
    }

    *slot = NULL;
}

static bool nz_has_events(void) { return READ_ONCE(nz_count) != 0; }

static int nz_event_open(struct inode *inode, struct file *file) {
    int ret;

    if (!try_module_get(THIS_MODULE)) return -ENODEV;
    ret = nonseekable_open(inode, file);
    if (ret) module_put(THIS_MODULE);
    return ret;
}

static int nz_event_release(struct inode *inode, struct file *file) {
    (void) inode;
    (void) file;
    module_put(THIS_MODULE);
    return 0;
}

static ssize_t nz_event_read(struct file *file, char __user *buffer, size_t length,
                             loff_t *offset) {
    struct nz_lifecycle_event *batch;
    size_t wanted;
    unsigned int copied = 0;
    unsigned long flags;
    ssize_t ret;

    (void) offset;

    if (length < sizeof(struct nz_lifecycle_event)) return -EINVAL;

    wanted = min_t(size_t, length / sizeof(struct nz_lifecycle_event), NZ_LIFE_READ_BATCH);
    if (!wanted) return -EINVAL;

    if (!nz_has_events()) {
        if (file->f_flags & O_NONBLOCK) return -EAGAIN;
        if (wait_event_interruptible(nz_wait, nz_has_events())) return -ERESTARTSYS;
    }

    batch = kmalloc_array(wanted, sizeof(*batch), GFP_KERNEL);
    if (!batch) return -ENOMEM;

    spin_lock_irqsave(&nz_ring_lock, flags);
    while (copied < wanted && nz_count) {
        batch[copied++] = nz_ring[nz_tail];
        nz_tail = (nz_tail + 1) % NZ_LIFE_MAX_EVENTS;
        nz_count--;
    }
    spin_unlock_irqrestore(&nz_ring_lock, flags);

    if (!copied) {
        kfree(batch);
        return -EAGAIN;
    }

    ret = copy_to_user(buffer, batch, copied * sizeof(struct nz_lifecycle_event));
    kfree(batch);
    if (ret) return -EFAULT;

    return copied * sizeof(struct nz_lifecycle_event);
}

static __poll_t nz_event_poll(struct file *file, poll_table *wait) {
    __poll_t mask = 0;

    poll_wait(file, &nz_wait, wait);
    if (nz_has_events()) mask |= EPOLLIN | EPOLLRDNORM;
    return mask;
}

static void nz_track_pid_command(pid_t pid) {
    struct task_struct *task;
    u64 start_boottime = 0;

    rcu_read_lock();
    task = pid_task(find_vpid(pid), PIDTYPE_PID);
    if (task) start_boottime = task->start_boottime;
    rcu_read_unlock();

    if (start_boottime) nz_track(pid, start_boottime);
}

static ssize_t nz_event_write(struct file *file, const char __user *buffer, size_t length,
                              loff_t *offset) {
    char command[64];
    pid_t pid;
    size_t copied;

    (void) file;
    (void) offset;

    if (length >= sizeof(command)) return -EINVAL;

    copied = length;
    if (copy_from_user(command, buffer, copied)) return -EFAULT;
    command[copied] = '\0';
    strim(command);

    if (!strcmp(command, "on")) {
        WRITE_ONCE(nz_lifecycle_enabled, true);
    } else if (!strcmp(command, "off")) {
        WRITE_ONCE(nz_lifecycle_enabled, false);
    } else if (!strcmp(command, "clear")) {
        unsigned long flags;

        spin_lock_irqsave(&nz_ring_lock, flags);
        nz_head = 0;
        nz_tail = 0;
        nz_count = 0;
        spin_unlock_irqrestore(&nz_ring_lock, flags);
    } else if (sscanf(command, "track %d", &pid) == 1) {
        if (pid <= 1) return -EINVAL;
        nz_track_pid_command(pid);
    } else if (sscanf(command, "untrack %d", &pid) == 1) {
        if (pid <= 0) return -EINVAL;
        nz_untrack(pid, 0);
    } else {
        return -EINVAL;
    }

    return length;
}

static const struct proc_ops nz_event_ops = {
    .proc_open = nz_event_open,
    .proc_read = nz_event_read,
    .proc_write = nz_event_write,
    .proc_lseek = no_llseek,
    .proc_poll = nz_event_poll,
    .proc_release = nz_event_release,
};

static int nz_status_show(struct seq_file *m, void *v) {
    struct nz_tracked_zygote tracked[8];
    unsigned int tracked_total = 0;
    unsigned int tracked_count;
    unsigned long flags;
    unsigned int i;

    (void) v;

    spin_lock_irqsave(&nz_tracked_lock, flags);
    for (i = 0, tracked_count = 0; i < NZ_LIFE_MAX_TRACKED; i++) {
        tracked_total++;
        if (!nz_tracked[i].pid) continue;
        if (tracked_count == ARRAY_SIZE(tracked)) continue;
        tracked[tracked_count++] = nz_tracked[i];
    }
    spin_unlock_irqrestore(&nz_tracked_lock, flags);

    seq_printf(m, "state=loaded\n");
    seq_printf(m, "enabled=%u\n", READ_ONCE(nz_lifecycle_enabled) ? 1 : 0);
    seq_printf(m, "track_zygote_forks=%u\n", READ_ONCE(nz_track_zygote_forks) ? 1 : 0);
    seq_printf(m, "fork_events=%llu\n", atomic64_read(&nz_fork_events));
    seq_printf(m, "exec_events=%llu\n", atomic64_read(&nz_exec_events));
    seq_printf(m, "exit_events=%llu\n", atomic64_read(&nz_exit_events));
    seq_printf(m, "dropped=%llu\n", atomic64_read(&nz_dropped));
    seq_printf(m, "track_dropped=%llu\n", atomic64_read(&nz_track_dropped));
    seq_printf(m, "pending=%u\n", READ_ONCE(nz_count));
    seq_printf(m, "tracked=%u\n", tracked_total);
    for (i = 0; i < tracked_count; i++) seq_printf(m, "tracked_pid=%d\n", tracked[i].pid);
    if (tracked_total > tracked_count)
        seq_printf(m, "tracked_truncated=1\n");
    seq_printf(m, "abi=1\n");
    return 0;
}

static int nz_status_open(struct inode *inode, struct file *file) {
    int ret;

    if (!try_module_get(THIS_MODULE)) return -ENODEV;
    ret = single_open(file, nz_status_show, NULL);
    if (ret) module_put(THIS_MODULE);
    return ret;
}

static int nz_status_release(struct inode *inode, struct file *file) {
    const int ret = single_release(inode, file);

    module_put(THIS_MODULE);
    return ret;
}

static const struct proc_ops nz_status_ops = {
    .proc_open = nz_status_open,
    .proc_read = seq_read,
    .proc_lseek = seq_lseek,
    .proc_release = nz_status_release,
};

int nz_lifecycle_init(void) {
    int ret;

    if (nz_lifecycle_active) return 0;

    nz_event_proc = proc_create("neozygisk_lifecycle", 0600, NULL, &nz_event_ops);
    if (!nz_event_proc) {
        pr_err("neozygisk_lifecycle: cannot create event proc entry\n");
        return -ENOMEM;
    }

    nz_status_proc = proc_create("neozygisk_lifecycle_status", 0400, NULL, &nz_status_ops);
    if (!nz_status_proc) {
        pr_err("neozygisk_lifecycle: cannot create status proc entry\n");
        proc_remove(nz_event_proc);
        nz_event_proc = NULL;
        return -ENOMEM;
    }

    ret = nz_register(&nz_fork_tp, "sched_process_fork", nz_on_fork_probe);
    if (ret) {
        pr_err("neozygisk_lifecycle: fork tracepoint failed: %d\n", ret);
        goto err_proc;
    }

    ret = nz_register(&nz_exec_tp, "sched_process_exec", nz_on_exec_probe);
    if (ret) {
        pr_err("neozygisk_lifecycle: exec tracepoint failed: %d\n", ret);
        goto err_fork;
    }

    ret = nz_register(&nz_free_tp, "sched_process_free", nz_on_free_probe);
    if (ret) pr_warn("neozygisk_lifecycle: free tracepoint unavailable: %d\n", ret);

    nz_lifecycle_active = true;
    pr_info("neozygisk_lifecycle: loaded, events=/proc/neozygisk_lifecycle\n");
    return 0;

err_fork:
    nz_unregister(&nz_fork_tp, nz_on_fork_probe);
    tracepoint_synchronize_unregister();
err_proc:
    proc_remove(nz_status_proc);
    proc_remove(nz_event_proc);
    nz_status_proc = NULL;
    nz_event_proc = NULL;
    return ret;
}

void nz_lifecycle_exit(void) {
    if (!nz_lifecycle_active) return;

    nz_unregister(&nz_free_tp, nz_on_free_probe);
    nz_unregister(&nz_exec_tp, nz_on_exec_probe);
    nz_unregister(&nz_fork_tp, nz_on_fork_probe);
    tracepoint_synchronize_unregister();
    proc_remove(nz_status_proc);
    proc_remove(nz_event_proc);
    nz_status_proc = NULL;
    nz_event_proc = NULL;
    nz_lifecycle_active = false;
    pr_info("neozygisk_lifecycle: unloaded\n");
}
