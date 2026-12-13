// SPDX-License-Identifier: GPL-2.0
/*
 * NeoZygisk VMA-hide LKM.
 *
 * Spoof or filter /proc/<pid>/maps and /proc/<pid>/smaps for registered
 * (tgid, [start, end)) ranges without touching vm_area_struct, mmap_lock,
 * or page tables.
 *
 * Control interface:
 *   /proc/soc_info/mem_info
 *
 * Commands accepted by write():
 *   on | enable=1
 *   off | enable=0
 *   add <tgid> <start_hex> <end_hex> <anon|hide> [label]
 *   del <tgid> <start_hex> <end_hex>
 *   clear_pid <tgid>
 *   clear
 */

#include <linux/atomic.h>
#include <linux/hashtable.h>
#include <linux/kprobes.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/module.h>
#include <linux/pid.h>
#include <linux/proc_fs.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/workqueue.h>

#include "neozygisk_kernel.h"

#define NZ_VMA_MAXACTIVE 128
#define NZ_VMA_MAX_RULES 512
#define NZ_VMA_HT_BITS 6
#define NZ_VMA_LABEL_LEN 64
#define NZ_VMA_MAPS_PAD_COL 73
#define NZ_VMA_GC_INTERVAL (5 * HZ)

enum nz_vma_mode {
    NZ_VMA_MODE_ANON = 0,
    NZ_VMA_MODE_HIDE = 1,
};

struct nz_vma_rule {
    struct hlist_node hnode;
    struct list_head free_list;
    struct rcu_head rcu;
    pid_t tgid;
    struct mm_struct *mm;
    unsigned long start;
    unsigned long end;
    enum nz_vma_mode mode;
    char label[NZ_VMA_LABEL_LEN];
};

struct nz_vma_probe_inst {
    bool matched;
    struct seq_file *m;
    size_t prev_count;
    enum nz_vma_mode mode;
    char label[NZ_VMA_LABEL_LEN];
};

bool nz_vma_hide_enabled;
module_param_named(vma_hide, nz_vma_hide_enabled, bool, 0600);
MODULE_PARM_DESC(vma_hide, "Hide or spoof registered VMAs in proc maps (default: false)");

static DEFINE_HASHTABLE(nz_vma_ht, NZ_VMA_HT_BITS);
static DEFINE_SPINLOCK(nz_vma_lock);
static LIST_HEAD(nz_vma_free_queue);
static DEFINE_SPINLOCK(nz_vma_free_lock);
static struct work_struct nz_vma_free_work;
static struct delayed_work nz_vma_gc_work;

static atomic_t nz_vma_rule_count = ATOMIC_INIT(0);
static atomic64_t nz_vma_spoofed = ATOMIC64_INIT(0);
static atomic64_t nz_vma_hidden = ATOMIC64_INIT(0);
static bool nz_vma_active;
static bool nz_vma_probe_active;
static bool nz_smap_probe_active;
static struct proc_dir_entry *nz_vma_proc;

static void nz_vma_free_work_fn(struct work_struct *work) {
    LIST_HEAD(local);
    struct nz_vma_rule *rule, *tmp;
    unsigned long flags;

    (void) work;

    spin_lock_irqsave(&nz_vma_free_lock, flags);
    list_splice_init(&nz_vma_free_queue, &local);
    spin_unlock_irqrestore(&nz_vma_free_lock, flags);

    list_for_each_entry_safe(rule, tmp, &local, free_list) {
        list_del(&rule->free_list);
        if (rule->mm) mmdrop(rule->mm);
        kfree(rule);
    }
}

static void nz_vma_rule_rcu_cb(struct rcu_head *head) {
    struct nz_vma_rule *rule = container_of(head, struct nz_vma_rule, rcu);
    unsigned long flags;

    spin_lock_irqsave(&nz_vma_free_lock, flags);
    list_add_tail(&rule->free_list, &nz_vma_free_queue);
    spin_unlock_irqrestore(&nz_vma_free_lock, flags);

    schedule_work(&nz_vma_free_work);
}

static void nz_vma_retire_rule_locked(struct nz_vma_rule *rule) {
    hash_del_rcu(&rule->hnode);
    atomic_dec(&nz_vma_rule_count);
    call_rcu(&rule->rcu, nz_vma_rule_rcu_cb);
}

static void nz_vma_gc_dead_locked(void) {
    int bkt;
    struct hlist_node *tmp;
    struct nz_vma_rule *rule;

    hash_for_each_safe(nz_vma_ht, bkt, tmp, rule, hnode) {
        if (!rule->mm || atomic_read(&rule->mm->mm_users) == 0)
            nz_vma_retire_rule_locked(rule);
    }
}

static void nz_vma_gc_work_fn(struct work_struct *work) {
    unsigned long flags;

    (void) work;
    if (!READ_ONCE(nz_vma_active)) return;

    if (atomic_read(&nz_vma_rule_count) > 0) {
        spin_lock_irqsave(&nz_vma_lock, flags);
        nz_vma_gc_dead_locked();
        spin_unlock_irqrestore(&nz_vma_lock, flags);
    }

    if (READ_ONCE(nz_vma_active) && atomic_read(&nz_vma_rule_count) > 0)
        schedule_delayed_work(&nz_vma_gc_work, NZ_VMA_GC_INTERVAL);
}

void nz_vma_hide_on_exit(struct task_struct *task) {
    if (!READ_ONCE(nz_vma_active) || !task) return;
    if (atomic_read(&nz_vma_rule_count) == 0) return;

    /*
     * Defer retirement briefly and check mm_users == 0 so multi-threaded
     * processes are not stripped when only the thread-group leader exits.
     */
    mod_delayed_work(system_wq, &nz_vma_gc_work, msecs_to_jiffies(100));
}

static bool nz_vma_seq_is_smaps(const struct seq_file *m) {
    if (!m || !m->file || !m->file->f_path.dentry) return false;
    return strcmp(m->file->f_path.dentry->d_name.name, "smaps") == 0;
}

static bool nz_vma_match_rcu(struct vm_area_struct *vma,
                             enum nz_vma_mode *mode_out,
                             char *label_out,
                             size_t label_cap) {
    struct nz_vma_rule *rule;
    bool matched = false;

    rcu_read_lock();
    hash_for_each_possible_rcu(nz_vma_ht, rule, hnode,
                               (unsigned long) vma->vm_mm) {
        if (rule->mm == vma->vm_mm && vma->vm_start < rule->end &&
            rule->start < vma->vm_end) {
            *mode_out = rule->mode;
            if (label_out && label_cap)
                strscpy(label_out, rule->label, label_cap);
            matched = true;
            break;
        }
    }
    rcu_read_unlock();
    return matched;
}

static int nz_vma_show_entry(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct seq_file *m = (struct seq_file *) regs->regs[0];
    struct vm_area_struct *vma = (struct vm_area_struct *) regs->regs[1];
    struct nz_vma_probe_inst *inst = (struct nz_vma_probe_inst *) ri->data;

    inst->matched = false;

    if (!READ_ONCE(nz_vma_hide_enabled)) return 1;
    if (atomic_read(&nz_vma_rule_count) == 0) return 1;
    if (!m || !vma || !vma->vm_mm) return 1;

    if (!nz_vma_match_rcu(vma, &inst->mode, inst->label, sizeof(inst->label)))
        return 1;

    /*
     * When show_smap probe is active, let nz_smap_show_return omit the entire
     * smaps entry (header + Size/Rss/.../VmFlags) at the end of show_smap().
     */
    if (inst->mode == NZ_VMA_MODE_HIDE && nz_smap_probe_active &&
        nz_vma_seq_is_smaps(m))
        return 1;

    inst->matched = true;
    inst->m = m;
    inst->prev_count = m->count;
    return 0;
}

static int nz_vma_show_return(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct nz_vma_probe_inst *inst = (struct nz_vma_probe_inst *) ri->data;
    struct seq_file *m;
    char *line;
    size_t len;
    size_t prefix_len = 0;
    int spaces = 0;
    size_t i;
    bool keep_header_for_smaps = false;

    (void) regs;

    if (!inst->matched) return 0;
    m = inst->m;
    if (!m || !m->buf || seq_has_overflowed(m) || m->count <= inst->prev_count)
        return 0;

    if (inst->mode == NZ_VMA_MODE_HIDE) {
        if (!nz_smap_probe_active && nz_vma_seq_is_smaps(m)) {
            /*
             * Fallback if show_smap probe is unavailable: never delete only the
             * header line in smaps (which would leave orphaned Size/Rss lines).
             * Downgrade to an anonymous header instead.
             */
            keep_header_for_smaps = true;
            inst->label[0] = '\0';
        } else {
            m->count = inst->prev_count;
            atomic64_inc(&nz_vma_hidden);
            return 0;
        }
    }

    line = m->buf + inst->prev_count;
    len = m->count - inst->prev_count;

    /* Locate end of "<start>-<end> <perms> <offset> " (3rd space). */
    for (i = 0; i < len; i++) {
        if (line[i] == ' ') {
            spaces++;
            if (spaces == 3) {
                prefix_len = i + 1;
                break;
            }
        }
    }
    if (!prefix_len) return 0;

    {
        char tail[NZ_VMA_MAPS_PAD_COL + NZ_VMA_LABEL_LEN + 32];
        size_t pos = 0;
        size_t cur_col;
        size_t pad;

        memcpy(tail + pos, "00:00 0", 7);
        pos += 7;

        if (!keep_header_for_smaps && inst->label[0] != '\0') {
            cur_col = prefix_len + pos;
            pad = cur_col < NZ_VMA_MAPS_PAD_COL ? (NZ_VMA_MAPS_PAD_COL - cur_col) : 1;
            if (pos + pad + 8 + strlen(inst->label) + 2 >= sizeof(tail)) return 0;
            memset(tail + pos, ' ', pad);
            pos += pad;
            pos += scnprintf(tail + pos, sizeof(tail) - pos, "[anon:%s]\n",
                             inst->label);
        } else {
            tail[pos++] = '\n';
        }

        if (inst->prev_count + prefix_len + pos >= m->size) {
            m->count = m->size;
            return 0;
        }

        memcpy(line + prefix_len, tail, pos);
        m->count = inst->prev_count + prefix_len + pos;
        atomic64_inc(&nz_vma_spoofed);
    }

    return 0;
}

static int nz_smap_show_entry(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct seq_file *m = (struct seq_file *) regs->regs[0];
    struct vm_area_struct *vma = (struct vm_area_struct *) regs->regs[1];
    struct nz_vma_probe_inst *inst = (struct nz_vma_probe_inst *) ri->data;
    enum nz_vma_mode mode;

    inst->matched = false;

    if (!READ_ONCE(nz_vma_hide_enabled)) return 1;
    if (atomic_read(&nz_vma_rule_count) == 0) return 1;
    if (!m || !vma || !vma->vm_mm) return 1;

    if (!nz_vma_match_rcu(vma, &mode, NULL, 0)) return 1;
    if (mode != NZ_VMA_MODE_HIDE) return 1;

    inst->matched = true;
    inst->m = m;
    inst->prev_count = m->count;
    inst->mode = mode;
    return 0;
}

static int nz_smap_show_return(struct kretprobe_instance *ri, struct pt_regs *regs) {
    struct nz_vma_probe_inst *inst = (struct nz_vma_probe_inst *) ri->data;
    struct seq_file *m;

    (void) regs;

    if (!inst->matched) return 0;
    m = inst->m;
    if (!m || !m->buf || seq_has_overflowed(m) || m->count <= inst->prev_count)
        return 0;

    m->count = inst->prev_count;
    atomic64_inc(&nz_vma_hidden);
    return 0;
}

static struct kretprobe nz_vma_probe = {
    .entry_handler = nz_vma_show_entry,
    .handler = nz_vma_show_return,
    .data_size = sizeof(struct nz_vma_probe_inst),
    .maxactive = NZ_VMA_MAXACTIVE,
    .kp.symbol_name = "show_map_vma",
};

static struct kretprobe nz_smap_probe = {
    .entry_handler = nz_smap_show_entry,
    .handler = nz_smap_show_return,
    .data_size = sizeof(struct nz_vma_probe_inst),
    .maxactive = NZ_VMA_MAXACTIVE,
    .kp.symbol_name = "show_smap",
};

static struct mm_struct *nz_lookup_tgid_mm(pid_t tgid) {
    struct pid *pid_struct;
    struct task_struct *task;
    struct mm_struct *mm = NULL;

    rcu_read_lock();
    pid_struct = find_vpid(tgid);
    task = pid_struct ? pid_task(pid_struct, PIDTYPE_PID) : NULL;
    if (task) get_task_struct(task);
    rcu_read_unlock();

    if (!task) return NULL;
    mm = get_task_mm(task);
    put_task_struct(task);
    if (!mm) return NULL;

    mmgrab(mm);
    mmput(mm);
    return mm;
}

static int nz_vma_add_rule(pid_t tgid, unsigned long start, unsigned long end,
                           enum nz_vma_mode mode, const char *label) {
    struct mm_struct *mm;
    struct nz_vma_rule *rule, *cur;
    struct hlist_node *tmp;
    unsigned long flags;

    if (tgid <= 0 || start >= end) return -EINVAL;
    if (label && (strchr(label, '\n') || strchr(label, '\r'))) return -EINVAL;

    mm = nz_lookup_tgid_mm(tgid);
    if (!mm) return -ESRCH;

    rule = kzalloc(sizeof(*rule), GFP_KERNEL);
    if (!rule) {
        mmdrop(mm);
        return -ENOMEM;
    }

    rule->tgid = tgid;
    rule->mm = mm;
    rule->start = start;
    rule->end = end;
    rule->mode = mode;
    if (label && *label && strcmp(label, "-") != 0)
        strscpy(rule->label, label, sizeof(rule->label));

    spin_lock_irqsave(&nz_vma_lock, flags);
    if (atomic_read(&nz_vma_rule_count) >= NZ_VMA_MAX_RULES)
        nz_vma_gc_dead_locked();

    /* Replace an exact duplicate range if one already exists. */
    hash_for_each_possible_safe(nz_vma_ht, cur, tmp, hnode,
                                (unsigned long) mm) {
        if (cur->mm == mm && cur->tgid == tgid && cur->start == start &&
            cur->end == end) {
            nz_vma_retire_rule_locked(cur);
            break;
        }
    }

    if (atomic_read(&nz_vma_rule_count) >= NZ_VMA_MAX_RULES) {
        spin_unlock_irqrestore(&nz_vma_lock, flags);
        mmdrop(mm);
        kfree(rule);
        return -ENOSPC;
    }

    hash_add_rcu(nz_vma_ht, &rule->hnode, (unsigned long) mm);
    atomic_inc(&nz_vma_rule_count);
    spin_unlock_irqrestore(&nz_vma_lock, flags);

    if (READ_ONCE(nz_vma_active))
        schedule_delayed_work(&nz_vma_gc_work, NZ_VMA_GC_INTERVAL);
    return 0;
}

static void nz_vma_del_rule(pid_t tgid, unsigned long start, unsigned long end) {
    int bkt;
    struct hlist_node *tmp;
    struct nz_vma_rule *rule;
    unsigned long flags;

    spin_lock_irqsave(&nz_vma_lock, flags);
    hash_for_each_safe(nz_vma_ht, bkt, tmp, rule, hnode) {
        if (rule->tgid == tgid && rule->start == start && rule->end == end)
            nz_vma_retire_rule_locked(rule);
    }
    spin_unlock_irqrestore(&nz_vma_lock, flags);
}

static void nz_vma_clear_pid(pid_t tgid) {
    int bkt;
    struct hlist_node *tmp;
    struct nz_vma_rule *rule;
    unsigned long flags;

    spin_lock_irqsave(&nz_vma_lock, flags);
    hash_for_each_safe(nz_vma_ht, bkt, tmp, rule, hnode) {
        if (rule->tgid == tgid) nz_vma_retire_rule_locked(rule);
    }
    spin_unlock_irqrestore(&nz_vma_lock, flags);
}

static void nz_vma_clear_all(void) {
    int bkt;
    struct hlist_node *tmp;
    struct nz_vma_rule *rule;
    unsigned long flags;

    spin_lock_irqsave(&nz_vma_lock, flags);
    hash_for_each_safe(nz_vma_ht, bkt, tmp, rule, hnode) {
        nz_vma_retire_rule_locked(rule);
    }
    spin_unlock_irqrestore(&nz_vma_lock, flags);
}

static int nz_vma_proc_show(struct seq_file *m, void *v) {
    (void) v;

    seq_printf(m, "enabled=%u\n", READ_ONCE(nz_vma_hide_enabled) ? 1 : 0);
    seq_printf(m, "probe_active=%u\n", nz_vma_probe_active ? 1 : 0);
    seq_printf(m, "smap_probe_active=%u\n", nz_smap_probe_active ? 1 : 0);
    seq_printf(m, "rules=%d\n", atomic_read(&nz_vma_rule_count));
    seq_printf(m, "spoofed=%llu\n", atomic64_read(&nz_vma_spoofed));
    seq_printf(m, "hidden=%llu\n", atomic64_read(&nz_vma_hidden));
    seq_printf(m, "nmissed=%d\n", nz_vma_probe_active ? nz_vma_probe.nmissed : 0);
    seq_printf(m, "smap_nmissed=%d\n",
               nz_smap_probe_active ? nz_smap_probe.nmissed : 0);
    seq_printf(m, "abi=1\n");
    return 0;
}

static int nz_vma_proc_open(struct inode *inode, struct file *file) {
    int ret;

    (void) inode;
    if (!nz_module_get()) return -ENODEV;
    ret = single_open(file, nz_vma_proc_show, NULL);
    if (ret) nz_module_put();
    return ret;
}

static int nz_vma_proc_release(struct inode *inode, struct file *file) {
    const int ret = single_release(inode, file);

    (void) inode;
    nz_module_put();
    return ret;
}

static ssize_t nz_vma_proc_write(struct file *file, const char __user *buf,
                                 size_t count, loff_t *ppos) {
    char command[192];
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
        WRITE_ONCE(nz_vma_hide_enabled, true);
    } else if (!strcmp(p, "off") || !strcmp(p, "enable=0")) {
        WRITE_ONCE(nz_vma_hide_enabled, false);
    } else if (!strcmp(p, "clear")) {
        nz_vma_clear_all();
    } else if (!strncmp(p, "clear_pid ", 10)) {
        int tgid = 0;
        if (kstrtoint(strim(p + 10), 10, &tgid) || tgid <= 0) return -EINVAL;
        nz_vma_clear_pid(tgid);
    } else if (!strncmp(p, "del ", 4)) {
        int tgid = 0;
        unsigned long start = 0, end = 0;
        char *cursor = p + 4;

        tok = strsep(&cursor, " \t");
        if (!tok || kstrtoint(tok, 10, &tgid) || tgid <= 0) return -EINVAL;
        tok = strsep(&cursor, " \t");
        if (!tok || kstrtoul(tok, 16, &start)) return -EINVAL;
        tok = strsep(&cursor, " \t");
        if (!tok || kstrtoul(tok, 16, &end) || start >= end) return -EINVAL;
        nz_vma_del_rule(tgid, start, end);
    } else if (!strncmp(p, "add ", 4)) {
        int tgid = 0;
        unsigned long start = 0, end = 0;
        enum nz_vma_mode mode;
        const char *label = NULL;
        char *cursor = p + 4;
        int ret;

        tok = strsep(&cursor, " \t");
        if (!tok || kstrtoint(tok, 10, &tgid) || tgid <= 0) return -EINVAL;
        tok = strsep(&cursor, " \t");
        if (!tok || kstrtoul(tok, 16, &start)) return -EINVAL;
        tok = strsep(&cursor, " \t");
        if (!tok || kstrtoul(tok, 16, &end) || start >= end) return -EINVAL;
        tok = strsep(&cursor, " \t");
        if (!tok) return -EINVAL;
        if (!strcmp(tok, "anon")) {
            mode = NZ_VMA_MODE_ANON;
        } else if (!strcmp(tok, "hide")) {
            mode = NZ_VMA_MODE_HIDE;
        } else {
            return -EINVAL;
        }
        if (cursor) label = strim(cursor);
        ret = nz_vma_add_rule(tgid, start, end, mode, label);
        if (ret) return ret;
    } else {
        return -EINVAL;
    }

    return count;
}

static const struct proc_ops nz_vma_proc_ops = {
    .proc_open = nz_vma_proc_open,
    .proc_read = seq_read,
    .proc_lseek = seq_lseek,
    .proc_release = nz_vma_proc_release,
    .proc_write = nz_vma_proc_write,
};

int nz_vma_hide_init(void) {
    int ret;

    if (nz_vma_active) return 0;

    hash_init(nz_vma_ht);
    INIT_WORK(&nz_vma_free_work, nz_vma_free_work_fn);
    INIT_DELAYED_WORK(&nz_vma_gc_work, nz_vma_gc_work_fn);

    nz_vma_proc = proc_create("mem_info", 0600, nz_proc_root, &nz_vma_proc_ops);
    if (!nz_vma_proc) {
        nz_pr_err("neozygisk_vma_hide: failed to create proc entry\n");
        return -ENOMEM;
    }

    ret = register_kretprobe(&nz_vma_probe);
    if (ret) {
        nz_vma_probe_active = false;
        nz_pr_err("neozygisk_vma_hide: show_map_vma kretprobe failed: %d\n", ret);
        proc_remove(nz_vma_proc);
        nz_vma_proc = NULL;
        return ret;
    }
    nz_vma_probe_active = true;

    ret = register_kretprobe(&nz_smap_probe);
    if (ret) {
        nz_smap_probe_active = false;
        nz_pr_warn("neozygisk_vma_hide: show_smap kretprobe unavailable: %d\n", ret);
    } else {
        nz_smap_probe_active = true;
    }

    WRITE_ONCE(nz_vma_active, true);
    nz_pr_info("neozygisk_vma_hide: loaded, vma_hide=%u smap_probe=%u control=/proc/soc_info/mem_info\n",
               nz_vma_hide_enabled ? 1 : 0, nz_smap_probe_active ? 1 : 0);
    return 0;
}

void nz_vma_hide_exit(void) {
    if (!READ_ONCE(nz_vma_active)) return;

    WRITE_ONCE(nz_vma_active, false);
    smp_mb();

    if (nz_smap_probe_active) {
        unregister_kretprobe(&nz_smap_probe);
        nz_smap_probe_active = false;
    }
    if (nz_vma_probe_active) {
        unregister_kretprobe(&nz_vma_probe);
        nz_vma_probe_active = false;
    }
    proc_remove(nz_vma_proc);
    nz_vma_proc = NULL;

    /* Cancel delayed GC only after all probes, tracepoints, and proc writers are gone. */
    cancel_delayed_work_sync(&nz_vma_gc_work);

    nz_vma_clear_all();
    rcu_barrier();
    flush_work(&nz_vma_free_work);

    nz_pr_info("neozygisk_vma_hide: unloaded\n");
}
