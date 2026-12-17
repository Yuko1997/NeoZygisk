// SPDX-License-Identifier: GPL-2.0
/*
 * NeoZygisk mount-namespace guard.
 *
 * copy_mnt_ns() builds a new mount namespace before it is installed on the
 * calling task.  At that point the namespace has no tasks inside it yet,
 * although its cloned mounts are already linked into upstream propagation
 * groups, so all list traversals take namespace_sem.
 *
 * Every mount below the visible root is made private once user storage is
 * present.  The root and stacked visible "/" keep their stock propagation
 * signature (e.g. master:1) while the master-ID set collapses to {1}.
 *
 * Module mount removal operates in two modes:
 *   - copy_mnt_ns: non-KernelSU or respect_app_profile=0; removes matching
 *     module mounts directly inside copy_mnt_ns.
 *   - setuid_task_work: KernelSU with respect_app_profile=1; keeps
 *     copy_mnt_ns propagation-only and hooks security_task_fix_setuid() to
 *     schedule a sleepable TWA_RESUME task_work that removes module mounts
 *     before returning to userspace, honoring the UID exemption list pushed
 *     by zygiskd without ever calling into KernelSU's LKM text.
 */

#include <linux/atomic.h>
#include <linux/bitops.h>
#include <linux/cpumask.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/init.h>
#include <linux/jiffies.h>
#include <linux/kallsyms.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/ktime.h>
#include <linux/limits.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/mnt_namespace.h>
#include <linux/mount.h>
#include <linux/nsproxy.h>
#include <linux/path.h>
#include <linux/preempt.h>
#include <linux/proc_fs.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/rwsem.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/security.h>
#include <linux/seq_file.h>
#include <linux/seqlock.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/stop_machine.h>
#include <linux/string.h>
#include <linux/task_work.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/user_namespace.h>
#include <linux/workqueue.h>
#include <asm/barrier.h>
#include <uapi/linux/mount.h>

#include <mount.h>

#include "neozygisk_kernel.h"

#define NZ_GUARD_ABI 1
#define NZ_PATCH_TIMEOUT_MS 5000
#define NZ_PENDING_MAX_SECS 86400u
#define NZ_PENDING_MAX_BACKOFF_SECS 30u
#define NZ_MAX_PENDING_NS 256u
#define NZ_MAX_CANDIDATES 4096u
#define NZ_UNMOUNT_PASSES 16u
#define NZ_MAX_EXEMPT_UIDS 256u
#define NZ_DEFAULT_UNMOUNT_MIN_UID 10000u
#define NZ_AID_WEBVIEW_ZYGOTE 1053u
#define NZ_AID_APP_ZYGOTE_START 90000u
#define NZ_LATENCY_BUCKETS 12u
static const unsigned int nz_latency_upper_us[NZ_LATENCY_BUCKETS] = {
    10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 25000, 50000,
};
#define NZ_PATCH_B 1
#define NZ_PATCH_LDR 4

#define NZ_ARM64_BTI_C 0xd503245fu
#define NZ_ARM64_NOP   0xd503201fu

enum nz_unmount_mode_kind {
    NZ_UMOUNT_NONE = 0,
    NZ_UMOUNT_COPY_MNT_NS = 1,
    NZ_UMOUNT_SETUID_TW = 2,
};

typedef struct mnt_namespace *(*nz_copy_mnt_ns_fn)(
    unsigned long flags, struct mnt_namespace *ns,
    struct user_namespace *user_ns, struct fs_struct *new_fs);
typedef void (*nz_change_prop_fn)(struct mount *mnt, int type);
typedef void (*nz_put_mnt_ns_fn)(struct mnt_namespace *ns);
typedef void *(*nz_module_alloc_fn)(unsigned long size);
typedef void (*nz_module_memfree_fn)(void *addr);
typedef int (*nz_set_memory_fn)(unsigned long addr, int numpages);
typedef void (*nz_flush_fn)(unsigned long start, unsigned long end);
typedef int (*nz_patch_text_fn)(void *addr, u32 insn);
typedef void (*nz_umount_tree_fn)(struct mount *mnt, int how);
typedef void (*nz_namespace_unlock_fn)(void);
typedef char *(*nz_d_absolute_path_fn)(const struct path *path, char *buf,
                                       int buflen);
typedef int (*nz_task_work_add_fn)(struct task_struct *task,
                                   struct callback_head *twork,
                                   enum task_work_notify_mode mode);
typedef void (*nz_sync_rcu_tasks_fn)(void);

struct nz_guard_syms {
    nz_copy_mnt_ns_fn copy_mnt_ns;
    nz_change_prop_fn change_mnt_propagation;
    nz_put_mnt_ns_fn put_mnt_ns;
    struct rw_semaphore *namespace_sem;
    seqlock_t *mount_lock;
    nz_module_alloc_fn module_alloc;
    nz_module_memfree_fn module_memfree;
    nz_set_memory_fn set_memory_rw;
    nz_set_memory_fn set_memory_ro;
    nz_set_memory_fn set_memory_x;
    nz_flush_fn dcache_clean_inval_poc;
    nz_flush_fn icache_inval_pou;
    nz_patch_text_fn patch_text_nosync;
    nz_umount_tree_fn umount_tree;
    nz_namespace_unlock_fn namespace_unlock;
    nz_d_absolute_path_fn d_absolute_path;
    nz_task_work_add_fn task_work_add;
    nz_sync_rcu_tasks_fn synchronize_rcu_tasks;
    struct nsproxy *init_nsproxy;
};

static struct nz_guard_syms nz_syms;

bool nz_mnt_guard_enabled;
module_param_named(mnt_guard, nz_mnt_guard_enabled, bool, 0400);
MODULE_PARM_DESC(mnt_guard,
                 "Normalize and filter new mount namespaces in copy_mnt_ns (default: false)");

static bool nz_normalize = true;
module_param_named(normalize, nz_normalize, bool, 0600);
MODULE_PARM_DESC(normalize,
                 "Normalize and remove module mounts after copy_mnt_ns (default: true)");

static bool nz_force_b16;
module_param_named(force_b16, nz_force_b16, bool, 0400);
MODULE_PARM_DESC(force_b16,
                 "Force the 16-byte ldr/br hook instead of a 4-byte branch (default: false)");

static bool nz_lock_audit = true;
module_param_named(lock_audit, nz_lock_audit, bool, 0600);
MODULE_PARM_DESC(lock_audit,
                 "Record namespace_sem/mount_lock state in status (default: true)");

static bool nz_require_private_root;
module_param_named(require_private_root, nz_require_private_root, bool, 0600);
MODULE_PARM_DESC(require_private_root,
                 "Skip module unmount unless the new root is private (default: false)");

static bool nz_respect_app_profile = true;
module_param_named(respect_app_profile, nz_respect_app_profile, bool, 0400);
MODULE_PARM_DESC(respect_app_profile,
                 "Honor KernelSU App Profile via synced UID exemption list "
                 "(default: true)");

static bool nz_skip_system_daemons = true;
module_param_named(skip_system_daemons, nz_skip_system_daemons, bool, 0600);
MODULE_PARM_DESC(skip_system_daemons,
                 "Keep propagation intact for core init-spawned daemons (vold/apexd/zygote64) "
                 "(default: true)");

static unsigned int nz_unmount_min_uid = NZ_DEFAULT_UNMOUNT_MIN_UID;
module_param_named(unmount_min_uid, nz_unmount_min_uid, uint, 0600);
MODULE_PARM_DESC(unmount_min_uid,
                 "Minimum target UID for setuid task_work unmounting (default: 10000)");

static char nz_root_manager[16];
module_param_string(root_manager, nz_root_manager, sizeof(nz_root_manager), 0);
MODULE_PARM_DESC(root_manager,
                 "Active root manager: KSU, magisk, or APatch (required for source matching)");

static bool nz_expose_addresses;
module_param_named(expose_addresses, nz_expose_addresses, bool, 0400);
MODULE_PARM_DESC(expose_addresses,
                 "Expose kernel text addresses in the guard status file (default: false)");

static bool nz_guard_stats;
module_param_named(guard_stats, nz_guard_stats, bool, 0600);
MODULE_PARM_DESC(guard_stats,
                 "Collect per-call latency and scan counters for copy_mnt_ns (default: false)");

static bool nz_active;
static bool nz_patched;
static bool nz_state_error;
static enum nz_unmount_mode_kind nz_unmount_mode = NZ_UMOUNT_NONE;
static bool nz_profile_required;
static bool nz_policy_synced;
static bool nz_setuid_probe_active;
static unsigned long nz_copy_mnt_ns_addr;
static u32 nz_orig_insns[4];
static u32 nz_patch_insns[4];
static int nz_patch_words;
static const char *nz_patch_mode = "none";
static u32 nz_orig_insn;
static void *nz_trampoline;
static nz_copy_mnt_ns_fn nz_orig_copy;
static atomic_t nz_inflight = ATOMIC_INIT(0);
static atomic_t nz_tw_inflight = ATOMIC_INIT(0);
static atomic64_t nz_calls = ATOMIC64_INIT(0);
static atomic64_t nz_namespaces = ATOMIC64_INIT(0);
static atomic64_t nz_guarded_namespaces = ATOMIC64_INIT(0);
static atomic64_t nz_scanned_mounts = ATOMIC64_INIT(0);
static atomic64_t nz_candidate_mounts = ATOMIC64_INIT(0);
static atomic64_t nz_skipped_no_candidates = ATOMIC64_INIT(0);
static atomic64_t nz_guard_ns = ATOMIC64_INIT(0);
static atomic64_t nz_guard_ns_total_us = ATOMIC64_INIT(0);
static atomic64_t nz_guard_ns_max_us = ATOMIC64_INIT(0);
static atomic64_t nz_guard_ns_hist[NZ_LATENCY_BUCKETS] = { 0 };
static atomic_t nz_last_guard_pid = ATOMIC_INIT(0);
static atomic_t nz_last_guard_us = ATOMIC_INIT(0);
static atomic64_t nz_privatized = ATOMIC64_INIT(0);
static atomic64_t nz_normalize_failures = ATOMIC64_INIT(0);
static atomic64_t nz_residual = ATOMIC64_INIT(0);
static atomic64_t nz_skipped_no_storage = ATOMIC64_INIT(0);
static atomic64_t nz_skipped_system_daemons = ATOMIC64_INIT(0);
static atomic64_t nz_pending_namespaces = ATOMIC64_INIT(0);
static atomic64_t nz_pending_overflow = ATOMIC64_INIT(0);
static atomic64_t nz_deferred_normalized = ATOMIC64_INIT(0);
static atomic64_t nz_deferred_timeouts = ATOMIC64_INIT(0);
static atomic64_t nz_deferred_dropped = ATOMIC64_INIT(0);
static atomic64_t nz_mounts_removed = ATOMIC64_INIT(0);
static atomic64_t nz_unmount_failures = ATOMIC64_INIT(0);
static atomic64_t nz_unmount_shared_skips = ATOMIC64_INIT(0);
static atomic64_t nz_unmount_root_skips = ATOMIC64_INIT(0);
static atomic64_t nz_unmount_locked_skips = ATOMIC64_INIT(0);
static atomic64_t nz_unmount_overflow = ATOMIC64_INIT(0);
static atomic64_t nz_dpath_failures = ATOMIC64_INIT(0);
static atomic64_t nz_unmount_passes = ATOMIC64_INIT(0);
static atomic64_t nz_skipped_atomic = ATOMIC64_INIT(0);
static atomic64_t nz_setuid_unmounted = ATOMIC64_INIT(0);
static atomic64_t nz_setuid_exempt_skips = ATOMIC64_INIT(0);
static atomic64_t nz_setuid_initns_skips = ATOMIC64_INIT(0);
static atomic64_t nz_setuid_tw_failures = ATOMIC64_INIT(0);
static atomic64_t nz_clean_pid_calls = ATOMIC64_INIT(0);
static atomic64_t nz_lock_checks = ATOMIC64_INIT(0);
static atomic64_t nz_lock_namespace_sem_held = ATOMIC64_INIT(0);
static atomic64_t nz_lock_namespace_sem_self_held = ATOMIC64_INIT(0);
static atomic64_t nz_lock_namespace_sem_other_held = ATOMIC64_INIT(0);
static atomic64_t nz_lock_mount_hash_held = ATOMIC64_INIT(0);
static atomic_t nz_lock_last_phase = ATOMIC_INIT(0);
static bool nz_last_root_shared;
static atomic_t nz_last_errno = ATOMIC_INIT(0);
static pid_t nz_last_pid;
static char nz_last_comm[TASK_COMM_LEN];
static uid_t nz_last_uid;
static DEFINE_SPINLOCK(nz_last_lock);

static uid_t nz_exempt_uids[NZ_MAX_EXEMPT_UIDS];
static unsigned int nz_exempt_count;
static DEFINE_SPINLOCK(nz_exempt_lock);

static char nz_ksu_source_cache[64];
static DEFINE_SPINLOCK(nz_ksu_source_lock);
enum nz_ksu_source_state {
    NZ_KSU_SOURCE_UNKNOWN = 0,
    NZ_KSU_SOURCE_PRESENT,
    NZ_KSU_SOURCE_ABSENT,
};
static atomic_t nz_ksu_source_state = ATOMIC_INIT(NZ_KSU_SOURCE_UNKNOWN);

struct nz_pending_ns {
    struct list_head node;
    struct mnt_namespace *ns;
    unsigned int elapsed_secs;
    unsigned int backoff_secs;
    unsigned long next_jiffies;
};

struct nz_umount_tw {
    struct callback_head work;
    uid_t target_uid;
};

static LIST_HEAD(nz_pending_list);
static DEFINE_SPINLOCK(nz_pending_lock);
static struct delayed_work nz_pending_work;
static bool nz_pending_work_ready;
static bool nz_pending_work_initialized;

static unsigned long nz_resolve_kprobe(const char *name) {
    struct kprobe probe = {
        .symbol_name = name,
    };
    unsigned long address;
    int ret;

    ret = register_kprobe(&probe);
    if (ret) return 0;

    address = (unsigned long) probe.addr;
    unregister_kprobe(&probe);
    return address;
}

static unsigned long nz_resolve(const char *name) {
    unsigned long address = nz_kallsyms_lookup(name);
    if (!address) address = nz_resolve_kprobe(name);
    return address;
}

static bool nz_root_manager_is_ksu(void) {
    return nz_root_manager[0] && !strcasecmp(nz_root_manager, "KSU");
}

static const char *nz_unmount_mode_str(void) {
    switch (nz_unmount_mode) {
    case NZ_UMOUNT_COPY_MNT_NS:
        return "copy_mnt_ns";
    case NZ_UMOUNT_SETUID_TW:
        return "setuid_task_work";
    default:
        return "none";
    }
}

static const char *nz_profile_mode(void) {
    if (!nz_profile_required) return "none";
    if (nz_unmount_mode == NZ_UMOUNT_SETUID_TW)
        return READ_ONCE(nz_policy_synced) ? "kernel_synced" : "kernel_waiting";
    return "userspace";
}

static bool nz_is_unmount_available(void) {
    if (nz_unmount_mode == NZ_UMOUNT_COPY_MNT_NS) return true;
    if (nz_unmount_mode == NZ_UMOUNT_SETUID_TW)
        return nz_setuid_probe_active && READ_ONCE(nz_policy_synced);
    return false;
}

static void nz_record_error(int error) {
    unsigned long flags;

    atomic_set(&nz_last_errno, error < 0 ? -error : error);
    spin_lock_irqsave(&nz_last_lock, flags);
    nz_last_pid = current->pid;
    nz_last_uid = from_kuid_munged(&init_user_ns, current_fsuid());
    strscpy(nz_last_comm, current->comm, sizeof(nz_last_comm));
    spin_unlock_irqrestore(&nz_last_lock, flags);
}

static bool nz_uid_is_exempt(uid_t uid) {
    unsigned long flags;
    unsigned int i;
    bool found = false;

    spin_lock_irqsave(&nz_exempt_lock, flags);
    for (i = 0; i < nz_exempt_count; i++) {
        if (nz_exempt_uids[i] == uid) {
            found = true;
            break;
        }
    }
    spin_unlock_irqrestore(&nz_exempt_lock, flags);
    return found;
}

static int nz_uid_add_exempt(uid_t uid) {
    unsigned long flags;
    unsigned int i;
    int ret = 0;

    spin_lock_irqsave(&nz_exempt_lock, flags);
    for (i = 0; i < nz_exempt_count; i++) {
        if (nz_exempt_uids[i] == uid) goto out;
    }
    if (nz_exempt_count >= NZ_MAX_EXEMPT_UIDS) {
        ret = -ENOSPC;
        goto out;
    }
    nz_exempt_uids[nz_exempt_count++] = uid;
out:
    spin_unlock_irqrestore(&nz_exempt_lock, flags);
    return ret;
}

static void nz_uid_remove_exempt(uid_t uid) {
    unsigned long flags;
    unsigned int i;

    spin_lock_irqsave(&nz_exempt_lock, flags);
    for (i = 0; i < nz_exempt_count; i++) {
        if (nz_exempt_uids[i] == uid) {
            nz_exempt_uids[i] = nz_exempt_uids[--nz_exempt_count];
            break;
        }
    }
    spin_unlock_irqrestore(&nz_exempt_lock, flags);
}

static void nz_uid_clear_exempt(void) {
    unsigned long flags;

    spin_lock_irqsave(&nz_exempt_lock, flags);
    nz_exempt_count = 0;
    spin_unlock_irqrestore(&nz_exempt_lock, flags);
}

/*
 * There is no lockdep on the target kernel, so this is the conservative
 * any-holder check: a hit means the lock was held by *some* task at that
 * instant.  The status counters let a POC distinguish a lock held across
 * copy_mnt_ns from an unrelated concurrent holder.
 */
static void nz_audit_locks(int phase) {
    bool ns_held;
    bool ns_self_held = false;
    bool mount_held;

    if (!READ_ONCE(nz_lock_audit)) return;

    ns_held = rwsem_is_locked(nz_syms.namespace_sem);
#ifdef CONFIG_RWSEM_SPIN_ON_OWNER
    if (ns_held) {
        /*
         * Linux 6.6 RWSEM_OWNER_FLAGS_MASK covers 3 low bits (0x7):
         * RWSEM_READER_OWNED (0x1), RWSEM_RD_NONSPINNABLE (0x2), and
         * RWSEM_WR_NONSPINNABLE (0x4).
         */
        unsigned long owner =
            atomic_long_read(&nz_syms.namespace_sem->owner) & ~0x7UL;
        ns_self_held = (struct task_struct *) owner == current;
    }
#endif
    mount_held = spin_is_locked(&nz_syms.mount_lock->lock);

    atomic64_inc(&nz_lock_checks);
    atomic_set(&nz_lock_last_phase, phase);
    if (ns_held) {
        atomic64_inc(&nz_lock_namespace_sem_held);
        if (ns_self_held) {
            atomic64_inc(&nz_lock_namespace_sem_self_held);
#ifndef NZ_STEALTH
            if (READ_ONCE(nz_hide_module_enabled))
                nz_pr_warn("neozygisk_mnt_guard: namespace_sem held by current "
                           "at phase %d\n",
                           phase);
            else
                WARN_ONCE(1,
                          "neozygisk_mnt_guard: namespace_sem held by current "
                          "at phase %d\n",
                          phase);
#endif
        } else {
            atomic64_inc(&nz_lock_namespace_sem_other_held);
        }
    }
    if (mount_held) atomic64_inc(&nz_lock_mount_hash_held);
}

static void __nocfi nz_call_change_mnt_propagation(struct mount *mnt, int type) {
    nz_syms.change_mnt_propagation(mnt, type);
}

static void __nocfi nz_call_put_mnt_ns(struct mnt_namespace *ns) {
    nz_syms.put_mnt_ns(ns);
}

static void *__nocfi nz_call_module_alloc(unsigned long size) {
    return nz_syms.module_alloc(size);
}

static void __nocfi nz_call_module_memfree(void *addr) {
    nz_syms.module_memfree(addr);
}

static void __nocfi nz_call_dcache_flush(unsigned long start,
                                         unsigned long end) {
    nz_syms.dcache_clean_inval_poc(start, end);
}

static void __nocfi nz_call_icache_flush(unsigned long start,
                                         unsigned long end) {
    nz_syms.icache_inval_pou(start, end);
}

static int __nocfi nz_call_set_memory_rw(unsigned long addr, int numpages) {
    return nz_syms.set_memory_rw(addr, numpages);
}

static int __nocfi nz_call_set_memory_ro(unsigned long addr, int numpages) {
    return nz_syms.set_memory_ro(addr, numpages);
}

static int __nocfi nz_call_set_memory_x(unsigned long addr, int numpages) {
    return nz_syms.set_memory_x(addr, numpages);
}

static int __nocfi nz_call_patch_text_nosync(void *addr, u32 insn) {
    return nz_syms.patch_text_nosync(addr, insn);
}

static void __nocfi nz_call_umount_tree(struct mount *mnt, int how) {
    nz_syms.umount_tree(mnt, how);
}

static void __nocfi nz_call_namespace_unlock(void) {
    nz_syms.namespace_unlock();
}

static char *__nocfi nz_call_d_absolute_path(const struct path *path, char *buf,
                                             int buflen) {
    return nz_syms.d_absolute_path(path, buf, buflen);
}

static int __nocfi nz_call_task_work_add(struct task_struct *task,
                                         struct callback_head *twork,
                                         enum task_work_notify_mode mode) {
    return nz_syms.task_work_add(task, twork, mode);
}

static void __nocfi nz_call_synchronize_rcu_tasks(void) {
    if (nz_syms.synchronize_rcu_tasks)
        nz_syms.synchronize_rcu_tasks();
    else
        synchronize_rcu();
}

static noinline struct mnt_namespace *__nocfi nz_call_orig_copy_mnt_ns(
    unsigned long flags, struct mnt_namespace *ns,
    struct user_namespace *user_ns, struct fs_struct *new_fs) {
    return nz_orig_copy(flags, ns, user_ns, new_fs);
}

static char *nz_format_mount_path(const struct path *path, char *buf,
                                  int buflen) {
    if (nz_syms.d_absolute_path)
        return nz_call_d_absolute_path(path, buf, buflen);
    return d_path(path, buf, buflen);
}

static bool nz_is_cbz_cbnz(u32 insn) {
    return (insn & 0x7e000000u) == 0x34000000u;
}

static bool nz_is_tbz_tbnz(u32 insn) {
    return (insn & 0x7e000000u) == 0x36000000u;
}

static bool nz_is_bcond(u32 insn) {
    /* Bit 4 distinguishes B.cond (0) from ARMv8.8 BC.cond (1). */
    return (insn & 0xff000010u) == 0x54000000u;
}

static bool nz_is_safe_first_insn(u32 insn) {
    if ((insn & 0x7c000000u) == 0x14000000u) return false; /* B / BL */
    if ((insn & 0x1f000000u) == 0x10000000u) return false; /* ADR / ADRP */
    if ((insn & 0x3b000000u) == 0x18000000u) return false; /* LDR literal */
    if ((insn & 0xfe000000u) == 0xd6000000u) return false; /* BR / BLR / RET */
    if ((insn & 0xff000010u) == 0x54000010u) return false; /* BC.cond */
    return true;
}

static bool nz_is_relocatable_insn(u32 insn) {
    return nz_is_safe_first_insn(insn) && !nz_is_cbz_cbnz(insn) &&
           !nz_is_tbz_tbnz(insn) && !nz_is_bcond(insn);
}

/*
 * Conservative check for whether a prologue instruction may write to reg
 * (x16 or x17), so the b16 trampoline does not clobber a live value when
 * jumping back to copy_mnt_ns+16.
 */
static bool nz_insn_may_write_reg(u32 insn, unsigned int reg) {
    if ((insn & 0xff000000u) == 0xd5000000u) return false; /* hints / MSR / PAC */
    if ((insn & 0x1fu) == reg) return true;
    if (((insn >> 10) & 0x1fu) == reg) return true;
    return false;
}

static bool nz_emit_branch(u32 *slot, unsigned long from, unsigned long to) {
    s64 delta = (s64) to - (s64) from;

    if (delta & 3) return false;
    if (delta < -(1LL << 27) || delta >= (1LL << 27)) return false;

    *slot = 0x14000000u | ((u32) (delta >> 2) & 0x03ffffffu);
    return true;
}

static bool nz_emit_cbz_cbnz(u32 *slot, u32 insn, unsigned long from,
                             unsigned long to) {
    s64 delta = (s64) to - (s64) from;
    u32 base = 0x34000000u;
    u32 imm19;

    if (delta & 3) return false;
    if (delta < -(1LL << 20) || delta >= (1LL << 20)) return false;

    if (insn & 0x80000000u) base |= 0x80000000u;
    if (insn & 0x01000000u) base |= 0x01000000u;
    imm19 = ((u32) (delta >> 2)) & 0x7ffffu;
    *slot = base | (imm19 << 5) | (insn & 0x1fu);
    return true;
}

static bool nz_emit_tbz_tbnz(u32 *slot, u32 insn, unsigned long from,
                             unsigned long to) {
    s64 delta = (s64) to - (s64) from;
    u32 imm14;

    if (delta & 3) return false;
    if (delta < -(1LL << 15) || delta >= (1LL << 15)) return false;

    imm14 = ((u32) (delta >> 2)) & 0x3fffu;
    *slot = 0x36000000u | (insn & 0x80000000u) | (insn & 0x01000000u) |
            (insn & 0x00f80000u) | (imm14 << 5) | (insn & 0x1fu);
    return true;
}

static bool nz_emit_bcond(u32 *slot, u32 insn, unsigned long from,
                          unsigned long to) {
    s64 delta = (s64) to - (s64) from;
    u32 imm19;

    if (delta & 3) return false;
    if (delta < -(1LL << 20) || delta >= (1LL << 20)) return false;

    imm19 = ((u32) (delta >> 2)) & 0x7ffffu;
    *slot = 0x54000000u | (imm19 << 5) | (insn & 0xfu);
    return true;
}

static bool nz_is_cond_branch(u32 insn) {
    return nz_is_cbz_cbnz(insn) || nz_is_tbz_tbnz(insn) || nz_is_bcond(insn);
}

static bool nz_can_emulate_first_insn(u32 insn) {
    return nz_is_cond_branch(insn) || nz_is_safe_first_insn(insn);
}

static unsigned long nz_cond_target(u32 insn) {
    s64 offset;

    if (nz_is_cbz_cbnz(insn) || nz_is_bcond(insn)) {
        offset = sign_extend64((insn >> 5) & 0x7ffffu, 18) << 2;
        return nz_copy_mnt_ns_addr + offset;
    }
    offset = sign_extend64((insn >> 5) & 0x3fffu, 13) << 2;
    return nz_copy_mnt_ns_addr + offset;
}

static bool nz_cond_target_safe(u32 insn, unsigned long patch_bytes) {
    unsigned long target;

    if (!nz_is_cond_branch(insn)) return true;
    target = nz_cond_target(insn);
    return target < nz_copy_mnt_ns_addr ||
           target >= nz_copy_mnt_ns_addr + patch_bytes;
}

struct nz_patch_info {
    void *dst;
    const u32 *insns;
    const u32 *rollback;
    int count;
    atomic_t cpu_count;
    int ret;
};

/*
 * Single-writer SMP text patching barrier matching Linux's
 * aarch64_insn_patch_text_cb(): only the last CPU entering stop_machine()
 * writes the instructions, then releases all peer CPUs to execute isb().
 */
static int nz_patch_cb(void *data) {
    struct nz_patch_info *info = data;
    int i;

    if (atomic_inc_return(&info->cpu_count) == num_online_cpus()) {
        int ret = 0;

        for (i = 0; i < info->count; i++) {
            ret = nz_call_patch_text_nosync((char *) info->dst + i * 4,
                                            info->insns[i]);
            if (ret) {
                int j;

                if (info->rollback) {
                    for (j = 0; j < i; j++)
                        nz_call_patch_text_nosync(
                            (char *) info->dst + j * 4, info->rollback[j]);
                }
                break;
            }
        }
        info->ret = ret;
        smp_wmb();
        atomic_inc(&info->cpu_count);
    } else {
        while (atomic_read(&info->cpu_count) <= num_online_cpus())
            cpu_relax();
        isb();
    }
    return 0;
}

static int nz_write_insns(void *dst, const u32 *insns, const u32 *rollback,
                          int count) {
    struct nz_patch_info info = {
        .dst = dst,
        .insns = insns,
        .rollback = rollback,
        .count = count,
        .cpu_count = ATOMIC_INIT(0),
        .ret = 0,
    };
    int ret;

    ret = nz_compat_stop_machine(nz_patch_cb, &info, cpu_online_mask);
    if (!ret) ret = info.ret;
    if (ret)
        nz_pr_err("neozygisk_mnt_guard: stop_machine patch failed: %d\n",
                  ret);
    return ret;
}

static int nz_build_trampoline_b4(void) {
    u32 *code;
    unsigned long code_addr;
    unsigned long flush_len;
    int ret;

    if (!nz_cond_target_safe(nz_orig_insn, 4)) return -EINVAL;

    code = nz_call_module_alloc(PAGE_SIZE);
    if (!code) return -ENOMEM;

    code_addr = (unsigned long) code;
    ret = nz_call_set_memory_rw(code_addr, 1);
    if (ret) {
        nz_pr_err("neozygisk_mnt_guard: trampoline set_memory_rw failed: %d\n",
                  ret);
        goto err_free;
    }

    /* BTI c landing pad at trampoline entry (NOP on non-BTI CPUs). */
    code[0] = NZ_ARM64_BTI_C;

    if (nz_is_cond_branch(nz_orig_insn)) {
        unsigned long target = nz_cond_target(nz_orig_insn);
        bool ok;

        if (nz_is_cbz_cbnz(nz_orig_insn))
            ok = nz_emit_cbz_cbnz(&code[1], nz_orig_insn, code_addr + 4,
                                  code_addr + 12);
        else if (nz_is_tbz_tbnz(nz_orig_insn))
            ok = nz_emit_tbz_tbnz(&code[1], nz_orig_insn, code_addr + 4,
                                  code_addr + 12);
        else
            ok = nz_emit_bcond(&code[1], nz_orig_insn, code_addr + 4,
                               code_addr + 12);

        if (!ok ||
            !nz_emit_branch(&code[2], code_addr + 8,
                            nz_copy_mnt_ns_addr + 4) ||
            !nz_emit_branch(&code[3], code_addr + 12, target)) {
            ret = -ERANGE;
            goto err_free;
        }
        flush_len = 16;
    } else {
        code[1] = nz_orig_insn;
        if (!nz_emit_branch(&code[2], code_addr + 8,
                            nz_copy_mnt_ns_addr + 4)) {
            ret = -ERANGE;
            goto err_free;
        }
        flush_len = 12;
    }

    /* Enforce W^X: drop write permission before enabling execute. */
    ret = nz_call_set_memory_ro(code_addr, 1);
    if (ret) {
        nz_pr_err("neozygisk_mnt_guard: trampoline set_memory_ro failed: %d\n",
                  ret);
        goto err_free;
    }

    ret = nz_call_set_memory_x(code_addr, 1);
    if (ret) {
        nz_pr_err("neozygisk_mnt_guard: trampoline set_memory_x failed: %d\n",
                  ret);
        goto err_free;
    }

    nz_call_dcache_flush(code_addr, code_addr + flush_len);
    nz_call_icache_flush(code_addr, code_addr + flush_len);
    isb();

    nz_trampoline = code;
    nz_orig_copy = (nz_copy_mnt_ns_fn) code;
    return 0;

err_free:
    nz_call_module_memfree(code);
    return ret;
}

static int nz_pick_b16_scratch_reg(void) {
    bool x16_busy = false;
    bool x17_busy = false;
    int i;

    for (i = 0; i < 4; i++) {
        if (nz_insn_may_write_reg(nz_orig_insns[i], 16)) x16_busy = true;
        if (nz_insn_may_write_reg(nz_orig_insns[i], 17)) x17_busy = true;
    }
    if (!x16_busy) return 16;
    if (!x17_busy) return 17;
    return -1;
}

static int nz_build_trampoline_b16(void) {
    u32 *code;
    unsigned long code_addr;
    u64 target;
    u32 ldr_insn;
    u32 ret_insn;
    bool conditional;
    unsigned long flush_len;
    int reg;
    int ret;

    if (!nz_cond_target_safe(nz_orig_insns[0], 16)) return -EINVAL;

    reg = nz_pick_b16_scratch_reg();
    if (reg < 0) return -EINVAL;

    ldr_insn = 0x58000040u | (u32) reg;        /* ldr x<reg>, #8 */
    ret_insn = 0xd65f0000u | ((u32) reg << 5); /* ret x<reg> (BTYPE=00) */

    code = nz_call_module_alloc(PAGE_SIZE);
    if (!code) return -ENOMEM;

    code_addr = (unsigned long) code;
    ret = nz_call_set_memory_rw(code_addr, 1);
    if (ret) {
        nz_pr_err("neozygisk_mnt_guard: trampoline set_memory_rw failed: %d\n",
                  ret);
        goto err_free;
    }

    conditional = nz_is_cond_branch(nz_orig_insns[0]);
    code[0] = NZ_ARM64_BTI_C;

    if (conditional) {
        bool ok;

        /*
         * Relocate the conditional branch to jump to the 8-byte aligned taken
         * stub at code[10] (+40).  RET <reg> clears PSTATE.BTYPE so jumping
         * into the middle of copy_mnt_ns never faults on BTI kernels.
         */
        if (nz_is_cbz_cbnz(nz_orig_insns[0]))
            ok = nz_emit_cbz_cbnz(&code[1], nz_orig_insns[0], code_addr + 4,
                                  code_addr + 40);
        else if (nz_is_tbz_tbnz(nz_orig_insns[0]))
            ok = nz_emit_tbz_tbnz(&code[1], nz_orig_insns[0], code_addr + 4,
                                  code_addr + 40);
        else
            ok = nz_emit_bcond(&code[1], nz_orig_insns[0], code_addr + 4,
                               code_addr + 40);
        if (!ok) {
            ret = -ERANGE;
            goto err_free;
        }
    } else {
        code[1] = nz_orig_insns[0];
    }

    code[2] = nz_orig_insns[1];
    code[3] = nz_orig_insns[2];
    code[4] = nz_orig_insns[3];
    code[5] = NZ_ARM64_NOP; /* align code[8] literal to 8 bytes */
    code[6] = ldr_insn;
    code[7] = ret_insn;
    target = (u64) (nz_copy_mnt_ns_addr + 16);
    memcpy(&code[8], &target, sizeof(target));
    flush_len = 40;

    if (conditional) {
        code[10] = ldr_insn;
        code[11] = ret_insn;
        target = (u64) nz_cond_target(nz_orig_insns[0]);
        memcpy(&code[12], &target, sizeof(target));
        flush_len = 56;
    }

    ret = nz_call_set_memory_ro(code_addr, 1);
    if (ret) {
        nz_pr_err("neozygisk_mnt_guard: trampoline set_memory_ro failed: %d\n",
                  ret);
        goto err_free;
    }

    ret = nz_call_set_memory_x(code_addr, 1);
    if (ret) {
        nz_pr_err("neozygisk_mnt_guard: trampoline set_memory_x failed: %d\n",
                  ret);
        goto err_free;
    }

    nz_call_dcache_flush(code_addr, code_addr + flush_len);
    nz_call_icache_flush(code_addr, code_addr + flush_len);
    isb();

    nz_trampoline = code;
    nz_orig_copy = (nz_copy_mnt_ns_fn) code;
    return 0;

err_free:
    nz_call_module_memfree(code);
    return ret;
}

static noinline struct mnt_namespace *__nocfi nz_guard_copy_mnt_ns(
    unsigned long flags, struct mnt_namespace *ns,
    struct user_namespace *user_ns, struct fs_struct *new_fs);

static bool nz_verify_patched_insns(const void *addr, const u32 *expected,
                                    size_t words) {
    u32 readback[ARRAY_SIZE(nz_orig_insns)];

    if (words == 0 || words > ARRAY_SIZE(readback)) return false;
    if (nz_compat_copy_from_kernel_nofault(readback, addr, words * sizeof(u32)))
        return false;
    return memcmp(readback, expected, words * sizeof(u32)) == 0;
}

static int nz_install_hook(void) {
    bool b4_possible;
    bool b16_possible = true;
    u64 target;
    int i;
    int ret;

    if (nz_compat_copy_from_kernel_nofault(nz_orig_insns,
                                           (void *) nz_copy_mnt_ns_addr,
                                           sizeof(nz_orig_insns))) {
        nz_pr_err("neozygisk_mnt_guard: cannot read copy_mnt_ns prologue\n");
        return -EFAULT;
    }
    nz_orig_insn = nz_orig_insns[0];
    nz_pr_info("neozygisk_mnt_guard: copy_mnt_ns prologue=%#x %#x %#x %#x\n",
               nz_orig_insns[0], nz_orig_insns[1], nz_orig_insns[2],
               nz_orig_insns[3]);

    b4_possible = nz_can_emulate_first_insn(nz_orig_insn) &&
                  nz_cond_target_safe(nz_orig_insn, 4) &&
                  nz_emit_branch(&nz_patch_insns[0], nz_copy_mnt_ns_addr,
                                 (unsigned long) nz_guard_copy_mnt_ns);
    if (nz_is_cond_branch(nz_orig_insn)) {
        if (!nz_cond_target_safe(nz_orig_insn, 16)) b16_possible = false;
        for (i = 1; i < 4; i++) {
            if (!nz_is_relocatable_insn(nz_orig_insns[i]))
                b16_possible = false;
        }
    } else {
        for (i = 0; i < 4; i++) {
            if (!nz_is_relocatable_insn(nz_orig_insns[i]))
                b16_possible = false;
        }
    }
    if (nz_pick_b16_scratch_reg() < 0) b16_possible = false;

    if (!b4_possible && !b16_possible) {
        nz_pr_err("neozygisk_mnt_guard: no safe hook form for prologue\n");
        return -EINVAL;
    }

    if (!nz_force_b16 && b4_possible) {
        ret = nz_build_trampoline_b4();
        if (!ret) {
            nz_patch_words = NZ_PATCH_B;
            nz_patch_mode = "b";
            ret = nz_write_insns((void *) nz_copy_mnt_ns_addr,
                                 nz_patch_insns, nz_orig_insns,
                                 nz_patch_words);
            if (ret || !nz_verify_patched_insns((void *) nz_copy_mnt_ns_addr,
                                                nz_patch_insns,
                                                nz_patch_words)) {
                if (!ret) {
                    nz_pr_err("neozygisk_mnt_guard: 4-byte patch readback mismatch\n");
                    nz_write_insns((void *) nz_copy_mnt_ns_addr, nz_orig_insns,
                                   nz_patch_insns, nz_patch_words);
                    ret = -EFAULT;
                }
                nz_call_module_memfree(nz_trampoline);
                nz_trampoline = NULL;
                nz_orig_copy = NULL;
                return ret;
            }
            nz_patched = true;
            nz_pr_info("neozygisk_mnt_guard: patched with 4-byte B\n");
            return 0;
        }
        if (!b16_possible) {
            nz_pr_err("neozygisk_mnt_guard: cannot build 4-byte trampoline: "
                      "%d\n",
                      ret);
            return ret;
        }
        nz_pr_warn("neozygisk_mnt_guard: 4-byte trampoline failed: %d; using "
                   "16-byte hook\n",
                   ret);
    }

    if (!b16_possible) {
        nz_pr_err("neozygisk_mnt_guard: first four instructions are not "
                  "relocatable\n");
        return -EINVAL;
    }

    ret = nz_build_trampoline_b16();
    if (ret) return ret;

    nz_patch_insns[0] = 0x58000050u; /* ldr x16, #8 */
    nz_patch_insns[1] = 0xd61f0200u; /* br x16 (target is function entry) */
    target = (u64) nz_guard_copy_mnt_ns;
    memcpy(&nz_patch_insns[2], &target, sizeof(target));
    nz_patch_words = NZ_PATCH_LDR;
    nz_patch_mode = "ldr";

    ret = nz_write_insns((void *) nz_copy_mnt_ns_addr, nz_patch_insns,
                         nz_orig_insns, nz_patch_words);
    if (ret || !nz_verify_patched_insns((void *) nz_copy_mnt_ns_addr,
                                        nz_patch_insns, nz_patch_words)) {
        if (!ret) {
            nz_pr_err("neozygisk_mnt_guard: 16-byte patch readback mismatch\n");
            nz_write_insns((void *) nz_copy_mnt_ns_addr, nz_orig_insns,
                           nz_patch_insns, nz_patch_words);
            ret = -EFAULT;
        }
        nz_call_module_memfree(nz_trampoline);
        nz_trampoline = NULL;
        nz_orig_copy = NULL;
        return ret;
    }

    nz_patched = true;
    nz_pr_info("neozygisk_mnt_guard: patched with 16-byte ldr/br\n");
    return 0;
}

static bool nz_starts_with(const char *value, const char *prefix) {
    size_t len;

    if (!value || !prefix) return false;
    len = strlen(prefix);
    return strncmp(value, prefix, len) == 0;
}

static void nz_note_guard_ns(u32 elapsed_us) {
    unsigned int bucket;
    unsigned int i;

    atomic64_inc(&nz_guard_ns);
    atomic64_add(elapsed_us, &nz_guard_ns_total_us);
    for (;;) {
        s64 old = atomic64_read(&nz_guard_ns_max_us);

        if (elapsed_us <= old ||
            atomic64_cmpxchg(&nz_guard_ns_max_us, old, elapsed_us) == old)
            break;
    }
    bucket = NZ_LATENCY_BUCKETS - 1;
    for (i = 0; i < NZ_LATENCY_BUCKETS; i++) {
        if (elapsed_us <= nz_latency_upper_us[i]) {
            bucket = i;
            break;
        }
    }
    atomic64_inc(&nz_guard_ns_hist[bucket]);

    atomic_set(&nz_last_guard_pid, current->pid);
    atomic_set(&nz_last_guard_us,
               (int) min_t(u32, elapsed_us, (u32) INT_MAX));
}

static bool nz_source_is_module(const char *source) {
    if (!*nz_root_manager || !source) return false;
    return !strcasecmp(source, nz_root_manager);
}

static void nz_cache_ksu_source(const char *source) {
    unsigned long flags;

    if (!source || !*source) return;
    spin_lock_irqsave(&nz_ksu_source_lock, flags);
    if (strcmp(nz_ksu_source_cache, source))
        strscpy(nz_ksu_source_cache, source, sizeof(nz_ksu_source_cache));
    spin_unlock_irqrestore(&nz_ksu_source_lock, flags);
}

/*
 * Walk up at most NZ_MAX_DENTRY_DEPTH ancestors under RCU to check whether
 * `dentry` lies under a directory named `name` (optionally requiring its
 * immediate parent to match `parent_name`). Returns true conservatively if the
 * depth bound is exceeded so deep module trees are never missed.
 */
#define NZ_MAX_DENTRY_DEPTH 16
static bool nz_dentry_under_name(const struct dentry *dentry, const char *name,
                                 const char *parent_name) {
    const struct dentry *cur;
    bool matched = false;
    unsigned int depth = 0;

    if (!dentry) return false;
    rcu_read_lock();
    cur = dentry;
    while (cur && depth < NZ_MAX_DENTRY_DEPTH) {
        const struct dentry *parent = READ_ONCE(cur->d_parent);
        const char *cur_name = READ_ONCE(cur->d_name.name);

        if (cur_name && !strcmp(cur_name, name)) {
            if (!parent_name) {
                matched = true;
                break;
            }
            if (parent && parent != cur) {
                const char *p_name = READ_ONCE(parent->d_name.name);
                if (p_name && !strcmp(p_name, parent_name)) {
                    matched = true;
                    break;
                }
            }
        }
        if (!parent || parent == cur) break;
        cur = parent;
        depth++;
    }
    if (depth == NZ_MAX_DENTRY_DEPTH) matched = true;
    rcu_read_unlock();
    return matched;
}

static bool nz_mountpoint_names_modules(const struct mount *mnt);

/*
 * Cheap pre-scan used before the d_path phase: a module mount is either the
 * root manager's own mount (source == root_manager), the KernelSU loop device
 * that carries /data/adb/modules, or a bind mount whose root lies under
 * .../adb/modules. Ordinary system/storage bind mounts are skipped here.
 */
static bool nz_ns_has_module_source(struct mnt_namespace *ns) {
    struct mount *mnt;
    unsigned long flags;
    char cached[64];
    unsigned long scanned = 0;
    int state;

    if (!*nz_root_manager) return true;

    state = atomic_read(&nz_ksu_source_state);
    spin_lock_irqsave(&nz_ksu_source_lock, flags);
    strscpy(cached, nz_ksu_source_cache, sizeof(cached));
    spin_unlock_irqrestore(&nz_ksu_source_lock, flags);

    list_for_each_entry(mnt, &ns->list, mnt_list) {
        const char *source = mnt->mnt_devname;

        scanned++;
        if (nz_source_is_module(source)) goto found;
        if (state == NZ_KSU_SOURCE_PRESENT && source && !strcmp(source, cached))
            goto found;
        if (source && nz_starts_with(source, "/dev/block/loop"))
            goto found;
        if (mnt->mnt.mnt_sb && mnt->mnt.mnt_root &&
            mnt->mnt.mnt_root != mnt->mnt.mnt_sb->s_root &&
            nz_dentry_under_name(mnt->mnt.mnt_root, "modules", "adb"))
            goto found;
        if (nz_mountpoint_names_modules(mnt)) goto found;
    }
    if (READ_ONCE(nz_guard_stats)) atomic64_add(scanned, &nz_scanned_mounts);
    return false;
found:
    if (READ_ONCE(nz_guard_stats)) atomic64_add(scanned, &nz_scanned_mounts);
    return true;
}

static bool nz_is_stacked_root_mount(struct mount *root, struct mount *target) {
    struct mount *cur = root;
    unsigned int depth = 0;

    while (cur && depth < 16) {
        struct mount *child;
        struct mount *next = NULL;

        if (cur == target) return true;
        list_for_each_entry(child, &cur->mnt_mounts, mnt_child) {
            if (child->mnt_mountpoint == cur->mnt.mnt_root) next = child;
        }
        cur = next;
        depth++;
    }
    return false;
}

static bool nz_root_chain_is_shared(struct mount *root) {
    struct mount *cur = root;
    unsigned int depth = 0;

    while (cur && depth < 16) {
        struct mount *child;
        struct mount *next = NULL;

        if ((cur->mnt.mnt_flags & MNT_SHARED) || cur->mnt_master) return true;
        list_for_each_entry(child, &cur->mnt_mounts, mnt_child) {
            if (child->mnt_mountpoint == cur->mnt.mnt_root) next = child;
        }
        cur = next;
        depth++;
    }
    return false;
}

static unsigned int nz_mount_depth(struct mount *mnt) {
    unsigned int depth = 0;

    while (mnt && mnt->mnt_parent != mnt && depth < 4096) {
        mnt = mnt->mnt_parent;
        depth++;
    }
    return depth;
}

static void nz_sort_candidates(struct mount **candidates, unsigned int count) {
    unsigned int i;

    for (i = 1; i < count; i++) {
        struct mount *key = candidates[i];
        unsigned int key_depth = nz_mount_depth(key);
        unsigned int j = i;

        while (j > 0 && nz_mount_depth(candidates[j - 1]) < key_depth) {
            candidates[j] = candidates[j - 1];
            j--;
        }
        candidates[j] = key;
    }
}

/*
 * Check if a candidate mount or any of its descendants is MNT_LOCKED.
 * mount_lock must be held.
 */
static bool nz_subtree_has_locked(struct mount *root) {
    struct mount *p = root;
    unsigned int visited = 0;

    while (p && visited < 4096) {
        if (p->mnt.mnt_flags & MNT_LOCKED) return true;
        visited++;

        if (!list_empty(&p->mnt_mounts)) {
            p = list_first_entry(&p->mnt_mounts, struct mount, mnt_child);
            continue;
        }

        while (p != root) {
            struct mount *parent = p->mnt_parent;

            if (p->mnt_child.next != &parent->mnt_mounts) {
                p = list_next_entry(p, mnt_child);
                break;
            }
            p = parent;
        }
        if (p == root) break;
    }
    return false;
}

static void nz_find_ksu_loop_source(struct mnt_namespace *ns, char *path_buf,
                                    char *ksu_source, size_t ksu_source_size) {
    struct mount *mnt;
    int state;

    ksu_source[0] = '\0';
    state = atomic_read(&nz_ksu_source_state);
    if (state == NZ_KSU_SOURCE_ABSENT) return;
    if (state == NZ_KSU_SOURCE_PRESENT) {
        unsigned long flags;
        bool cache_hit = false;

        spin_lock_irqsave(&nz_ksu_source_lock, flags);
        strscpy(ksu_source, nz_ksu_source_cache, ksu_source_size);
        spin_unlock_irqrestore(&nz_ksu_source_lock, flags);

        if (ksu_source[0]) {
            list_for_each_entry(mnt, &ns->list, mnt_list) {
                if (mnt->mnt_devname && !strcmp(mnt->mnt_devname, ksu_source)) {
                    cache_hit = true;
                    break;
                }
            }
        }
        if (cache_hit) return;
        ksu_source[0] = '\0';
        atomic_set(&nz_ksu_source_state, NZ_KSU_SOURCE_UNKNOWN);
    }

    list_for_each_entry(mnt, &ns->list, mnt_list) {
        struct path path;
        char *name;

        if (!mnt->mnt_devname ||
            !nz_starts_with(mnt->mnt_devname, "/dev/block/loop"))
            continue;

        path.mnt = &mnt->mnt;
        path.dentry = mnt->mnt.mnt_root;
        name = nz_format_mount_path(&path, path_buf, PATH_MAX);
        if (IS_ERR(name)) continue;
        if (!strcmp(name, "/data/adb/modules")) {
            strscpy(ksu_source, mnt->mnt_devname, ksu_source_size);
            break;
        }
    }

    if (ksu_source[0]) {
        nz_cache_ksu_source(ksu_source);
        atomic_set(&nz_ksu_source_state, NZ_KSU_SOURCE_PRESENT);
    }
    /*
     * Do not latch ABSENT on a miss: early in copy_mnt_ns the loop-backed
     * /data/adb/modules mount may not exist yet. Stay UNKNOWN so later
     * namespaces re-probe instead of permanently disabling detection.
     */
}

/*
 * Collect module-mount candidates under namespace_sem only.
 *
 * d_absolute_path()/d_path() take mount_lock internally, so this phase must
 * not hold mount_lock.
 */
static bool nz_mountpoint_names_modules(const struct mount *mnt) {
    return nz_dentry_under_name(READ_ONCE(mnt->mnt_mountpoint), "modules", NULL);
}

static unsigned int nz_collect_candidates(struct mnt_namespace *ns,
                                          struct mount **candidates,
                                          unsigned int capacity,
                                          char *path_buf,
                                          const char *ksu_source,
                                          bool *truncated) {
    struct mount *root = ns->root;
    struct mount *mnt;
    char *mount_path = path_buf;
    char *root_path = path_buf + PATH_MAX;
    unsigned int count = 0;

    *truncated = false;
    if (!root) return 0;

    list_for_each_entry(mnt, &ns->list, mnt_list) {
        const char *source = mnt->mnt_devname;
        bool matched = false;

        if (mnt->mnt_parent == mnt || nz_is_stacked_root_mount(root, mnt))
            continue;

        /* Fast path: check cheap source matches before touching d_path. */
        if (nz_source_is_module(source)) {
            matched = true;
        } else if (ksu_source && *ksu_source && source &&
                   !strcmp(source, ksu_source)) {
            matched = true;
        }

        /* Bind-mount root check: skip when mounted at filesystem root. */
        if (!matched && mnt->mnt.mnt_sb &&
            mnt->mnt.mnt_root != mnt->mnt.mnt_sb->s_root) {
            char *rp = nz_compat_dentry_path_raw(mnt->mnt.mnt_root, root_path,
                                                 PATH_MAX);
            if (IS_ERR(rp)) {
                atomic64_inc(&nz_dpath_failures);
            } else if (nz_starts_with(rp, "/adb/modules")) {
                matched = true;
            }
        }

        if (!matched && nz_mountpoint_names_modules(mnt)) {
            struct path mount_path_obj = {
                .mnt = &mnt->mnt,
                .dentry = mnt->mnt.mnt_root,
            };
            char *mp = nz_format_mount_path(&mount_path_obj, mount_path,
                                            PATH_MAX);
            if (IS_ERR(mp)) {
                atomic64_inc(&nz_dpath_failures);
                continue;
            }
            if (nz_starts_with(mp, "/data/adb/modules")) matched = true;
        }

        if (!matched) continue;

        if (count == capacity) {
            atomic64_inc(&nz_unmount_overflow);
            *truncated = true;
            break;
        }
        candidates[count++] = mnt;
    }

    if (READ_ONCE(nz_guard_stats)) atomic64_add(count, &nz_candidate_mounts);
    return count;
}

/*
 * Privatize every non-root mount (when requested), then filter the collected
 * candidates to those that are safe to detach.  mount_lock is held here, so
 * no d_path().
 */
static unsigned int nz_privatize_and_filter(struct mnt_namespace *ns,
                                            struct mount **candidates,
                                            unsigned int count,
                                            bool privatize,
                                            bool privatize_candidates,
                                            bool *root_shared) {
    struct mount *root = ns->root;
    struct mount *mnt;
    unsigned int written = 0;
    unsigned long privatized = 0;
    unsigned int i;

    *root_shared = false;
    if (!root) return 0;

    write_seqlock(nz_syms.mount_lock);

    *root_shared = nz_root_chain_is_shared(root);
    WRITE_ONCE(nz_last_root_shared, *root_shared);

    if (privatize) {
        list_for_each_entry(mnt, &ns->list, mnt_list) {
            if (nz_is_stacked_root_mount(root, mnt)) continue;

            /*
             * Demote shared mounts to slave (preserving master:X) instead of
             * MS_PRIVATE so ordinary mounts keep Android's stock propagation
             * tree while blocking reverse propagation back to init.
             */
            if (mnt->mnt.mnt_flags & MNT_SHARED) {
                nz_call_change_mnt_propagation(mnt, MS_SLAVE);
                privatized++;
            }
            if (mnt->mnt.mnt_flags & MNT_SHARED)
                atomic64_inc(&nz_residual);
        }
    }

    for (i = 0; i < count; i++) {
        mnt = candidates[i];
        if (!mnt || mnt->mnt_ns != ns || (mnt->mnt.mnt_flags & MNT_UMOUNT))
            continue;
        if (nz_subtree_has_locked(mnt)) {
            atomic64_inc(&nz_unmount_locked_skips);
            continue;
        }
        /*
         * Privatize only the matched module mount before detaching it so
         * non-module mounts keep their master propagation intact.
         */
        if ((privatize || privatize_candidates) &&
            ((mnt->mnt.mnt_flags & MNT_SHARED) || mnt->mnt_master)) {
            nz_call_change_mnt_propagation(mnt, MS_PRIVATE);
        }
        if ((mnt->mnt.mnt_flags & MNT_SHARED) || mnt->mnt_master) {
            atomic64_inc(&nz_unmount_shared_skips);
            continue;
        }
        candidates[written++] = mnt;
    }

    write_sequnlock(nz_syms.mount_lock);
    if (privatized) atomic64_add(privatized, &nz_privatized);
    return written;
}

/*
 * Caller must hold down_write(nz_syms.namespace_sem) and pass a pre-allocated
 * path_buf of size PATH_MAX * 2.
 */
static int nz_apply_guard_locked(struct mnt_namespace *ns, char *path_buf,
                                 bool *normalized, bool *deterministic_skip,
                                 bool do_privatize, bool do_unmount) {
    struct mount **candidates = NULL;
    char ksu_source[64] = {0};
    unsigned int capacity;
    unsigned int count;
    unsigned int i;
    unsigned int pass;
    u64 start_ns;
    u32 elapsed_us;
    bool root_shared = false;
    bool completed = false;
    bool truncated = false;
    int ret = 0;

    if (deterministic_skip) *deterministic_skip = false;
    if (!ns->root) {
        *normalized = true;
        return 0;
    }

    start_ns = READ_ONCE(nz_guard_stats) ? ktime_get_ns() : 0;

    if (!do_unmount) {
        bool ignored_root_shared = false;

        atomic64_inc(&nz_guarded_namespaces);
        if (do_privatize)
            nz_privatize_and_filter(ns, NULL, 0, true, false,
                                    &ignored_root_shared);
        *normalized = true;
        if (start_ns)
            nz_note_guard_ns((u32) div_u64(ktime_get_ns() - start_ns,
                                          NSEC_PER_USEC));
        return 0;
    }

    if (!nz_ns_has_module_source(ns)) {
        bool ignored_root_shared = false;

        atomic64_inc(&nz_skipped_no_candidates);
        if (do_privatize)
            nz_privatize_and_filter(ns, NULL, 0, true, false,
                                    &ignored_root_shared);
        *normalized = true;
        goto out;
    }

    capacity = min_t(unsigned int, ns->mounts + 1, NZ_MAX_CANDIDATES);
    candidates = kcalloc(capacity, sizeof(*candidates), GFP_NOWAIT);
    if (!candidates) {
        /* Drop write lock only if needed? Caller holds namespace_sem; fall back
         * to GFP_NOFS to avoid filesystem reclaim deadlocks while still
         * succeeding under moderate memory pressure. */
        candidates = kcalloc(capacity, sizeof(*candidates), GFP_NOFS);
        if (!candidates) {
            ret = -ENOMEM;
            goto out;
        }
    }

    atomic64_inc(&nz_guarded_namespaces);

    /* Cache KernelSU loop source once before pass 0 detaches /data/adb/modules. */
    nz_find_ksu_loop_source(ns, path_buf, ksu_source, sizeof(ksu_source));

    for (pass = 0; pass < NZ_UNMOUNT_PASSES; pass++) {
        unsigned int before_mounts;
        unsigned int after_mounts;

        count = nz_collect_candidates(ns, candidates, capacity, path_buf,
                                      ksu_source, &truncated);
        count = nz_privatize_and_filter(ns, candidates, count,
                                        do_privatize && pass == 0,
                                        !do_privatize, &root_shared);
        if (!count) {
            completed = true;
            break;
        }

        if (READ_ONCE(nz_require_private_root) && root_shared) {
            atomic64_add(count, &nz_unmount_root_skips);
            if (deterministic_skip) *deterministic_skip = true;
            break;
        }

        nz_sort_candidates(candidates, count);
        before_mounts = ns->mounts;
        write_seqlock(nz_syms.mount_lock);
        for (i = 0; i < count; i++) {
            struct mount *m = candidates[i];

            if (!m || m->mnt_ns != ns || (m->mnt.mnt_flags & MNT_UMOUNT))
                continue;
            /*
             * Pass how=0 (NO UMOUNT_PROPAGATE): detach strictly inside this
             * namespace. Even if m->mnt_parent is the shared/slave root "/",
             * this guarantees we never propagate an unmount back to init.
             */
            nz_call_umount_tree(m, 0);
        }
        write_sequnlock(nz_syms.mount_lock);
        after_mounts = ns->mounts;

        nz_call_namespace_unlock();
        atomic64_add(before_mounts > after_mounts
                         ? before_mounts - after_mounts
                         : 0,
                     &nz_mounts_removed);
        atomic64_inc(&nz_unmount_passes);

        /*
         * Re-acquire namespace_sem to maintain caller's lock invariant.
         * Since ns->list already exposes all stacked/overmounted mounts, a
         * second pass is only needed when the candidate buffer truncated.
         */
        down_write(nz_syms.namespace_sem);
        if (!truncated) {
            completed = true;
            break;
        }
    }

    if (completed && !truncated) *normalized = true;

out:
    kfree(candidates);
    if (start_ns) {
        elapsed_us = (u32) div_u64(ktime_get_ns() - start_ns, NSEC_PER_USEC);
        nz_note_guard_ns(elapsed_us);
    }
    return ret;
}

static bool nz_ns_has_user_storage_locked(struct mnt_namespace *ns, char *buf) {
    struct mount *m;

    list_for_each_entry(m, &ns->list, mnt_list) {
        struct path path = {
            .mnt = &m->mnt,
            .dentry = m->mnt.mnt_root,
        };
        const char *source = m->mnt_devname;
        char *name;

        if (!path.dentry) continue;
        /*
         * User storage is served from tmpfs/sdcardfs/fuse/overlay, /data/media,
         * or a block device (or empty source). Skipping other sources keeps this
         * precheck from turning into a full d_path() sweep of system mounts.
         */
        if (source && *source &&
            !nz_starts_with(source, "tmpfs") &&
            !nz_starts_with(source, "sdcardfs") &&
            !nz_starts_with(source, "fuse") &&
            !nz_starts_with(source, "/dev/fuse") &&
            !nz_starts_with(source, "/data/media") &&
            !nz_starts_with(source, "overlay") &&
            !nz_starts_with(source, "/dev/block/"))
            continue;
        name = nz_format_mount_path(&path, buf, PATH_MAX);
        if (IS_ERR(name)) continue;

        if (nz_starts_with(name, "/mnt/user/") ||
            nz_starts_with(name, "/mnt/pass_through/") ||
            !strcmp(name, "/storage/emulated") ||
            !strcmp(name, "/storage/self/primary"))
            return true;
    }
    return false;
}

static void nz_queue_pending_ns(struct mnt_namespace *ns) {
    struct nz_pending_ns *pending;
    unsigned long flags;

    if (!READ_ONCE(nz_pending_work_ready)) return;

    if ((u64) atomic64_read(&nz_pending_namespaces) >= NZ_MAX_PENDING_NS) {
        atomic64_inc(&nz_pending_overflow);
        return;
    }

    pending = kzalloc(sizeof(*pending), GFP_KERNEL);
    if (!pending) {
        atomic64_inc(&nz_normalize_failures);
        nz_record_error(-ENOMEM);
        return;
    }

    get_mnt_ns(ns);
    pending->ns = ns;
    pending->backoff_secs = 1;
    pending->next_jiffies = jiffies + HZ;
    INIT_LIST_HEAD(&pending->node);

    spin_lock_irqsave(&nz_pending_lock, flags);
    if (!READ_ONCE(nz_pending_work_ready)) {
        spin_unlock_irqrestore(&nz_pending_lock, flags);
        nz_call_put_mnt_ns(ns);
        kfree(pending);
        return;
    }
    list_add_tail(&pending->node, &nz_pending_list);
    atomic64_inc(&nz_pending_namespaces);
    spin_unlock_irqrestore(&nz_pending_lock, flags);

    schedule_delayed_work(&nz_pending_work, HZ);
}

static void nz_normalize_mnt_ns(struct mnt_namespace *ns) {
    bool has_storage;
    bool normalized = false;
    bool do_unmount = (nz_unmount_mode == NZ_UMOUNT_COPY_MNT_NS);
    char *path_buf;
    int ret;

    path_buf = kmalloc(PATH_MAX * 2, GFP_KERNEL);
    if (!path_buf) {
        atomic64_inc(&nz_normalize_failures);
        nz_record_error(-ENOMEM);
        return;
    }

    /*
     * Even before new_ns is attached to current->nsproxy, its mounts are
     * linked into upstream peer/slave groups and can be mutated by concurrent
     * propagation under namespace_sem.
     */
    down_read(nz_syms.namespace_sem);
    has_storage = nz_ns_has_user_storage_locked(ns, path_buf);
    up_read(nz_syms.namespace_sem);

    if (!has_storage) {
        kfree(path_buf);
        atomic64_inc(&nz_skipped_no_storage);
        nz_queue_pending_ns(ns);
        return;
    }

    down_write(nz_syms.namespace_sem);
    ret = nz_apply_guard_locked(ns, path_buf, &normalized, NULL, true,
                                do_unmount);
    up_write(nz_syms.namespace_sem);

    kfree(path_buf);
    if (ret) {
        atomic64_inc(&nz_normalize_failures);
        if (do_unmount) atomic64_inc(&nz_unmount_failures);
        nz_record_error(ret);
    }
}

static bool nz_pending_ns_alive(const struct nz_pending_ns *pending) {
    return refcount_read(&pending->ns->ns.count) > 1;
}

static void nz_pending_work_fn(struct work_struct *work) {
    LIST_HEAD(local);
    struct nz_pending_ns *pending;
    struct nz_pending_ns *tmp;
    char *path_buf;
    unsigned long now = jiffies;
    unsigned long next_delay = 0;
    bool has_remaining = false;
    bool do_unmount = (nz_unmount_mode == NZ_UMOUNT_COPY_MNT_NS);
    unsigned long flags;

    (void) work;

    spin_lock_irqsave(&nz_pending_lock, flags);
    list_splice_init(&nz_pending_list, &local);
    spin_unlock_irqrestore(&nz_pending_lock, flags);

    if (list_empty(&local)) return;

    path_buf = kmalloc(PATH_MAX * 2, GFP_KERNEL);

    list_for_each_entry_safe(pending, tmp, &local, node) {
        bool has_storage = false;
        bool normalized = false;
        bool deterministic_skip = false;
        bool done = false;

        /* Check liveness first before taking namespace_sem or scanning paths. */
        if (!nz_pending_ns_alive(pending)) {
            atomic64_inc(&nz_deferred_dropped);
            done = true;
        } else if (time_before(now, pending->next_jiffies)) {
            /* Not due yet under exponential backoff. */
        } else if (!path_buf) {
            atomic64_inc(&nz_normalize_failures);
            nz_record_error(-ENOMEM);
            pending->elapsed_secs += pending->backoff_secs;
            if (pending->elapsed_secs >= NZ_PENDING_MAX_SECS) {
                atomic64_inc(&nz_deferred_timeouts);
                done = true;
            } else {
                pending->next_jiffies = now + pending->backoff_secs * HZ;
            }
        } else {
            down_read(nz_syms.namespace_sem);
            has_storage = nz_ns_has_user_storage_locked(pending->ns, path_buf);
            up_read(nz_syms.namespace_sem);

            if (has_storage) {
                int ret;

                down_write(nz_syms.namespace_sem);
                ret = nz_apply_guard_locked(pending->ns, path_buf, &normalized,
                                            &deterministic_skip, true,
                                            do_unmount);
                up_write(nz_syms.namespace_sem);

                if (ret) {
                    atomic64_inc(&nz_normalize_failures);
                    if (do_unmount) atomic64_inc(&nz_unmount_failures);
                    nz_record_error(ret);
                }
                if (normalized) {
                    atomic64_inc(&nz_deferred_normalized);
                    done = true;
                } else if (deterministic_skip) {
                    done = true;
                } else {
                    pending->elapsed_secs += pending->backoff_secs;
                    if (pending->elapsed_secs >= NZ_PENDING_MAX_SECS) {
                        atomic64_inc(&nz_deferred_timeouts);
                        done = true;
                    } else {
                        pending->backoff_secs =
                            min(pending->backoff_secs * 2u,
                                NZ_PENDING_MAX_BACKOFF_SECS);
                        pending->next_jiffies = now + pending->backoff_secs * HZ;
                    }
                }
            } else {
                pending->elapsed_secs += pending->backoff_secs;
                if (pending->elapsed_secs >= NZ_PENDING_MAX_SECS) {
                    atomic64_inc(&nz_deferred_timeouts);
                    done = true;
                } else {
                    pending->backoff_secs =
                        min(pending->backoff_secs * 2u,
                            NZ_PENDING_MAX_BACKOFF_SECS);
                    pending->next_jiffies = now + pending->backoff_secs * HZ;
                }
            }
        }

        if (done) {
            list_del(&pending->node);
            atomic64_dec(&nz_pending_namespaces);
            nz_call_put_mnt_ns(pending->ns);
            kfree(pending);
        } else {
            unsigned long rem =
                time_after(pending->next_jiffies, now)
                    ? (pending->next_jiffies - now)
                    : HZ;
            if (!has_remaining || rem < next_delay) next_delay = rem;
            has_remaining = true;
        }
    }

    kfree(path_buf);

    spin_lock_irqsave(&nz_pending_lock, flags);
    if (!list_empty(&local)) list_splice_tail(&local, &nz_pending_list);
    has_remaining = !list_empty(&nz_pending_list);
    spin_unlock_irqrestore(&nz_pending_lock, flags);

    if (has_remaining && READ_ONCE(nz_pending_work_ready))
        schedule_delayed_work(&nz_pending_work, next_delay ? next_delay : HZ);
}

static void nz_flush_pending_ns(void) {
    LIST_HEAD(local);
    struct nz_pending_ns *pending;
    struct nz_pending_ns *tmp;
    unsigned long flags;

    spin_lock_irqsave(&nz_pending_lock, flags);
    list_splice_init(&nz_pending_list, &local);
    spin_unlock_irqrestore(&nz_pending_lock, flags);

    list_for_each_entry_safe(pending, tmp, &local, node) {
        nz_call_put_mnt_ns(pending->ns);
        kfree(pending);
    }
    atomic64_set(&nz_pending_namespaces, 0);
}

/*
 * Keep slave propagation intact for core init-spawned infrastructure daemons
 * (vold, apexd, installd, zygote64/zygote itself) so multi-user / Work Profile
 * / Dual Apps (user 999) and USB OTG hotplug mounts continue to propagate.
 * App processes forked from zygote/usap have real_parent->pid != 1, and
 * zygote_next is still normalized.
 */
static bool nz_should_skip_system_daemon(void) {
    struct task_struct *parent;
    bool parent_is_init = false;

    if (!READ_ONCE(nz_skip_system_daemons)) return false;

    rcu_read_lock();
    parent = rcu_dereference(current->real_parent);
    if (parent && parent->pid == 1) parent_is_init = true;
    rcu_read_unlock();

    if (!parent_is_init) return false;

    if (!strcmp(current->comm, "vold") || !strcmp(current->comm, "apexd") ||
        !strcmp(current->comm, "installd") || !strcmp(current->comm, "init") ||
        !strcmp(current->comm, "zygote64") || !strcmp(current->comm, "zygote"))
        return true;

    return false;
}

static noinline struct mnt_namespace *__nocfi nz_guard_copy_mnt_ns(
    unsigned long flags, struct mnt_namespace *ns,
    struct user_namespace *user_ns, struct fs_struct *new_fs) {
    struct mnt_namespace *new_ns;

    atomic_inc(&nz_inflight);
    nz_audit_locks(1);
    new_ns = nz_call_orig_copy_mnt_ns(flags, ns, user_ns, new_fs);
    nz_audit_locks(2);
    if (!IS_ERR_OR_NULL(new_ns) && (flags & CLONE_NEWNS) && new_ns != ns) {
        atomic64_inc(&nz_calls);
        atomic64_inc(&nz_namespaces);
        if (READ_ONCE(nz_normalize)) {
            if (in_atomic()) {
                atomic64_inc(&nz_skipped_atomic);
            } else if (nz_should_skip_system_daemon()) {
                atomic64_inc(&nz_skipped_system_daemons);
            } else {
                nz_normalize_mnt_ns(new_ns);
            }
        }
    }
    atomic_dec(&nz_inflight);
    return new_ns;
}

static bool nz_is_target_unmount_uid(uid_t uid) {
    return uid == NZ_AID_WEBVIEW_ZYGOTE ||
           uid >= READ_ONCE(nz_unmount_min_uid);
}

static bool nz_is_target_setuid_transition(uid_t old_uid, uid_t new_uid) {
    if (old_uid == 0 && nz_is_target_unmount_uid(new_uid)) return true;
    /*
     * Isolated services (99000..99999) can be forked from webview_zygote
     * (1053) or app_zygote (90000..98999) where old_uid != 0.
     */
    if (new_uid >= NZ_AID_APP_ZYGOTE_START && new_uid != old_uid) return true;
    return false;
}

static int nz_clean_pid_ns(pid_t pid) {
    struct task_struct *task;
    struct mnt_namespace *ns = NULL;
    char *path_buf;
    bool normalized = false;
    int ret;

    if (pid <= 1) return -EINVAL;
    if (!nz_syms.umount_tree || !nz_syms.namespace_unlock ||
        !nz_syms.put_mnt_ns || !nz_syms.namespace_sem ||
        !nz_syms.mount_lock || !nz_syms.change_mnt_propagation) {
        return -EOPNOTSUPP;
    }

    rcu_read_lock();
    task = pid_task(find_vpid(pid), PIDTYPE_PID);
    if (task) get_task_struct(task);
    rcu_read_unlock();
    if (!task) return -ESRCH;

    task_lock(task);
    if (task->nsproxy && task->nsproxy->mnt_ns) {
        ns = task->nsproxy->mnt_ns;
        get_mnt_ns(ns);
    }
    task_unlock(task);
    put_task_struct(task);

    if (!ns) return -ENOENT;
    if (nz_syms.init_nsproxy && ns == nz_syms.init_nsproxy->mnt_ns) {
        nz_call_put_mnt_ns(ns);
        return -EPERM;
    }

    path_buf = kmalloc(PATH_MAX * 2, GFP_KERNEL);
    if (!path_buf) {
        nz_call_put_mnt_ns(ns);
        return -ENOMEM;
    }

    down_write(nz_syms.namespace_sem);
    /*
     * Keep non-module slave propagation intact (e.g. /mnt/user and /storage
     * in zygote64 for multi-user/OTG) while stripping all module mounts in
     * place so later copy_mnt_ns() clones produce contiguous mount IDs.
     */
    ret = nz_apply_guard_locked(ns, path_buf, &normalized, NULL, false, true);
    up_write(nz_syms.namespace_sem);

    kfree(path_buf);
    nz_call_put_mnt_ns(ns);
    if (!ret) atomic64_inc(&nz_clean_pid_calls);
    return ret;
}

/*
 * Sleepable task_work executed right before setresuid/setuid/setreuid returns
 * to userspace.  At this point current_uid() is the final App UID and
 * current->nsproxy->mnt_ns is already installed.
 */
static void nz_umount_task_work(struct callback_head *work) {
    struct nz_umount_tw *tw = container_of(work, struct nz_umount_tw, work);
    struct nsproxy *nsp;
    struct mnt_namespace *ns;
    char *path_buf = NULL;
    uid_t uid;
    bool normalized = false;
    int ret;

    if (!READ_ONCE(nz_normalize) || !READ_ONCE(nz_policy_synced)) goto out;

    uid = from_kuid_munged(&init_user_ns, current_uid());
    if (!nz_is_target_unmount_uid(uid) || nz_uid_is_exempt(uid)) {
        atomic64_inc(&nz_setuid_exempt_skips);
        goto out;
    }

    nsp = current->nsproxy;
    ns = nsp ? nsp->mnt_ns : NULL;
    if (!ns || (nz_syms.init_nsproxy && ns == nz_syms.init_nsproxy->mnt_ns)) {
        atomic64_inc(&nz_setuid_initns_skips);
        goto out;
    }

    path_buf = kmalloc(PATH_MAX * 2, GFP_KERNEL);
    if (!path_buf) {
        atomic64_inc(&nz_unmount_failures);
        nz_record_error(-ENOMEM);
        goto out;
    }

    down_write(nz_syms.namespace_sem);
    ret = nz_apply_guard_locked(ns, path_buf, &normalized, NULL, false, true);
    up_write(nz_syms.namespace_sem);

    kfree(path_buf);
    if (ret) {
        atomic64_inc(&nz_unmount_failures);
        nz_record_error(ret);
    } else if (normalized) {
        atomic64_inc(&nz_setuid_unmounted);
    }

out:
    kfree(tw);
    atomic_dec(&nz_tw_inflight);
    nz_module_put();
}

static int nz_setuid_pre_handler(struct kprobe *p, struct pt_regs *regs) {
    const struct cred *new_cred = (const struct cred *) regs->regs[0];
    const struct cred *old_cred = (const struct cred *) regs->regs[1];
    int flags = (int) regs->regs[2];
    uid_t old_uid;
    uid_t new_uid;
    struct nz_umount_tw *tw;
    int ret;

    (void) p;

    if (nz_unmount_mode != NZ_UMOUNT_SETUID_TW) return 0;
    if (!READ_ONCE(nz_normalize) || !READ_ONCE(nz_policy_synced)) return 0;
    if (!new_cred || !old_cred || flags == LSM_SETID_FS) return 0;

    old_uid = from_kuid_munged(&init_user_ns, old_cred->uid);
    new_uid = from_kuid_munged(&init_user_ns, new_cred->uid);
    if (!nz_is_target_setuid_transition(old_uid, new_uid)) return 0;

    if (nz_uid_is_exempt(new_uid)) {
        atomic64_inc(&nz_setuid_exempt_skips);
        return 0;
    }

    if (!nz_module_get()) return 0;

    tw = kmalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) {
        nz_module_put();
        atomic64_inc(&nz_setuid_tw_failures);
        return 0;
    }

    init_task_work(&tw->work, nz_umount_task_work);
    tw->target_uid = new_uid;
    atomic_inc(&nz_tw_inflight);

    ret = nz_call_task_work_add(current, &tw->work, TWA_RESUME);
    if (ret) {
        atomic_dec(&nz_tw_inflight);
        nz_module_put();
        kfree(tw);
        atomic64_inc(&nz_setuid_tw_failures);
    }
    return 0;
}

static struct kprobe nz_setuid_probe = {
    .symbol_name = "security_task_fix_setuid",
    .pre_handler = nz_setuid_pre_handler,
};

static int nz_resolve_symbols(void) {
    unsigned long address;
    bool umount_syms_ok;

    memset(&nz_syms, 0, sizeof(nz_syms));

    address = nz_resolve("copy_mnt_ns");
    if (!address) return -ENOENT;
    nz_copy_mnt_ns_addr = address;
    nz_syms.copy_mnt_ns = (nz_copy_mnt_ns_fn) address;

    nz_syms.change_mnt_propagation =
        (nz_change_prop_fn) nz_resolve("change_mnt_propagation");
    nz_syms.put_mnt_ns = (nz_put_mnt_ns_fn) nz_resolve("put_mnt_ns");
    nz_syms.namespace_sem =
        (struct rw_semaphore *) nz_resolve("namespace_sem");
    nz_syms.mount_lock = (seqlock_t *) nz_resolve("mount_lock");
    nz_syms.module_alloc = (nz_module_alloc_fn) nz_resolve("module_alloc");
    nz_syms.module_memfree =
        (nz_module_memfree_fn) nz_resolve("module_memfree");
    nz_syms.set_memory_rw = (nz_set_memory_fn) nz_resolve("set_memory_rw");
    nz_syms.set_memory_ro = (nz_set_memory_fn) nz_resolve("set_memory_ro");
    nz_syms.set_memory_x = (nz_set_memory_fn) nz_resolve("set_memory_x");
    nz_syms.dcache_clean_inval_poc =
        (nz_flush_fn) nz_resolve("dcache_clean_inval_poc");
    nz_syms.icache_inval_pou = (nz_flush_fn) nz_resolve("icache_inval_pou");
    nz_syms.patch_text_nosync =
        (nz_patch_text_fn) nz_resolve("aarch64_insn_patch_text_nosync");
    nz_syms.umount_tree = (nz_umount_tree_fn) nz_resolve("umount_tree");
    nz_syms.namespace_unlock =
        (nz_namespace_unlock_fn) nz_resolve("namespace_unlock");
    nz_syms.d_absolute_path =
        (nz_d_absolute_path_fn) nz_resolve("d_absolute_path");
    nz_syms.task_work_add = (nz_task_work_add_fn) nz_resolve("task_work_add");
    nz_syms.synchronize_rcu_tasks =
        (nz_sync_rcu_tasks_fn) nz_resolve("synchronize_rcu_tasks");
    nz_syms.init_nsproxy = (struct nsproxy *) nz_resolve("init_nsproxy");

    if (!nz_syms.change_mnt_propagation || !nz_syms.put_mnt_ns ||
        !nz_syms.namespace_sem || !nz_syms.mount_lock ||
        !nz_syms.module_alloc || !nz_syms.module_memfree ||
        !nz_syms.set_memory_rw || !nz_syms.set_memory_ro ||
        !nz_syms.set_memory_x || !nz_syms.dcache_clean_inval_poc ||
        !nz_syms.icache_inval_pou || !nz_syms.patch_text_nosync)
        return -ENOENT;

    umount_syms_ok = nz_syms.umount_tree && nz_syms.namespace_unlock;
    if (!umount_syms_ok) {
        nz_unmount_mode = NZ_UMOUNT_NONE;
        nz_pr_warn("neozygisk_mnt_guard: umount_tree/namespace_unlock "
                   "unavailable; normalization-only mode\n");
    } else if (nz_respect_app_profile &&
               (nz_resolve("ksu_uid_should_umount") ||
                nz_resolve("ksu_handle_umount") || nz_root_manager_is_ksu())) {
        nz_profile_required = true;
        if (nz_syms.task_work_add && nz_syms.init_nsproxy) {
            nz_unmount_mode = NZ_UMOUNT_SETUID_TW;
            nz_pr_info("neozygisk_mnt_guard: KernelSU App Profile mode "
                       "enabled via setuid task_work (awaiting policy sync)\n");
        } else {
            nz_unmount_mode = NZ_UMOUNT_NONE;
            nz_pr_warn("neozygisk_mnt_guard: task_work_add/init_nsproxy "
                       "unavailable; leaving unmount to userspace\n");
        }
    } else {
        nz_unmount_mode = NZ_UMOUNT_COPY_MNT_NS;
    }

    {
        char name[128];

        sprint_symbol(name, nz_copy_mnt_ns_addr);
        if (!strstr(name, "copy_mnt_ns")) {
            nz_pr_err("neozygisk_mnt_guard: copy_mnt_ns symbol mismatch: %s\n",
                      name);
            return -EINVAL;
        }
    }

    return 0;
}

int nz_mnt_guard_format_status(struct nz_strbuf *sb) {
    bool unmount_avail = nz_is_unmount_available();
    bool takeover;
    unsigned long flags;
    unsigned int exempt_cnt;
    unsigned int bucket;
    pid_t last_pid;
    uid_t last_uid;
    char last_comm[TASK_COMM_LEN];

    if (!nz_mnt_guard_enabled) return -ENODEV;

    takeover = READ_ONCE(nz_normalize) && unmount_avail && nz_patched &&
               !READ_ONCE(nz_require_private_root);

    spin_lock_irqsave(&nz_exempt_lock, flags);
    exempt_cnt = nz_exempt_count;
    spin_unlock_irqrestore(&nz_exempt_lock, flags);

    nz_sb_printf(sb, "state=%s\n",
                 nz_state_error ? "error" : (nz_patched ? "loaded" : "disabled"));
    nz_sb_printf(sb, "enabled=%u\n", nz_mnt_guard_enabled ? 1 : 0);
    nz_sb_printf(sb, "patched=%u\n", nz_patched ? 1 : 0);
    nz_sb_printf(sb, "normalize=%u\n", READ_ONCE(nz_normalize) ? 1 : 0);
    nz_sb_printf(sb, "takeover=%u\n", takeover ? 1 : 0);
    nz_sb_printf(sb, "unmount_available=%u\n", unmount_avail ? 1 : 0);
    nz_sb_printf(sb, "unmount_mode=%s\n", nz_unmount_mode_str());
    nz_sb_printf(sb, "app_profile=%s\n", nz_profile_mode());
    nz_sb_printf(sb, "policy_synced=%u\n", READ_ONCE(nz_policy_synced) ? 1 : 0);
    nz_sb_printf(sb, "exempt_uids=%u\n", exempt_cnt);
    nz_sb_printf(sb, "setuid_probe=%u\n", nz_setuid_probe_active ? 1 : 0);
    nz_sb_printf(sb, "require_private_root=%u\n",
                 READ_ONCE(nz_require_private_root) ? 1 : 0);
    nz_sb_printf(sb, "skip_system_daemons=%u\n",
                 READ_ONCE(nz_skip_system_daemons) ? 1 : 0);
    nz_sb_printf(sb, "patch_mode=%s\n", nz_patch_mode);
    nz_sb_printf(sb, "patch_words=%d\n", nz_patch_words);
    nz_sb_printf(sb, "force_b16=%u\n", nz_force_b16 ? 1 : 0);

    spin_lock_irqsave(&nz_last_lock, flags);
    last_pid = nz_last_pid;
    last_uid = nz_last_uid;
    strscpy(last_comm, nz_last_comm, sizeof(last_comm));
    spin_unlock_irqrestore(&nz_last_lock, flags);

    nz_sb_printf(sb, "expose_addresses=%u\n", nz_expose_addresses ? 1 : 0);
    nz_sb_printf(sb, "copy_mnt_ns=%s\n",
                 nz_expose_addresses ? "resolved" : "hidden");
    nz_sb_printf(sb, "calls=%llu\n", atomic64_read(&nz_calls));
    nz_sb_printf(sb, "namespaces=%llu\n", atomic64_read(&nz_namespaces));
    nz_sb_printf(sb, "guarded_namespaces=%llu\n",
                 atomic64_read(&nz_guarded_namespaces));
    nz_sb_printf(sb, "scanned_mounts=%llu\n",
                 atomic64_read(&nz_scanned_mounts));
    nz_sb_printf(sb, "candidate_mounts=%llu\n",
                 atomic64_read(&nz_candidate_mounts));
    nz_sb_printf(sb, "skipped_no_candidates=%llu\n",
                 atomic64_read(&nz_skipped_no_candidates));
    nz_sb_printf(sb, "guard_ns=%llu\n", atomic64_read(&nz_guard_ns));
    nz_sb_printf(sb, "guard_ns_total_us=%llu\n",
                 atomic64_read(&nz_guard_ns_total_us));
    nz_sb_printf(sb, "guard_ns_max_us=%llu\n",
                 atomic64_read(&nz_guard_ns_max_us));
    nz_sb_printf(sb, "guard_ns_hist=");
    for (bucket = 0; bucket < NZ_LATENCY_BUCKETS; bucket++) {
        nz_sb_printf(sb, "%s%llu", bucket ? "," : "",
                     atomic64_read(&nz_guard_ns_hist[bucket]));
    }
    nz_sb_printf(sb, "\n");
    nz_sb_printf(sb, "last_guard_pid=%d\n", atomic_read(&nz_last_guard_pid));
    nz_sb_printf(sb, "last_guard_us=%d\n", atomic_read(&nz_last_guard_us));
    nz_sb_printf(sb, "guard_stats=%u\n", READ_ONCE(nz_guard_stats) ? 1 : 0);
    nz_sb_printf(sb, "mounts_privatized=%llu\n", atomic64_read(&nz_privatized));
    nz_sb_printf(sb, "normalize_failures=%llu\n",
                 atomic64_read(&nz_normalize_failures));
    nz_sb_printf(sb, "residual_mounts=%llu\n", atomic64_read(&nz_residual));
    nz_sb_printf(sb, "mounts_removed=%llu\n", atomic64_read(&nz_mounts_removed));
    nz_sb_printf(sb, "unmount_failures=%llu\n",
                 atomic64_read(&nz_unmount_failures));
    nz_sb_printf(sb, "unmount_shared_skips=%llu\n",
                 atomic64_read(&nz_unmount_shared_skips));
    nz_sb_printf(sb, "unmount_root_skips=%llu\n",
                 atomic64_read(&nz_unmount_root_skips));
    nz_sb_printf(sb, "unmount_locked_skips=%llu\n",
                 atomic64_read(&nz_unmount_locked_skips));
    nz_sb_printf(sb, "unmount_overflow=%llu\n",
                 atomic64_read(&nz_unmount_overflow));
    nz_sb_printf(sb, "dpath_failures=%llu\n", atomic64_read(&nz_dpath_failures));
    nz_sb_printf(sb, "unmount_passes=%llu\n", atomic64_read(&nz_unmount_passes));
    nz_sb_printf(sb, "skipped_atomic=%llu\n", atomic64_read(&nz_skipped_atomic));
    nz_sb_printf(sb, "skipped_system_daemons=%llu\n",
                 atomic64_read(&nz_skipped_system_daemons));
    nz_sb_printf(sb, "setuid_unmounted=%llu\n",
                 atomic64_read(&nz_setuid_unmounted));
    nz_sb_printf(sb, "setuid_exempt_skips=%llu\n",
                 atomic64_read(&nz_setuid_exempt_skips));
    nz_sb_printf(sb, "setuid_initns_skips=%llu\n",
                 atomic64_read(&nz_setuid_initns_skips));
    nz_sb_printf(sb, "setuid_tw_failures=%llu\n",
                 atomic64_read(&nz_setuid_tw_failures));
    nz_sb_printf(sb, "clean_pid_calls=%llu\n",
                 atomic64_read(&nz_clean_pid_calls));
    nz_sb_printf(sb, "last_root_shared=%u\n",
                 READ_ONCE(nz_last_root_shared) ? 1 : 0);
    nz_sb_printf(sb, "skipped_no_storage=%llu\n",
                 atomic64_read(&nz_skipped_no_storage));
    nz_sb_printf(sb, "pending_namespaces=%llu\n",
                 atomic64_read(&nz_pending_namespaces));
    nz_sb_printf(sb, "pending_overflow=%llu\n",
                 atomic64_read(&nz_pending_overflow));
    nz_sb_printf(sb, "deferred_normalized=%llu\n",
                 atomic64_read(&nz_deferred_normalized));
    nz_sb_printf(sb, "deferred_timeouts=%llu\n",
                 atomic64_read(&nz_deferred_timeouts));
    nz_sb_printf(sb, "deferred_dropped=%llu\n",
                 atomic64_read(&nz_deferred_dropped));
    nz_sb_printf(sb, "inflight=%d\n", atomic_read(&nz_inflight));
    nz_sb_printf(sb, "tw_inflight=%d\n", atomic_read(&nz_tw_inflight));
    nz_sb_printf(sb, "last_errno=%d\n", atomic_read(&nz_last_errno));
    nz_sb_printf(sb, "last_pid=%d\n", last_pid);
    nz_sb_printf(sb, "last_comm=%s\n", last_comm);
    nz_sb_printf(sb, "last_uid=%u\n", last_uid);
    nz_sb_printf(sb, "lock_audit=%u\n", READ_ONCE(nz_lock_audit) ? 1 : 0);
    nz_sb_printf(sb, "lock_checks=%llu\n", atomic64_read(&nz_lock_checks));
    nz_sb_printf(sb, "lock_namespace_sem_held=%llu\n",
                 atomic64_read(&nz_lock_namespace_sem_held));
    nz_sb_printf(sb, "lock_namespace_sem_self_held=%llu\n",
                 atomic64_read(&nz_lock_namespace_sem_self_held));
    nz_sb_printf(sb, "lock_namespace_sem_other_held=%llu\n",
                 atomic64_read(&nz_lock_namespace_sem_other_held));
    nz_sb_printf(sb, "lock_mount_hash_held=%llu\n",
                 atomic64_read(&nz_lock_mount_hash_held));
    nz_sb_printf(sb, "lock_last_phase=%d\n", atomic_read(&nz_lock_last_phase));
    nz_sb_printf(sb, "abi=%u\n", NZ_GUARD_ABI);
    return 0;
}

int nz_mnt_guard_handle_cmd(char *cmd) {
    unsigned int uid_val;
    int ret;

    if (!nz_mnt_guard_enabled) return -ENODEV;

    if (!strncmp(cmd, "exempt ", 7)) {
        if (kstrtouint(cmd + 7, 10, &uid_val)) return -EINVAL;
        ret = nz_uid_add_exempt(uid_val);
        if (ret) return ret;
    } else if (!strncmp(cmd, "enforce ", 8)) {
        if (kstrtouint(cmd + 8, 10, &uid_val)) return -EINVAL;
        nz_uid_remove_exempt(uid_val);
    } else if (!strncmp(cmd, "clean_pid ", 10)) {
        int pid_val;

        if (kstrtoint(cmd + 10, 10, &pid_val) || pid_val <= 1) return -EINVAL;
        ret = nz_clean_pid_ns((pid_t) pid_val);
        if (ret) return ret;
    } else if (!strcmp(cmd, "clear_exempt")) {
        nz_uid_clear_exempt();
    } else if (!strcmp(cmd, "policy_ready")) {
        WRITE_ONCE(nz_policy_synced, true);
    } else if (!strcmp(cmd, "policy_reset")) {
        WRITE_ONCE(nz_policy_synced, false);
        nz_uid_clear_exempt();
    } else if (!strcmp(cmd, "guard_stats on") || !strcmp(cmd, "guard_stats=1")) {
        WRITE_ONCE(nz_guard_stats, true);
    } else if (!strcmp(cmd, "guard_stats off") || !strcmp(cmd, "guard_stats=0")) {
        WRITE_ONCE(nz_guard_stats, false);
    } else if (!strcmp(cmd, "guard_stats reset")) {
        unsigned int bucket;

        atomic64_set(&nz_guarded_namespaces, 0);
        atomic64_set(&nz_scanned_mounts, 0);
        atomic64_set(&nz_candidate_mounts, 0);
        atomic64_set(&nz_skipped_no_candidates, 0);
        atomic64_set(&nz_guard_ns, 0);
        atomic64_set(&nz_guard_ns_total_us, 0);
        atomic64_set(&nz_guard_ns_max_us, 0);
        for (bucket = 0; bucket < NZ_LATENCY_BUCKETS; bucket++)
            atomic64_set(&nz_guard_ns_hist[bucket], 0);
        atomic_set(&nz_last_guard_pid, 0);
        atomic_set(&nz_last_guard_us, 0);
    } else {
        return -EINVAL;
    }

    return 0;
}

int nz_mnt_guard_init(void) {
    int ret;

    if (!nz_mnt_guard_enabled) {
        nz_pr_info("neozygisk_mnt_guard: disabled\n");
        return 0;
    }

    ret = nz_compat_mnt_init();
    if (ret) return ret;

    INIT_DELAYED_WORK(&nz_pending_work, nz_pending_work_fn);
    nz_pending_work_initialized = true;
    WRITE_ONCE(nz_pending_work_ready, true);

    ret = nz_resolve_symbols();
    if (ret) {
        nz_state_error = true;
        nz_pr_err("neozygisk_mnt_guard: symbol resolution failed: %d\n", ret);
        nz_mnt_guard_exit();
        return ret;
    }

    ret = nz_install_hook();
    if (ret) {
        nz_state_error = true;
        nz_pr_err("neozygisk_mnt_guard: copy_mnt_ns patch failed: %d\n", ret);
        nz_mnt_guard_exit();
        return ret;
    }

    if (nz_unmount_mode == NZ_UMOUNT_SETUID_TW) {
        ret = register_kprobe(&nz_setuid_probe);
        if (ret) {
            nz_pr_warn("neozygisk_mnt_guard: security_task_fix_setuid kprobe "
                       "failed: %d; falling back to userspace unmount\n",
                       ret);
            nz_unmount_mode = NZ_UMOUNT_NONE;
            nz_setuid_probe_active = false;
        } else {
            nz_setuid_probe_active = true;
        }
    }

    nz_active = true;
    nz_pr_info("neozygisk_mnt_guard: patched copy_mnt_ns=%s normalize=%u "
               "unmount_mode=%s app_profile=%s mode=%s words=%d\n",
               nz_expose_addresses ? "resolved" : "hidden",
               READ_ONCE(nz_normalize) ? 1 : 0, nz_unmount_mode_str(),
               nz_profile_mode(), nz_patch_mode, nz_patch_words);
    if (nz_expose_addresses)
        nz_pr_info("neozygisk_mnt_guard: copy_mnt_ns address=%#lx\n",
                   nz_copy_mnt_ns_addr);
    return 0;
}

void nz_mnt_guard_exit(void) {
    int i;
    int ret;
    bool had_hooks = nz_setuid_probe_active || nz_patched;

    /* 1. Stop new setuid task_work registrations first. */
    if (nz_setuid_probe_active) {
        unregister_kprobe(&nz_setuid_probe);
        nz_setuid_probe_active = false;
    }

    /* 2. Restore copy_mnt_ns original instructions so no new calls enter. */
    if (nz_patched) {
        ret = nz_write_insns((void *) nz_copy_mnt_ns_addr, nz_orig_insns, NULL,
                             nz_patch_words);
        if (ret) {
            nz_pr_err("neozygisk_mnt_guard: cannot restore copy_mnt_ns: %d; "
                      "refusing to unload, reboot required\n",
                      ret);
            for (;;) {
                msleep(1000);
            }
        }
        nz_patched = false;
    }

    /* 3. Disallow new pending work queueing before draining inflight calls. */
    WRITE_ONCE(nz_pending_work_ready, false);
    smp_wmb();

    /* 4. Wait for all inflight copy_mnt_ns wrappers and task_work callbacks. */
    if (had_hooks) {
        for (i = 0; i < NZ_PATCH_TIMEOUT_MS; i++) {
            if (!atomic_read(&nz_inflight) && !atomic_read(&nz_tw_inflight))
                break;
            msleep(1);
        }
        if (atomic_read(&nz_inflight) || atomic_read(&nz_tw_inflight)) {
            nz_pr_err("neozygisk_mnt_guard: in-flight calls remain; "
                      "refusing to unload, reboot required\n");
            for (;;) {
                msleep(1000);
            }
        }

        /*
         * Drain tasks that may have been preempted in the prologue/epilogue of
         * nz_guard_copy_mnt_ns() or nz_umount_task_work() around atomic_inc/dec.
         */
        nz_call_synchronize_rcu_tasks();
    }

    /* 5. Now zero callers can re-arm nz_pending_work; cancel it safely. */
    if (nz_pending_work_initialized) {
        cancel_delayed_work_sync(&nz_pending_work);
        nz_pending_work_initialized = false;
    }
    nz_flush_pending_ns();

    /* 6. Free trampoline. */
    if (nz_trampoline) {
        nz_call_module_memfree(nz_trampoline);
        nz_trampoline = NULL;
        nz_orig_copy = NULL;
    }

    nz_active = false;
    nz_pr_info("neozygisk_mnt_guard: unloaded\n");
}
