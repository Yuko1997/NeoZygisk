// SPDX-License-Identifier: GPL-2.0
/*
 * NeoZygisk mount-namespace guard.
 *
 * copy_mnt_ns() builds a new mount namespace before it is installed on the
 * calling task.  At that point the namespace has no other readers and the
 * upstream namespace lock has already been dropped, so it is safe to make
 * the new view self-consistent before user space can observe it.
 *
 * Every mount below the new root is made private.  The root itself is left
 * alone: an ordinary app root stays a slave (master:1), which keeps the
 * stock app/zygote_next propagation signature, while the master-ID set
 * collapses to {1} and no unrepresented peer-group gaps remain.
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
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/limits.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/mount.h>
#include <linux/mnt_namespace.h>
#include <linux/path.h>
#include <linux/preempt.h>
#include <linux/proc_fs.h>
#include <linux/refcount.h>
#include <linux/rwsem.h>
#include <linux/sched.h>
#include <linux/seqlock.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/stop_machine.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uidgid.h>
#include <linux/user_namespace.h>
#include <linux/workqueue.h>
#include <asm/barrier.h>
#include <uapi/linux/mount.h>

#include <mount.h>

#include "neozygisk_kernel.h"

#define NZ_GUARD_ABI 1
#define NZ_PATCH_TIMEOUT_MS 5000
#define NZ_PENDING_MAX_RETRIES 86400
#define NZ_MAX_CANDIDATES 4096
#define NZ_UNMOUNT_PASSES 16
#define NZ_UMOUNT_PROPAGATE 2
#define NZ_PATCH_B 1
#define NZ_PATCH_LDR 4

typedef unsigned long (*nz_kallsyms_fn)(const char *name);
typedef struct mnt_namespace *(*nz_copy_mnt_ns_fn)(
    unsigned long flags, struct mnt_namespace *ns,
    struct user_namespace *user_ns, struct fs_struct *new_fs);
typedef void (*nz_change_prop_fn)(struct mount *mnt, int type);
typedef void (*nz_put_mnt_ns_fn)(struct mnt_namespace *ns);
typedef void *(*nz_module_alloc_fn)(unsigned long size);
typedef void (*nz_module_memfree_fn)(void *addr);
typedef int (*nz_set_memory_fn)(unsigned long addr, int numpages);
typedef int (*nz_stop_machine_fn)(int (*fn)(void *), void *data,
                                  const struct cpumask *cpus);
typedef void (*nz_flush_fn)(unsigned long start, unsigned long end);
typedef int (*nz_sprint_symbol_fn)(char *buffer, unsigned long address);
typedef int (*nz_patch_text_fn)(void *addr, u32 insn);
typedef void (*nz_umount_tree_fn)(struct mount *mnt, int how);
typedef void (*nz_namespace_unlock_fn)(void);

struct nz_guard_syms {
    nz_copy_mnt_ns_fn copy_mnt_ns;
    nz_change_prop_fn change_mnt_propagation;
    nz_put_mnt_ns_fn put_mnt_ns;
    struct rw_semaphore *namespace_sem;
    seqlock_t *mount_lock;
    nz_module_alloc_fn module_alloc;
    nz_module_memfree_fn module_memfree;
    nz_set_memory_fn set_memory_rw;
    nz_set_memory_fn set_memory_x;
    nz_stop_machine_fn stop_machine;
    nz_flush_fn dcache_clean_inval_poc;
    nz_flush_fn icache_inval_pou;
    nz_sprint_symbol_fn sprint_symbol;
    nz_patch_text_fn patch_text_nosync;
    nz_umount_tree_fn umount_tree;
    nz_namespace_unlock_fn namespace_unlock;
};

static struct nz_guard_syms nz_syms;
static nz_kallsyms_fn nz_kallsyms;

bool nz_mnt_guard_enabled;
module_param_named(mnt_guard, nz_mnt_guard_enabled, bool, 0644);
MODULE_PARM_DESC(mnt_guard,
                 "Normalize and filter new mount namespaces in copy_mnt_ns (default: false)");

static bool nz_normalize = true;
module_param_named(normalize, nz_normalize, bool, 0644);
MODULE_PARM_DESC(normalize,
                 "Normalize and remove module mounts after copy_mnt_ns (default: true)");

static bool nz_force_b16;
module_param_named(force_b16, nz_force_b16, bool, 0644);
MODULE_PARM_DESC(force_b16,
                 "Force the 16-byte ldr/br hook instead of a 4-byte branch (default: false)");

static bool nz_lock_audit = true;
module_param_named(lock_audit, nz_lock_audit, bool, 0644);
MODULE_PARM_DESC(lock_audit,
                 "Record namespace_sem/mount_lock state in status (default: true)");

static bool nz_require_private_root;
module_param_named(require_private_root, nz_require_private_root, bool, 0644);
MODULE_PARM_DESC(require_private_root,
                 "Skip module unmount unless the new root is private (default: false)");

static char nz_root_manager[16];
module_param_string(root_manager, nz_root_manager, sizeof(nz_root_manager), 0);
MODULE_PARM_DESC(root_manager,
                 "Active root manager: KSU, magisk, or APatch (required for source matching)");

static bool nz_expose_addresses;
module_param_named(expose_addresses, nz_expose_addresses, bool, 0600);
MODULE_PARM_DESC(expose_addresses,
                 "Expose kernel text addresses in the guard status file (default: false)");

static bool nz_active;
static bool nz_patched;
static bool nz_state_error;
static bool nz_unmount_available;
static unsigned long nz_copy_mnt_ns_addr;
static u32 nz_orig_insns[4];
static u32 nz_patch_insns[4];
static int nz_patch_words;
static const char *nz_patch_mode = "none";
static u32 nz_orig_insn;
static void *nz_trampoline;
static nz_copy_mnt_ns_fn nz_orig_copy;
static atomic_t nz_inflight = ATOMIC_INIT(0);
static atomic64_t nz_calls = ATOMIC64_INIT(0);
static atomic64_t nz_namespaces = ATOMIC64_INIT(0);
static atomic64_t nz_privatized = ATOMIC64_INIT(0);
static atomic64_t nz_normalize_failures = ATOMIC64_INIT(0);
static atomic64_t nz_residual = ATOMIC64_INIT(0);
static atomic64_t nz_skipped_no_storage = ATOMIC64_INIT(0);
static atomic64_t nz_pending_namespaces = ATOMIC64_INIT(0);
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
static struct proc_dir_entry *nz_proc_dir;
static struct proc_dir_entry *nz_proc_status;

struct nz_pending_ns {
    struct list_head node;
    struct mnt_namespace *ns;
    unsigned int retries;
};

static LIST_HEAD(nz_pending_list);
static DEFINE_SPINLOCK(nz_pending_lock);
static struct delayed_work nz_pending_work;
static bool nz_pending_work_ready;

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

static unsigned long __nocfi nz_call_kallsyms(const char *name) {
    return nz_kallsyms(name);
}

static unsigned long nz_resolve(const char *name) {
    unsigned long address = 0;

    if (nz_kallsyms) address = nz_call_kallsyms(name);
    if (!address) address = nz_resolve_kprobe(name);
    return address;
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

    if (!nz_lock_audit) return;

    ns_held = rwsem_is_locked(nz_syms.namespace_sem);
    if (ns_held) {
        /*
         * The owner field stores the writer task pointer, or one reader's
         * pointer with RWSEM_READER_OWNED.  This is a best-effort check
         * without lockdep; it separates our own lock from a concurrent
         * holder, which is the actual deadlock risk.
         */
        unsigned long owner =
            atomic_long_read(&nz_syms.namespace_sem->owner) & ~0x3UL;
        ns_self_held = (struct task_struct *) owner == current;
    }
    mount_held = spin_is_locked(&nz_syms.mount_lock->lock);

    atomic64_inc(&nz_lock_checks);
    atomic_set(&nz_lock_last_phase, phase);
    if (ns_held) {
        atomic64_inc(&nz_lock_namespace_sem_held);
        if (ns_self_held) {
            atomic64_inc(&nz_lock_namespace_sem_self_held);
            if (READ_ONCE(nz_hide_module_enabled))
                nz_pr_warn("neozygisk_mnt_guard: namespace_sem held by current "
                           "at phase %d\n",
                           phase);
            else
                WARN_ONCE(1,
                          "neozygisk_mnt_guard: namespace_sem held by current "
                          "at phase %d\n",
                          phase);
        } else {
            atomic64_inc(&nz_lock_namespace_sem_other_held);
        }
    }
    if (mount_held) {
        atomic64_inc(&nz_lock_mount_hash_held);
        /*
         * spin_is_locked() cannot identify the owner.  A hit is therefore a
         * conservative any-holder observation, not evidence that this task
         * holds the lock.  Keep it visible in status; a WARN here would fire
         * on unrelated concurrent holders and poison dmesg at boot.
         */
    }
}

static void __nocfi nz_call_change_mnt_propagation(struct mount *mnt, int type) {
    nz_syms.change_mnt_propagation(mnt, type);
}

static void __nocfi nz_call_put_mnt_ns(struct mnt_namespace *ns) {
    nz_syms.put_mnt_ns(ns);
}

static void __nocfi nz_call_module_memfree(void *addr) {
    nz_syms.module_memfree(addr);
}

static void __nocfi nz_call_dcache_flush(unsigned long start, unsigned long end) {
    nz_syms.dcache_clean_inval_poc(start, end);
}

static void __nocfi nz_call_icache_flush(unsigned long start, unsigned long end) {
    nz_syms.icache_inval_pou(start, end);
}

static int __nocfi nz_call_stop_machine(int (*fn)(void *), void *data) {
    return nz_syms.stop_machine(fn, data, cpu_online_mask);
}

static int __nocfi nz_call_set_memory_rw(unsigned long addr, int numpages) {
    return nz_syms.set_memory_rw(addr, numpages);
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

static noinline struct mnt_namespace *__nocfi nz_call_orig_copy_mnt_ns(
    unsigned long flags, struct mnt_namespace *ns,
    struct user_namespace *user_ns, struct fs_struct *new_fs) {
    return nz_orig_copy(flags, ns, user_ns, new_fs);
}

static bool nz_is_cbz_cbnz(u32 insn) {
    return (insn & 0x7e000000u) == 0x34000000u;
}

static bool nz_is_tbz_tbnz(u32 insn) {
    return (insn & 0x7e000000u) == 0x36000000u;
}

static bool nz_is_bcond(u32 insn) {
    return (insn & 0xff000000u) == 0x54000000u;
}

static bool nz_is_safe_first_insn(u32 insn) {
    if ((insn & 0x7c000000u) == 0x14000000u) return false;
    if ((insn & 0x1f000000u) == 0x10000000u) return false;
    if ((insn & 0x3b000000u) == 0x18000000u) return false;
    if ((insn & 0xfe000000u) == 0xd6000000u) return false;
    return true;
}

static bool nz_is_relocatable_insn(u32 insn) {
    return nz_is_safe_first_insn(insn) && !nz_is_cbz_cbnz(insn) &&
           !nz_is_tbz_tbnz(insn) && !nz_is_bcond(insn);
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

static bool nz_can_emulate_first_insn(u32 insn) {
    return nz_is_cbz_cbnz(insn) || nz_is_tbz_tbnz(insn) ||
           nz_is_bcond(insn) || nz_is_safe_first_insn(insn);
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

struct nz_patch_info {
    void *dst;
    const u32 *insns;
    const u32 *rollback;
    int count;
};

static int nz_patch_cb(void *data) {
    struct nz_patch_info *info = data;
    int i;

    for (i = 0; i < info->count; i++) {
        int ret = nz_call_patch_text_nosync((char *) info->dst + i * 4,
                                            info->insns[i]);
        if (ret) {
            int j;

            if (info->rollback) {
                for (j = 0; j < i; j++)
                    nz_call_patch_text_nosync(
                        (char *) info->dst + j * 4, info->rollback[j]);
            }
            return ret;
        }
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
    };
    int ret;

    ret = nz_call_stop_machine(nz_patch_cb, &info);
    if (ret)
        nz_pr_err("neozygisk_mnt_guard: stop_machine patch failed: %d\n",
                  ret);
    return ret;
}

static int nz_build_trampoline_b4(void) {
    u32 *code;
    unsigned long code_addr;
    unsigned long target;
    int ret;

    code = nz_syms.module_alloc(PAGE_SIZE);
    if (!code) return -ENOMEM;

    code_addr = (unsigned long) code;
    ret = nz_call_set_memory_rw(code_addr, 1);
    if (ret) {
        nz_pr_err("neozygisk_mnt_guard: trampoline set_memory_rw failed: %d\n",
                  ret);
        goto err_free;
    }

    target = nz_cond_target(nz_orig_insn);
    if (nz_is_cbz_cbnz(nz_orig_insn)) {
        if (!nz_emit_cbz_cbnz(&code[0], nz_orig_insn, code_addr,
                              code_addr + 8) ||
            !nz_emit_branch(&code[1], code_addr + 4,
                            nz_copy_mnt_ns_addr + 4) ||
            !nz_emit_branch(&code[2], code_addr + 8, target)) {
            ret = -ERANGE;
            goto err_free;
        }
    } else if (nz_is_tbz_tbnz(nz_orig_insn)) {
        if (!nz_emit_tbz_tbnz(&code[0], nz_orig_insn, code_addr,
                              code_addr + 8) ||
            !nz_emit_branch(&code[1], code_addr + 4,
                            nz_copy_mnt_ns_addr + 4) ||
            !nz_emit_branch(&code[2], code_addr + 8, target)) {
            ret = -ERANGE;
            goto err_free;
        }
    } else if (nz_is_bcond(nz_orig_insn)) {
        if (!nz_emit_bcond(&code[0], nz_orig_insn, code_addr,
                           code_addr + 8) ||
            !nz_emit_branch(&code[1], code_addr + 4,
                            nz_copy_mnt_ns_addr + 4) ||
            !nz_emit_branch(&code[2], code_addr + 8, target)) {
            ret = -ERANGE;
            goto err_free;
        }
    } else {
        code[0] = nz_orig_insn;
        if (!nz_emit_branch(&code[1], code_addr + 4,
                            nz_copy_mnt_ns_addr + 4)) {
            ret = -ERANGE;
            goto err_free;
        }
    }

    ret = nz_call_set_memory_x(code_addr, 1);
    if (ret) {
        nz_pr_err("neozygisk_mnt_guard: trampoline set_memory_x failed: %d\n",
                  ret);
        goto err_free;
    }

    nz_call_dcache_flush(code_addr, code_addr + 12);
    nz_call_icache_flush(code_addr, code_addr + 12);
    isb();

    nz_trampoline = code;
    nz_orig_copy = (nz_copy_mnt_ns_fn) code;
    return 0;

err_free:
    nz_call_module_memfree(code);
    return ret;
}

static int nz_build_trampoline_b16(void) {
    u32 *code;
    unsigned long code_addr;
    u64 target;
    bool conditional;
    int ret;
    int i;

    code = nz_syms.module_alloc(PAGE_SIZE);
    if (!code) return -ENOMEM;

    code_addr = (unsigned long) code;
    ret = nz_call_set_memory_rw(code_addr, 1);
    if (ret) {
        nz_pr_err("neozygisk_mnt_guard: trampoline set_memory_rw failed: %d\n",
                  ret);
        goto err_free;
    }

    conditional = nz_is_cbz_cbnz(nz_orig_insns[0]) ||
                  nz_is_tbz_tbnz(nz_orig_insns[0]) ||
                  nz_is_bcond(nz_orig_insns[0]);

    if (conditional) {
        /*
         * The first instruction is a PC-relative conditional branch.  Keep
         * the false path contiguous with the remaining prologue, and put the
         * taken path in an absolute trampoline at code+32.
         */
        if (nz_is_cbz_cbnz(nz_orig_insns[0])) {
            if (!nz_emit_cbz_cbnz(&code[0], nz_orig_insns[0], code_addr,
                                  code_addr + 32)) {
                ret = -ERANGE;
                goto err_free;
            }
        } else if (nz_is_tbz_tbnz(nz_orig_insns[0])) {
            if (!nz_emit_tbz_tbnz(&code[0], nz_orig_insns[0], code_addr,
                                  code_addr + 32)) {
                ret = -ERANGE;
                goto err_free;
            }
        } else if (!nz_emit_bcond(&code[0], nz_orig_insns[0], code_addr,
                                  code_addr + 32)) {
            ret = -ERANGE;
            goto err_free;
        }
        code[1] = nz_orig_insns[1];
        code[2] = nz_orig_insns[2];
        code[3] = nz_orig_insns[3];
        code[4] = 0x58000050u; /* ldr x16, #8 */
        code[5] = 0xd61f0200u; /* br x16 */
        target = (u64) (nz_copy_mnt_ns_addr + 16);
        memcpy(&code[6], &target, sizeof(target));
        code[8] = 0x58000050u; /* taken path: ldr x16, #8 */
        code[9] = 0xd61f0200u; /* br x16 */
        target = (u64) nz_cond_target(nz_orig_insns[0]);
        memcpy(&code[10], &target, sizeof(target));
    } else {
        for (i = 0; i < 4; i++) code[i] = nz_orig_insns[i];
        code[4] = 0x58000050u; /* ldr x16, #8 */
        code[5] = 0xd61f0200u; /* br x16 */
        target = (u64) (nz_copy_mnt_ns_addr + 16);
        memcpy(&code[6], &target, sizeof(target));
    }

    ret = nz_call_set_memory_x(code_addr, 1);
    if (ret) {
        nz_pr_err("neozygisk_mnt_guard: trampoline set_memory_x failed: %d\n",
                  ret);
        goto err_free;
    }

    nz_call_dcache_flush(code_addr, code_addr + (conditional ? 48 : 32));
    nz_call_icache_flush(code_addr, code_addr + (conditional ? 48 : 32));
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

static int nz_install_hook(void) {
    bool b4_possible;
    bool b16_possible = true;
    u64 target;
    int i;
    int ret;

    memcpy(nz_orig_insns, (void *) nz_copy_mnt_ns_addr,
           sizeof(nz_orig_insns));
    nz_orig_insn = nz_orig_insns[0];
    nz_pr_info("neozygisk_mnt_guard: copy_mnt_ns prologue=%#x %#x %#x %#x\n",
               nz_orig_insns[0], nz_orig_insns[1], nz_orig_insns[2],
               nz_orig_insns[3]);

    b4_possible = nz_can_emulate_first_insn(nz_orig_insn) &&
                  nz_emit_branch(&nz_patch_insns[0], nz_copy_mnt_ns_addr,
                                 (unsigned long) nz_guard_copy_mnt_ns);
    if (nz_is_cbz_cbnz(nz_orig_insn) || nz_is_tbz_tbnz(nz_orig_insn) ||
        nz_is_bcond(nz_orig_insn)) {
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

    if (!b4_possible && !b16_possible) {
        nz_pr_err("neozygisk_mnt_guard: no safe hook form for prologue\n");
        return -EINVAL;
    }

    if (!nz_force_b16 && b4_possible) {
        ret = nz_build_trampoline_b4();
        if (!ret) {
            nz_patch_words = 1;
            nz_patch_mode = "b";
            ret = nz_write_insns((void *) nz_copy_mnt_ns_addr,
                                 nz_patch_insns, nz_orig_insns,
                                 nz_patch_words);
            if (ret) {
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
    nz_patch_insns[1] = 0xd61f0200u; /* br x16 */
    target = (u64) nz_guard_copy_mnt_ns;
    memcpy(&nz_patch_insns[2], &target, sizeof(target));
    nz_patch_words = 4;
    nz_patch_mode = "ldr";

    ret = nz_write_insns((void *) nz_copy_mnt_ns_addr, nz_patch_insns,
                         nz_orig_insns, nz_patch_words);
    if (ret) {
        nz_call_module_memfree(nz_trampoline);
        nz_trampoline = NULL;
        nz_orig_copy = NULL;
        return ret;
    }

    nz_patched = true;
    nz_pr_info("neozygisk_mnt_guard: patched with 16-byte ldr/br\n");
    return 0;
}

static bool nz_ns_has_user_storage(struct mnt_namespace *ns);

static bool nz_starts_with(const char *value, const char *prefix) {
    size_t len;

    if (!value || !prefix) return false;
    len = strlen(prefix);
    return strncmp(value, prefix, len) == 0;
}

static bool nz_source_is_module(const char *source) {
    if (!*nz_root_manager) return false;
    if (!source) return false;
    return *nz_root_manager && !strcasecmp(source, nz_root_manager);
}

static bool nz_mount_matches(struct mount *mnt, const char *mount_path,
                             const char *root_path, const char *ksu_source) {
    const char *source = mnt->mnt_devname;

    if (nz_starts_with(root_path, "/adb/modules")) return true;
    if (nz_starts_with(mount_path, "/data/adb/modules")) return true;
    if (nz_source_is_module(source)) return true;
    if (ksu_source && *ksu_source && source && !strcmp(source, ksu_source))
        return true;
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

static void nz_sort_candidates(struct mount **candidates,
                               unsigned int count) {
    unsigned int i;

    /* Insertion sort is enough for the dozens of mounts in real app views. */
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
 * Collect module-mount candidates under namespace_sem only.
 *
 * d_path() takes mount_lock internally, so this phase must not hold
 * mount_lock.  The copy_mnt_ns namespace is not installed yet, so no other
 * task can observe or mutate its mount tree.
 */
static unsigned int nz_collect_candidates(struct mnt_namespace *ns,
                                          struct mount **candidates,
                                          unsigned int capacity,
                                          char *path_buf) {
    struct mount *root = ns->root;
    struct mount *visible = NULL;
    struct mount *mnt;
    char *mount_path = path_buf;
    char *root_path = path_buf + PATH_MAX;
    char ksu_source[64] = {0};
    unsigned int count = 0;

    if (!root) return 0;

    list_for_each_entry(mnt, &root->mnt_mounts, mnt_child) {
        if (mnt->mnt_mountpoint == root->mnt.mnt_root) visible = mnt;
    }

    /*
     * KernelSU may present the module directory through a loop device.  The
     * userspace predicate accepts the source mounted at /data/adb/modules;
     * copy it here so later candidates can match it without path strings.
     */
    list_for_each_entry(mnt, &ns->list, mnt_list) {
        struct path path = {
            .mnt = &mnt->mnt,
            .dentry = mnt->mnt.mnt_root,
        };
        char *name;

        name = d_path(&path, mount_path, PATH_MAX);
        if (IS_ERR(name)) continue;
        if (!strcmp(name, "/data/adb/modules") && mnt->mnt_devname &&
            nz_starts_with(mnt->mnt_devname, "/dev/block/loop"))
            strscpy(ksu_source, mnt->mnt_devname, sizeof(ksu_source));
    }

    list_for_each_entry(mnt, &ns->list, mnt_list) {
        struct path mount_path_obj;
        char *mp;
        char *rp;
        struct mount *parent = mnt->mnt_parent;

        if (mnt == root || mnt == visible) continue;

        mount_path_obj.mnt = &mnt->mnt;
        mount_path_obj.dentry = mnt->mnt.mnt_root;
        mp = d_path(&mount_path_obj, mount_path, PATH_MAX);
        if (IS_ERR(mp)) {
            atomic64_inc(&nz_dpath_failures);
            continue;
        }

        /*
         * mountinfo's root field is the path inside the mounted filesystem,
         * not the parent mountpoint.  d_path(parent, mnt_mountpoint) returns
         * the latter and missed every /adb/modules bind mount.
         */
        rp = dentry_path_raw(mnt->mnt.mnt_root, root_path, PATH_MAX);
        if (IS_ERR(rp)) {
            atomic64_inc(&nz_dpath_failures);
            continue;
        }

        if (!nz_mount_matches(mnt, mp, rp, ksu_source)) continue;
        if (parent == mnt) {
            atomic64_inc(&nz_unmount_root_skips);
            continue;
        }
        if (count == capacity) {
            atomic64_inc(&nz_unmount_overflow);
            break;
        }
        candidates[count++] = mnt;
    }

    return count;
}

/*
 * Privatize every non-root mount, then filter the collected candidates to
 * those that are safe to detach.  mount_lock is held here, so no d_path().
 */
static unsigned int nz_privatize_and_filter(struct mnt_namespace *ns,
                                            struct mount **candidates,
                                            unsigned int count,
                                            bool privatize,
                                            bool *root_shared) {
    struct mount *root = ns->root;
    struct mount *visible = NULL;
    struct mount *mnt;
    unsigned int written = 0;
    unsigned long privatized = 0;
    unsigned int i;

    *root_shared = false;
    if (!root) return 0;

    write_seqlock(nz_syms.mount_lock);

    /*
     * A namespace can have a mount stacked on its root.  ns->root is the
     * bottom mount; the visible "/" is the child mounted on root's root
     * dentry.  Both are part of the stock propagation signature and must
     * keep their master/shared state.
     */
    list_for_each_entry(mnt, &root->mnt_mounts, mnt_child) {
        if (mnt->mnt_mountpoint == root->mnt.mnt_root) visible = mnt;
    }

    *root_shared = (root->mnt.mnt_flags & MNT_SHARED) || root->mnt_master;
    nz_last_root_shared = *root_shared;

    if (privatize) {
        list_for_each_entry(mnt, &ns->list, mnt_list) {
            if (mnt == root || mnt == visible) continue;

            nz_call_change_mnt_propagation(mnt, MS_PRIVATE);
            privatized++;
            if ((mnt->mnt.mnt_flags & MNT_SHARED) || mnt->mnt_master)
                atomic64_inc(&nz_residual);
        }
    }

    for (i = 0; i < count; i++) {
        mnt = candidates[i];
        if (mnt->mnt.mnt_flags & MNT_LOCKED) {
            atomic64_inc(&nz_unmount_locked_skips);
            continue;
        }
        /*
         * A shared/peer mount would propagate the detach to the upstream
         * namespace.  Privatization above must have cleared this; keep the
         * check as the last line of defence.
         */
        if ((mnt->mnt.mnt_flags & MNT_SHARED) || mnt->mnt_master) {
            atomic64_inc(&nz_unmount_shared_skips);
            continue;
        }
        candidates[written++] = mnt;
    }

    write_sequnlock(nz_syms.mount_lock);
    atomic64_add(privatized, &nz_privatized);
    return written;
}

static int nz_apply_guard_locked(struct mnt_namespace *ns, bool *normalized) {
    struct mount **candidates;
    char *path_buf;
    unsigned int capacity;
    unsigned int count;
    unsigned int pass;
    bool root_shared = false;
    bool completed = false;
    bool overflowed = false;
    int ret = 0;

    if (!ns->root) {
        *normalized = true;
        return 0;
    }

    capacity = ns->mounts + 1;
    if (capacity > NZ_MAX_CANDIDATES) capacity = NZ_MAX_CANDIDATES;
    candidates = kcalloc(capacity, sizeof(*candidates), GFP_KERNEL);
    path_buf = kmalloc(PATH_MAX * 2, GFP_KERNEL);
    if (!candidates || !path_buf) {
        ret = -ENOMEM;
        goto out;
    }

    for (pass = 0; pass < NZ_UNMOUNT_PASSES; pass++) {
        unsigned int before_mounts;
        unsigned int after_mounts;
        bool pass_overflowed;

        pass_overflowed = ns->mounts >= NZ_MAX_CANDIDATES;
        overflowed = overflowed || pass_overflowed;
        count = nz_collect_candidates(ns, candidates, capacity, path_buf);
        count = nz_privatize_and_filter(ns, candidates, count, pass == 0,
                                        &root_shared);
        if (!count) {
            completed = true;
            break;
        }

        if (!nz_unmount_available) {
            atomic64_add(count, &nz_residual);
            break;
        }
        if (nz_require_private_root && root_shared) {
            atomic64_add(count, &nz_unmount_root_skips);
            break;
        }
        if (pass_overflowed) continue;

        nz_sort_candidates(candidates, count);
        before_mounts = ns->mounts;
        write_seqlock(nz_syms.mount_lock);
        for (unsigned int i = 0; i < count; i++)
            nz_call_umount_tree(candidates[i], NZ_UMOUNT_PROPAGATE);
        write_sequnlock(nz_syms.mount_lock);
        after_mounts = ns->mounts;

        nz_call_namespace_unlock();
        atomic64_add(before_mounts > after_mounts
                         ? before_mounts - after_mounts : 0,
                     &nz_mounts_removed);
        atomic64_inc(&nz_unmount_passes);

        /*
         * namespace_unlock() released namespace_sem while processing the
         * detached mounts. Acquire it again before scanning or allocating
         * on the next pass.
         */
        down_write(nz_syms.namespace_sem);
    }

    if (completed && !overflowed)
        *normalized = true;

out:
    kfree(path_buf);
    kfree(candidates);
    return ret;
}

static void nz_queue_pending_ns(struct mnt_namespace *ns) {
    struct nz_pending_ns *pending;

    if (!nz_pending_work_ready) return;

    pending = kzalloc(sizeof(*pending), GFP_KERNEL);
    if (!pending) {
        atomic64_inc(&nz_normalize_failures);
        nz_record_error(-ENOMEM);
        return;
    }

    get_mnt_ns(ns);
    pending->ns = ns;
    INIT_LIST_HEAD(&pending->node);

    spin_lock(&nz_pending_lock);
    list_add_tail(&pending->node, &nz_pending_list);
    spin_unlock(&nz_pending_lock);

    atomic64_inc(&nz_pending_namespaces);
    schedule_delayed_work(&nz_pending_work, HZ);
}

static void nz_normalize_mnt_ns(struct mnt_namespace *ns) {
    bool normalized = false;
    int ret;

    if (!nz_ns_has_user_storage(ns)) {
        atomic64_inc(&nz_skipped_no_storage);
        nz_queue_pending_ns(ns);
        return;
    }

    down_write(nz_syms.namespace_sem);
    ret = nz_apply_guard_locked(ns, &normalized);
    up_write(nz_syms.namespace_sem);
    if (ret) {
        atomic64_inc(&nz_normalize_failures);
        atomic64_inc(&nz_unmount_failures);
        nz_record_error(ret);
    }
}

static bool nz_pending_ns_alive(const struct nz_pending_ns *pending) {
    /*
     * The pending entry owns one reference.  More than one reference means
     * the namespace is still installed somewhere and may receive user
     * storage later; only our reference means it is dead and can be dropped.
     */
    return refcount_read(&pending->ns->ns.count) > 1;
}

static void nz_pending_work_fn(struct work_struct *work) {
    LIST_HEAD(local);
    struct nz_pending_ns *pending;
    struct nz_pending_ns *tmp;

    (void) work;

    spin_lock(&nz_pending_lock);
    list_splice_init(&nz_pending_list, &local);
    spin_unlock(&nz_pending_lock);

    list_for_each_entry_safe(pending, tmp, &local, node) {
        bool has_storage;
        bool normalized = false;
        bool done = false;

        down_read(nz_syms.namespace_sem);
        has_storage = nz_ns_has_user_storage(pending->ns);
        up_read(nz_syms.namespace_sem);

        if (has_storage) {
            int ret;

            down_write(nz_syms.namespace_sem);
            ret = nz_apply_guard_locked(pending->ns, &normalized);
            up_write(nz_syms.namespace_sem);

            if (ret) {
                atomic64_inc(&nz_normalize_failures);
                atomic64_inc(&nz_unmount_failures);
                nz_record_error(ret);
            }
            if (normalized) {
                atomic64_inc(&nz_deferred_normalized);
                done = true;
            } else {
                pending->retries++;
            }
        } else if (!nz_pending_ns_alive(pending)) {
            atomic64_inc(&nz_deferred_dropped);
            done = true;
        } else if (++pending->retries >= NZ_PENDING_MAX_RETRIES) {
            atomic64_inc(&nz_deferred_timeouts);
            done = true;
        }

        if (done) {
            atomic64_dec(&nz_pending_namespaces);
            nz_call_put_mnt_ns(pending->ns);
            kfree(pending);
        } else {
            spin_lock(&nz_pending_lock);
            list_add_tail(&pending->node, &nz_pending_list);
            spin_unlock(&nz_pending_lock);
        }
    }

    if (!list_empty(&nz_pending_list))
        schedule_delayed_work(&nz_pending_work, HZ);
}

static void nz_flush_pending_ns(void) {
    LIST_HEAD(local);
    struct nz_pending_ns *pending;
    struct nz_pending_ns *tmp;

    spin_lock(&nz_pending_lock);
    list_splice_init(&nz_pending_list, &local);
    spin_unlock(&nz_pending_lock);

    list_for_each_entry_safe(pending, tmp, &local, node) {
        nz_call_put_mnt_ns(pending->ns);
        kfree(pending);
    }
    atomic64_set(&nz_pending_namespaces, 0);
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
        if (nz_normalize) {
            if (in_atomic()) {
                atomic64_inc(&nz_skipped_atomic);
            } else {
                nz_normalize_mnt_ns(new_ns);
            }
        }
    }
    atomic_dec(&nz_inflight);
    return new_ns;
}

static bool nz_ns_has_user_storage(struct mnt_namespace *ns) {
    struct mount *m;
    char *buf;
    bool found = false;

    buf = kmalloc(PATH_MAX, GFP_KERNEL);
    if (!buf) return false;

    list_for_each_entry(m, &ns->list, mnt_list) {
        struct path path = {
            .mnt = &m->mnt,
            .dentry = m->mnt.mnt_root,
        };
        char *name;

        if (!path.dentry) continue;
        name = d_path(&path, buf, PATH_MAX);
        if (IS_ERR(name)) continue;

        if (nz_starts_with(name, "/mnt/user/") ||
            nz_starts_with(name, "/mnt/pass_through/") ||
            !strcmp(name, "/storage/emulated") ||
            !strcmp(name, "/storage/self/primary")) {
            found = true;
            break;
        }
    }

    kfree(buf);
    return found;
}

static int nz_resolve_symbols(void) {
    unsigned long kallsyms_addr;
    unsigned long address;

    memset(&nz_syms, 0, sizeof(nz_syms));

    kallsyms_addr = nz_resolve_kprobe("kallsyms_lookup_name");
    if (kallsyms_addr)
        nz_kallsyms = (nz_kallsyms_fn) kallsyms_addr;

    address = nz_resolve("copy_mnt_ns");
    if (!address) return -ENOENT;
    nz_copy_mnt_ns_addr = address;
    nz_syms.copy_mnt_ns = (nz_copy_mnt_ns_fn) address;

    nz_syms.change_mnt_propagation =
        (nz_change_prop_fn) nz_resolve("change_mnt_propagation");
    nz_syms.put_mnt_ns =
        (nz_put_mnt_ns_fn) nz_resolve("put_mnt_ns");
    nz_syms.namespace_sem =
        (struct rw_semaphore *) nz_resolve("namespace_sem");
    nz_syms.mount_lock =
        (seqlock_t *) nz_resolve("mount_lock");
    nz_syms.module_alloc =
        (nz_module_alloc_fn) nz_resolve("module_alloc");
    nz_syms.module_memfree =
        (nz_module_memfree_fn) nz_resolve("module_memfree");
    nz_syms.set_memory_rw =
        (nz_set_memory_fn) nz_resolve("set_memory_rw");
    nz_syms.set_memory_x =
        (nz_set_memory_fn) nz_resolve("set_memory_x");
    nz_syms.stop_machine =
        (nz_stop_machine_fn) nz_resolve("stop_machine");
    nz_syms.dcache_clean_inval_poc =
        (nz_flush_fn) nz_resolve("dcache_clean_inval_poc");
    nz_syms.icache_inval_pou =
        (nz_flush_fn) nz_resolve("icache_inval_pou");
    nz_syms.sprint_symbol =
        (nz_sprint_symbol_fn) nz_resolve("sprint_symbol");
    nz_syms.patch_text_nosync =
        (nz_patch_text_fn) nz_resolve("aarch64_insn_patch_text_nosync");
    nz_syms.umount_tree =
        (nz_umount_tree_fn) nz_resolve("umount_tree");
    nz_syms.namespace_unlock =
        (nz_namespace_unlock_fn) nz_resolve("namespace_unlock");

    if (!nz_syms.change_mnt_propagation || !nz_syms.put_mnt_ns ||
        !nz_syms.namespace_sem ||
        !nz_syms.mount_lock || !nz_syms.module_alloc ||
        !nz_syms.module_memfree || !nz_syms.set_memory_rw ||
        !nz_syms.set_memory_x || !nz_syms.stop_machine ||
        !nz_syms.dcache_clean_inval_poc || !nz_syms.icache_inval_pou ||
        !nz_syms.patch_text_nosync)
        return -ENOENT;

    nz_unmount_available = nz_syms.umount_tree && nz_syms.namespace_unlock;
    if (!nz_unmount_available)
        nz_pr_warn("neozygisk_mnt_guard: umount_tree/namespace_unlock "
                   "unavailable; normalization-only mode\n");

    if (nz_syms.sprint_symbol) {
        char name[128];

        nz_syms.sprint_symbol(name, nz_copy_mnt_ns_addr);
        if (!strstr(name, "copy_mnt_ns")) {
            nz_pr_err("neozygisk_mnt_guard: copy_mnt_ns symbol mismatch: %s\n",
                      name);
            return -EINVAL;
        }
    }

    return 0;
}

static int nz_status_show(struct seq_file *m, void *v) {
    bool takeover;
    unsigned long flags;
    pid_t last_pid;
    uid_t last_uid;
    char last_comm[TASK_COMM_LEN];

    (void) v;

    takeover = nz_normalize && nz_unmount_available && nz_patched &&
               !nz_require_private_root;
    seq_printf(m, "state=%s\n",
               nz_state_error ? "error" : (nz_patched ? "loaded" : "disabled"));
    seq_printf(m, "enabled=%u\n", nz_mnt_guard_enabled ? 1 : 0);
    seq_printf(m, "patched=%u\n", nz_patched ? 1 : 0);
    seq_printf(m, "normalize=%u\n", nz_normalize ? 1 : 0);
    seq_printf(m, "takeover=%u\n", takeover ? 1 : 0);
    seq_printf(m, "unmount_available=%u\n", nz_unmount_available ? 1 : 0);
    seq_printf(m, "require_private_root=%u\n",
               nz_require_private_root ? 1 : 0);
    seq_printf(m, "patch_mode=%s\n", nz_patch_mode);
    seq_printf(m, "patch_words=%d\n", nz_patch_words);
    seq_printf(m, "force_b16=%u\n", nz_force_b16 ? 1 : 0);
    spin_lock_irqsave(&nz_last_lock, flags);
    last_pid = nz_last_pid;
    last_uid = nz_last_uid;
    strscpy(last_comm, nz_last_comm, sizeof(last_comm));
    spin_unlock_irqrestore(&nz_last_lock, flags);

    seq_printf(m, "expose_addresses=%u\n", nz_expose_addresses ? 1 : 0);
    seq_printf(m, "copy_mnt_ns=%s\n",
               nz_expose_addresses ? "resolved" : "hidden");
    seq_printf(m, "calls=%llu\n", atomic64_read(&nz_calls));
    seq_printf(m, "namespaces=%llu\n", atomic64_read(&nz_namespaces));
    seq_printf(m, "mounts_privatized=%llu\n", atomic64_read(&nz_privatized));
    seq_printf(m, "normalize_failures=%llu\n",
               atomic64_read(&nz_normalize_failures));
    seq_printf(m, "residual_mounts=%llu\n", atomic64_read(&nz_residual));
    seq_printf(m, "mounts_removed=%llu\n", atomic64_read(&nz_mounts_removed));
    seq_printf(m, "unmount_failures=%llu\n",
               atomic64_read(&nz_unmount_failures));
    seq_printf(m, "unmount_shared_skips=%llu\n",
               atomic64_read(&nz_unmount_shared_skips));
    seq_printf(m, "unmount_root_skips=%llu\n",
               atomic64_read(&nz_unmount_root_skips));
    seq_printf(m, "unmount_locked_skips=%llu\n",
               atomic64_read(&nz_unmount_locked_skips));
    seq_printf(m, "unmount_overflow=%llu\n",
               atomic64_read(&nz_unmount_overflow));
    seq_printf(m, "dpath_failures=%llu\n",
               atomic64_read(&nz_dpath_failures));
    seq_printf(m, "unmount_passes=%llu\n",
               atomic64_read(&nz_unmount_passes));
    seq_printf(m, "skipped_atomic=%llu\n",
               atomic64_read(&nz_skipped_atomic));
    seq_printf(m, "last_root_shared=%u\n", nz_last_root_shared ? 1 : 0);
    seq_printf(m, "skipped_no_storage=%llu\n",
               atomic64_read(&nz_skipped_no_storage));
    seq_printf(m, "pending_namespaces=%llu\n",
               atomic64_read(&nz_pending_namespaces));
    seq_printf(m, "deferred_normalized=%llu\n",
               atomic64_read(&nz_deferred_normalized));
    seq_printf(m, "deferred_timeouts=%llu\n",
               atomic64_read(&nz_deferred_timeouts));
    seq_printf(m, "deferred_dropped=%llu\n",
               atomic64_read(&nz_deferred_dropped));
    seq_printf(m, "inflight=%d\n", atomic_read(&nz_inflight));
    seq_printf(m, "last_errno=%d\n", atomic_read(&nz_last_errno));
    seq_printf(m, "last_pid=%d\n", last_pid);
    seq_printf(m, "last_comm=%s\n", last_comm);
    seq_printf(m, "last_uid=%u\n", last_uid);
    seq_printf(m, "lock_audit=%u\n", nz_lock_audit ? 1 : 0);
    seq_printf(m, "lock_checks=%llu\n", atomic64_read(&nz_lock_checks));
    seq_printf(m, "lock_namespace_sem_held=%llu\n",
               atomic64_read(&nz_lock_namespace_sem_held));
    seq_printf(m, "lock_namespace_sem_self_held=%llu\n",
               atomic64_read(&nz_lock_namespace_sem_self_held));
    seq_printf(m, "lock_namespace_sem_other_held=%llu\n",
               atomic64_read(&nz_lock_namespace_sem_other_held));
    seq_printf(m, "lock_mount_hash_held=%llu\n",
               atomic64_read(&nz_lock_mount_hash_held));
    seq_printf(m, "lock_last_phase=%d\n", atomic_read(&nz_lock_last_phase));
    seq_printf(m, "abi=%u\n", NZ_GUARD_ABI);
    return 0;
}

static int nz_status_open(struct inode *inode, struct file *file) {
    int ret;

    if (!nz_module_get()) return -ENODEV;
    ret = single_open(file, nz_status_show, NULL);
    if (ret) nz_module_put();
    return ret;
}

static int nz_status_release(struct inode *inode, struct file *file) {
    const int ret = single_release(inode, file);

    nz_module_put();
    return ret;
}

static const struct proc_ops nz_status_ops = {
    .proc_open = nz_status_open,
    .proc_read = seq_read,
    .proc_lseek = seq_lseek,
    .proc_release = nz_status_release,
};

static int nz_create_proc(void) {
    nz_proc_dir = nz_proc_root;
    if (!nz_proc_dir) return -ENOMEM;

    nz_proc_status = proc_create("revision", 0400, nz_proc_dir, &nz_status_ops);
    if (!nz_proc_status) {
        /*
         * nz_proc_dir is the shared /proc/soc_info root owned by the parent
         * module. Removing it here would also delete lifecycle and path_hide
         * entries and leave their cached proc_dir_entry pointers dangling.
         */
        nz_pr_err("neozygisk_mnt_guard: cannot create revision proc entry\n");
        nz_proc_dir = NULL;
        return -ENOMEM;
    }
    return 0;
}

int nz_mnt_guard_init(void) {
    int ret;

    if (!nz_mnt_guard_enabled) {
        nz_pr_info("neozygisk_mnt_guard: disabled\n");
        return 0;
    }

    ret = nz_create_proc();
    if (ret) {
        nz_state_error = true;
        return ret;
    }

    INIT_DELAYED_WORK(&nz_pending_work, nz_pending_work_fn);
    nz_pending_work_ready = true;

    ret = nz_resolve_symbols();
    if (ret) {
        nz_state_error = true;
        nz_pr_err("neozygisk_mnt_guard: symbol resolution failed: %d\n", ret);
        return ret;
    }

    ret = nz_install_hook();
    if (ret) {
        nz_state_error = true;
        nz_pr_err("neozygisk_mnt_guard: copy_mnt_ns patch failed: %d\n", ret);
        return ret;
    }

    nz_active = true;
    nz_pr_info("neozygisk_mnt_guard: patched copy_mnt_ns=%s normalize=%u "
               "unmount=%u mode=%s words=%d\n",
               nz_expose_addresses ? "resolved" : "hidden",
               nz_normalize ? 1 : 0, nz_unmount_available ? 1 : 0,
               nz_patch_mode, nz_patch_words);
    if (nz_expose_addresses)
        nz_pr_info("neozygisk_mnt_guard: copy_mnt_ns address=%#lx\n",
                   nz_copy_mnt_ns_addr);
    return 0;
}

void nz_mnt_guard_exit(void) {
    int i;
    int ret;

    if (nz_pending_work_ready) {
        cancel_delayed_work_sync(&nz_pending_work);
        nz_pending_work_ready = false;
    }

    if (!nz_active && !nz_patched && !nz_trampoline) {
        nz_flush_pending_ns();
        if (nz_proc_status) proc_remove(nz_proc_status);
        nz_proc_status = NULL;
        nz_proc_dir = NULL;
        return;
    }

    if (nz_patched) {
        ret = nz_write_insns((void *) nz_copy_mnt_ns_addr, nz_orig_insns,
                             NULL, nz_patch_words);
        if (ret) {
            pr_emerg("neozygisk_mnt_guard: cannot restore copy_mnt_ns: %d; "
                     "refusing to unload, reboot required\n", ret);
            while (1) msleep(1000);
        }
        nz_patched = false;
    }

    for (i = 0; i < NZ_PATCH_TIMEOUT_MS; i++) {
        if (!atomic_read(&nz_inflight)) break;
        msleep(1);
    }
    if (atomic_read(&nz_inflight)) {
        pr_emerg("neozygisk_mnt_guard: in-flight calls remain; "
                 "refusing to unload, reboot required\n");
        while (1) msleep(1000);
    }

    if (nz_trampoline) {
        nz_call_module_memfree(nz_trampoline);
        nz_trampoline = NULL;
    }

    nz_flush_pending_ns();

    if (nz_proc_status) proc_remove(nz_proc_status);
    nz_proc_status = NULL;
    nz_proc_dir = NULL;
    nz_active = false;
    nz_pr_info("neozygisk_mnt_guard: unloaded\n");
}
