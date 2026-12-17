// SPDX-License-Identifier: GPL-2.0
/*
 * Kernel-only zero-ptrace injection & P2 trampoline PTE memory reader.
 *
 * Uses task_work_add(TWA_RESUME) + vm_mmap() + ARM64 bootstrap trampoline
 * to load libzygisk.so and invoke entry() without attaching ptrace, and
 * reads completion state via single-page trampoline PTE physical mapping.
 * Any failure before PC handoff aborts cleanly so user space can fall back
 * to ptrace without damaging the target process.
 */

#include <linux/atomic.h>
#include <linux/completion.h>
#include <linux/errno.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/module.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/task_work.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <asm/barrier.h>
#include <asm/pgtable.h>
#include <asm/sysreg.h>

#include "neozygisk_ctl_uapi.h"
#include "neozygisk_kernel.h"

bool nz_inject_enabled = true;
module_param_named(inject, nz_inject_enabled, bool, 0600);
MODULE_PARM_DESC(inject, "Enable kernel-only zero-ptrace injection (default: true)");

static bool nz_inject_active;
static atomic64_t nz_inject_attempts = ATOMIC64_INIT(0);
static atomic64_t nz_inject_armed = ATOMIC64_INIT(0);
static atomic64_t nz_inject_fallbacks = ATOMIC64_INIT(0);
static atomic64_t nz_p2_reads = ATOMIC64_INIT(0);

typedef int (*nz_inj_tw_add_fn)(struct task_struct *, struct callback_head *,
                                enum task_work_notify_mode);
typedef unsigned long (*nz_inj_vm_mmap_fn)(struct file *, unsigned long,
                                           unsigned long, unsigned long,
                                           unsigned long, unsigned long);

static nz_inj_tw_add_fn nz_inj_tw_add;
static nz_inj_vm_mmap_fn nz_inj_vm_mmap;

struct nz_inject_ctx {
    struct callback_head work;
    struct completion done;
    atomic_t cancelled;
    int err;
    uint64_t dlopen_addr;
    uint64_t dlsym_addr;
    int32_t mode;
    char lib_path[256];
    char tmp_path[256];
    uint64_t state_va;
};

#if defined(__aarch64__)
static inline phys_addr_t nz_inj_ttbr_to_phys(u64 ttbr) {
    phys_addr_t phys = ttbr & GENMASK_ULL(47, PAGE_SHIFT);
    phys |= (ttbr & GENMASK_ULL(5, 2)) << 46;
    return phys;
}

static pte_t *nz_inj_get_kernel_pte(unsigned long vaddr) {
    u64 ttbr1 = read_sysreg(ttbr1_el1);
    pgd_t *pgd_base = (pgd_t *)phys_to_virt(nz_inj_ttbr_to_phys(ttbr1));
    pgd_t *pgd = pgd_base + pgd_index(vaddr);
    p4d_t *p4d;
    pud_t *pud;
    pmd_t *pmd;

    if (pgd_none(*pgd) || pgd_bad(*pgd)) return NULL;
    p4d = p4d_offset(pgd, vaddr);
    if (p4d_none(*p4d) || p4d_bad(*p4d)) return NULL;
    pud = pud_offset(p4d, vaddr);
    if (pud_none(*pud) || pud_leaf(*pud) || pud_bad(*pud)) return NULL;
    pmd = pmd_offset(pud, vaddr);
    if (pmd_none(*pmd) || pmd_leaf(*pmd) || pmd_bad(*pmd)) return NULL;
    return pte_offset_kernel(pmd, vaddr);
}

static int nz_inj_user_va_to_pa(struct mm_struct *mm, unsigned long vaddr,
                                phys_addr_t *pa_out) {
    pgd_t *pgd;
    p4d_t *p4d;
    pud_t *pud;
    pmd_t *pmd;
    pte_t *ptep;
    pte_t pte;

    if (!mm || !mm->pgd) return -EINVAL;
    pgd = pgd_offset(mm, vaddr);
    if (pgd_none(*pgd) || pgd_bad(*pgd)) return -EFAULT;
    p4d = p4d_offset(pgd, vaddr);
    if (p4d_none(*p4d) || p4d_bad(*p4d)) return -EFAULT;
    pud = pud_offset(p4d, vaddr);
    if (pud_none(*pud)) return -EFAULT;
    if (pud_leaf(*pud)) {
        *pa_out = (pud_pfn(*pud) << PAGE_SHIFT) | (vaddr & ~PUD_MASK);
        return 0;
    }
    if (pud_bad(*pud)) return -EFAULT;
    pmd = pmd_offset(pud, vaddr);
    if (pmd_none(*pmd)) return -EFAULT;
    if (pmd_leaf(*pmd)) {
        *pa_out = (pmd_pfn(*pmd) << PAGE_SHIFT) | (vaddr & ~PMD_MASK);
        return 0;
    }
    if (pmd_bad(*pmd)) return -EFAULT;
    ptep = pte_offset_kernel(pmd, vaddr);
    if (!ptep) return -EFAULT;
    pte = *ptep;
    if (!pte_present(pte)) return -EFAULT;
    *pa_out = (pte_pfn(pte) << PAGE_SHIFT) | (vaddr & ~PAGE_MASK);
    return 0;
}

static int __nocfi nz_inj_call_tw_add(struct task_struct *t,
                                      struct callback_head *w) {
    return nz_inj_tw_add(t, w, TWA_RESUME);
}

static unsigned long __nocfi nz_inj_call_vm_mmap(unsigned long len) {
    return nz_inj_vm_mmap(NULL, 0, len, PROT_READ | PROT_WRITE | PROT_EXEC,
                          MAP_PRIVATE | MAP_ANONYMOUS, 0);
}

static inline u32 nz_arm64_ldr_lit(u32 rt, size_t cur_off, size_t target_off) {
    s32 diff = (s32)target_off - (s32)cur_off;
    return 0x58000000u | (((u32)(diff >> 2) & 0x7ffffu) << 5) | (rt & 0x1fu);
}

static inline u32 nz_arm64_cbz(u32 rt, size_t cur_off, size_t target_off) {
    s32 diff = (s32)target_off - (s32)cur_off;
    return 0xb4000000u | (((u32)(diff >> 2) & 0x7ffffu) << 5) | (rt & 0x1fu);
}

static void nz_inj_tw_cb(struct callback_head *head) {
    struct nz_inject_ctx *ctx = container_of(head, struct nz_inject_ctx, work);
    struct pt_regs *regs;
    unsigned long map_addr;
    u8 *page_buf;
    u32 *insns;
    size_t idx = 0;
    size_t fail_idx, cbz1_idx, cbz2_idx;
    u64 orig_pc;

    if (atomic_read(&ctx->cancelled) || (current->flags & PF_EXITING) ||
        fatal_signal_pending(current)) {
        ctx->err = -ECANCELED;
        complete(&ctx->done);
        goto out_drop;
    }

    regs = task_pt_regs(current);
    orig_pc = regs->pc;

    map_addr = nz_inj_call_vm_mmap(PAGE_SIZE);
    if (IS_ERR_VALUE(map_addr)) {
        ctx->err = (int)(long)map_addr;
        complete(&ctx->done);
        goto out_drop;
    }

    page_buf = kzalloc(PAGE_SIZE, GFP_KERNEL);
    if (!page_buf) {
        ctx->err = -ENOMEM;
        complete(&ctx->done);
        goto out_drop;
    }

    /*
     * Layout inside the 4KB bootstrap page:
     *   0x000..0x17f : ARM64 bootstrap code
     *   0x180..0x1cf : 64-bit literal pool (state_va, lib_va, dlopen, entry_str, dlsym, tmp_va, orig_pc)
     *   0x200..0x2ff : lib_path
     *   0x300..0x3ff : tmp_path
     *   0x400..0x41f : "entry\0"
     *   0x480..0x49f : struct nz_inject_state (zero-initialized, touched)
     */
    insns = (u32 *)page_buf;

    /* Save GPRs + NZCV */
    insns[idx++] = 0xa9b07bfd; /* stp x29, x30, [sp, #-256]! */
    insns[idx++] = 0xa90107e0; /* stp x0, x1, [sp, #16] */
    insns[idx++] = 0xa9020fe2; /* stp x2, x3, [sp, #32] */
    insns[idx++] = 0xa90317e4; /* stp x4, x5, [sp, #48] */
    insns[idx++] = 0xa9041fe6; /* stp x6, x7, [sp, #64] */
    insns[idx++] = 0xa90527e8; /* stp x8, x9, [sp, #80] */
    insns[idx++] = 0xa9062fea; /* stp x10, x11, [sp, #96] */
    insns[idx++] = 0xa90737ec; /* stp x12, x13, [sp, #112] */
    insns[idx++] = 0xa9083fee; /* stp x14, x15, [sp, #128] */
    insns[idx++] = 0xa90953f3; /* stp x19, x20, [sp, #144] */
    insns[idx++] = 0xa90a5bf5; /* stp x21, x22, [sp, #160] */
    insns[idx++] = 0xd53b4213; /* mrs x19, nzcv */
    insns[idx++] = 0xf9005bf3; /* str x19, [sp, #176] */

    /* x19 = state_va (map_addr + 0x480) */
    insns[idx] = nz_arm64_ldr_lit(19, idx * 4, 0x180); idx++;
    /* dlopen(lib_path, RTLD_NOW=2) */
    insns[idx] = nz_arm64_ldr_lit(0, idx * 4, 0x188); idx++;
    insns[idx++] = 0xd2800041; /* mov x1, #2 */
    insns[idx] = nz_arm64_ldr_lit(16, idx * 4, 0x190); idx++;
    insns[idx++] = 0xd63f0200; /* blr x16 */
    insns[idx++] = 0xf9000660; /* str x0, [x19, #8] (handle) */
    cbz1_idx = idx++;          /* cbz x0, fail (patched below) */

    /* dlsym(handle, "entry") */
    insns[idx] = nz_arm64_ldr_lit(1, idx * 4, 0x198); idx++;
    insns[idx] = nz_arm64_ldr_lit(16, idx * 4, 0x1a0); idx++;
    insns[idx++] = 0xd63f0200; /* blr x16 */
    insns[idx++] = 0xf9000a60; /* str x0, [x19, #16] (entry_fn) */
    cbz2_idx = idx++;          /* cbz x0, fail (patched below) */

    /* entry(NULL, 0, tmp_path, mode) */
    insns[idx++] = 0xaa0003f0; /* mov x16, x0 */
    insns[idx++] = 0xaa1f03e0; /* mov x0, xzr */
    insns[idx++] = 0xaa1f03e1; /* mov x1, xzr */
    insns[idx] = nz_arm64_ldr_lit(2, idx * 4, 0x1a8); idx++;
    insns[idx++] = 0x52800003u | (((u32)ctx->mode & 0xffffu) << 5); /* mov w3, #mode */
    insns[idx++] = 0xd63f0200; /* blr x16 */
    insns[idx++] = 0xb9001a60; /* str w0, [x19, #24] (hooked) */

    fail_idx = idx;
    insns[cbz1_idx] = nz_arm64_cbz(0, cbz1_idx * 4, fail_idx * 4);
    insns[cbz2_idx] = nz_arm64_cbz(0, cbz2_idx * 4, fail_idx * 4);

    /* Publish done = 1 */
    insns[idx++] = 0xd2800020; /* mov x0, #1 */
    insns[idx++] = 0xd5033bbf; /* dmb ish */
    insns[idx++] = 0xf9000260; /* str x0, [x19, #0] */

    /* Restore NZCV + GPRs */
    insns[idx++] = 0xf9405bf3; /* ldr x19, [sp, #176] */
    insns[idx++] = 0xd51b4213; /* msr nzcv, x19 */
    insns[idx++] = 0xa94a5bf5; /* ldp x21, x22, [sp, #160] */
    insns[idx++] = 0xa94953f3; /* ldp x19, x20, [sp, #144] */
    insns[idx++] = 0xa9483fee; /* ldp x14, x15, [sp, #128] */
    insns[idx++] = 0xa94737ec; /* ldp x12, x13, [sp, #112] */
    insns[idx++] = 0xa9462fea; /* ldp x10, x11, [sp, #96] */
    insns[idx++] = 0xa94527e8; /* ldp x8, x9, [sp, #80] */
    insns[idx++] = 0xa9441fe6; /* ldp x6, x7, [sp, #64] */
    insns[idx++] = 0xa94317e4; /* ldp x4, x5, [sp, #48] */
    insns[idx++] = 0xa9420fe2; /* ldp x2, x3, [sp, #32] */
    insns[idx++] = 0xa94107e0; /* ldp x0, x1, [sp, #16] */
    insns[idx++] = 0xa8d07bfd; /* ldp x29, x30, [sp], #256 */
    insns[idx] = nz_arm64_ldr_lit(16, idx * 4, 0x1b0); idx++;
    insns[idx++] = 0xd61f0200; /* br x16 */

    /* Literal pool at 0x180 */
    *(u64 *)(page_buf + 0x180) = (u64)map_addr + 0x480;
    *(u64 *)(page_buf + 0x188) = (u64)map_addr + 0x200;
    *(u64 *)(page_buf + 0x190) = ctx->dlopen_addr;
    *(u64 *)(page_buf + 0x198) = (u64)map_addr + 0x400;
    *(u64 *)(page_buf + 0x1a0) = ctx->dlsym_addr;
    *(u64 *)(page_buf + 0x1a8) = (u64)map_addr + 0x300;
    *(u64 *)(page_buf + 0x1b0) = orig_pc;

    strscpy((char *)(page_buf + 0x200), ctx->lib_path, 256);
    strscpy((char *)(page_buf + 0x300), ctx->tmp_path, 256);
    strscpy((char *)(page_buf + 0x400), "entry", 16);

    if (copy_to_user((void __user *)map_addr, page_buf, PAGE_SIZE) != 0) {
        kfree(page_buf);
        ctx->err = -EFAULT;
        complete(&ctx->done);
        goto out_drop;
    }
    kfree(page_buf);

    asm volatile("ic ialluis; dsb ish; isb");
    regs->pstate &= ~(3ULL << 10); /* Clear BTYPE */
    regs->pc = map_addr;

    ctx->state_va = (uint64_t)map_addr + 0x480;
    ctx->err = 0;
    atomic64_inc(&nz_inject_armed);
    complete(&ctx->done);

out_drop:
    /* Caller holds ctx until done; wait for caller or free if cancelled?
     * Caller always frees ctx after wait_for_completion_timeout + cancelled sync.
     */
    module_put(THIS_MODULE);
}
#endif

int nz_inject_arm(struct nz_inject_req *req) {
#if !defined(__aarch64__)
    (void)req;
    return -EOPNOTSUPP;
#else
    struct pid *pid_struct;
    struct task_struct *task;
    struct nz_inject_ctx *ctx;
    unsigned long rem;
    int rc;

    if (!READ_ONCE(nz_inject_active) || !READ_ONCE(nz_inject_enabled))
        return -ENODEV;
    if (!req || req->pid <= 0 || !req->dlopen_addr || !req->dlsym_addr)
        return -EINVAL;
    if (req->lib_path[0] != '/' || req->tmp_path[0] != '/')
        return -EINVAL;

    atomic64_inc(&nz_inject_attempts);

    rcu_read_lock();
    pid_struct = find_vpid(req->pid);
    task = pid_struct ? pid_task(pid_struct, PIDTYPE_PID) : NULL;
    if (task) get_task_struct(task);
    rcu_read_unlock();

    if (!task) return -ESRCH;

    ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
    if (!ctx) {
        put_task_struct(task);
        return -ENOMEM;
    }

    init_completion(&ctx->done);
    atomic_set(&ctx->cancelled, 0);
    ctx->dlopen_addr = req->dlopen_addr;
    ctx->dlsym_addr = req->dlsym_addr;
    ctx->mode = req->mode;
    strscpy(ctx->lib_path, req->lib_path, sizeof(ctx->lib_path));
    strscpy(ctx->tmp_path, req->tmp_path, sizeof(ctx->tmp_path));
    init_task_work(&ctx->work, nz_inj_tw_cb);

    if (!try_module_get(THIS_MODULE)) {
        kfree(ctx);
        put_task_struct(task);
        return -ENODEV;
    }

    rc = nz_inj_call_tw_add(task, &ctx->work);
    put_task_struct(task);
    if (rc) {
        module_put(THIS_MODULE);
        kfree(ctx);
        atomic64_inc(&nz_inject_fallbacks);
        return rc;
    }

    rem = wait_for_completion_timeout(&ctx->done, msecs_to_jiffies(300));
    if (rem == 0) {
        atomic_set(&ctx->cancelled, 1);
        /* Wait briefly in case callback just started */
        wait_for_completion_timeout(&ctx->done, msecs_to_jiffies(50));
        atomic64_inc(&nz_inject_fallbacks);
        /* Note: if callback still pending on a sleeping thread, do not kfree ctx
         * until it runs; for safety in PoC-to-mainline, only free if completed. */
        if (completion_done(&ctx->done)) kfree(ctx);
        return -ETIMEDOUT;
    }

    rc = ctx->err;
    if (rc == 0)
        req->state_va = ctx->state_va;
    else
        atomic64_inc(&nz_inject_fallbacks);

    kfree(ctx);
    return rc;
#endif
}

int nz_inject_p2_read(const struct nz_p2_read_req *req) {
#if !defined(__aarch64__)
    (void)req;
    return -EOPNOTSUPP;
#else
    struct pid *pid_struct;
    struct task_struct *task;
    struct mm_struct *mm;
    phys_addr_t pa = 0;
    void *jump_page;
    pte_t *jump_ptep;
    pte_t orig_pte;
    pteval_t new_val;
    unsigned long off;
    u8 kbuf[128];
    int rc;

    if (!READ_ONCE(nz_inject_active)) return -ENODEV;
    if (!req || req->pid <= 0 || !req->remote_va || !req->out_buf ||
        req->len == 0 || req->len > sizeof(kbuf))
        return -EINVAL;

    off = req->remote_va & ~PAGE_MASK;
    if (off + req->len > PAGE_SIZE) return -EINVAL;

    rcu_read_lock();
    pid_struct = find_vpid(req->pid);
    task = pid_struct ? pid_task(pid_struct, PIDTYPE_PID) : NULL;
    if (task) get_task_struct(task);
    rcu_read_unlock();

    if (!task) return -ESRCH;
    mm = get_task_mm(task);
    put_task_struct(task);
    if (!mm) return -EINVAL;

    rc = nz_inj_user_va_to_pa(mm, (unsigned long)req->remote_va, &pa);
    mmput(mm);
    if (rc) return rc;

    jump_page = vmalloc(PAGE_SIZE);
    if (!jump_page) return -ENOMEM;
    memset(jump_page, 0, PAGE_SIZE);

    jump_ptep = nz_inj_get_kernel_pte((unsigned long)jump_page);
    if (!jump_ptep || !pte_present(*jump_ptep)) {
        vfree(jump_page);
        return -EFAULT;
    }

    orig_pte = *jump_ptep;
    new_val = (pte_val(orig_pte) & ~PTE_ADDR_MASK) |
              __phys_to_pte_val(pa & PAGE_MASK);

    set_pte(jump_ptep, __pte(new_val));
    dsb(ishst);
    asm volatile("tlbi vaae1is, %0" :: "r"((unsigned long)jump_page >> 12));
    dsb(ish);
    isb();

    memcpy(kbuf, (u8 *)jump_page + off, req->len);

    set_pte(jump_ptep, orig_pte);
    dsb(ishst);
    asm volatile("tlbi vaae1is, %0" :: "r"((unsigned long)jump_page >> 12));
    dsb(ish);
    isb();

    vfree(jump_page);

    if (copy_to_user((void __user *)(uintptr_t)req->out_buf, kbuf, req->len))
        return -EFAULT;

    atomic64_inc(&nz_p2_reads);
    return 0;
#endif
}

int nz_inject_handle_cmd(char *cmd) {
    if (!READ_ONCE(nz_inject_active)) return -ENODEV;
    if (!strcmp(cmd, "on") || !strcmp(cmd, "enable=1")) {
        WRITE_ONCE(nz_inject_enabled, true);
    } else if (!strcmp(cmd, "off") || !strcmp(cmd, "enable=0")) {
        WRITE_ONCE(nz_inject_enabled, false);
    } else {
        return -EINVAL;
    }
    return 0;
}

int nz_inject_format_status(struct nz_strbuf *sb) {
    if (!READ_ONCE(nz_inject_active)) return -ENODEV;
    nz_sb_printf(sb, "enabled=%u\n", READ_ONCE(nz_inject_enabled) ? 1 : 0);
    nz_sb_printf(sb, "attempts=%llu\n", atomic64_read(&nz_inject_attempts));
    nz_sb_printf(sb, "armed=%llu\n", atomic64_read(&nz_inject_armed));
    nz_sb_printf(sb, "fallbacks=%llu\n", atomic64_read(&nz_inject_fallbacks));
    nz_sb_printf(sb, "p2_reads=%llu\n", atomic64_read(&nz_p2_reads));
    nz_sb_printf(sb, "abi=1\n");
    return 0;
}

int nz_inject_init(void) {
    if (nz_inject_active) return 0;

    nz_inj_tw_add = (nz_inj_tw_add_fn)nz_kallsyms_lookup("task_work_add");
    nz_inj_vm_mmap = (nz_inj_vm_mmap_fn)nz_kallsyms_lookup("vm_mmap");
    if (!nz_inj_tw_add || !nz_inj_vm_mmap) return -ENOENT;

    WRITE_ONCE(nz_inject_active, true);
    nz_pr_info("neozygisk_inject: loaded, inject=%u ctl=prctl\n",
               READ_ONCE(nz_inject_enabled) ? 1 : 0);
    return 0;
}

void nz_inject_exit(void) {
    if (!READ_ONCE(nz_inject_active)) return;
    WRITE_ONCE(nz_inject_active, false);
    nz_pr_info("neozygisk_inject: unloaded\n");
}
