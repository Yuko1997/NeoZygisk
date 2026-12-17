// SPDX-License-Identifier: GPL-2.0
/*
 * Stealth control channel for neozygisk_kernel.ko.
 *
 * Replaces proc/soc_info entries with a root-only prctl(NZ_CTL_PRCTL_OPTION, ...)
 * kprobe on the arm64 prctl syscall wrapper (or security_task_prctl() on x86_64)
 * + TWA_RESUME task_work, plus anon_inode_getfd()
 * for epoll-capable lifecycle event streaming.  No procfs, sysfs, devfs, or
 * netlink family entries are created.
 */

#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/task_work.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>

#include "neozygisk_ctl_uapi.h"
#include "neozygisk_kernel.h"

#define NZ_CTL_MAX_STATUS_BUF 4096u
#define NZ_CTL_MAX_CMD_BUF    320u

typedef int (*nz_ctl_tw_add_fn)(struct task_struct *task,
                                struct callback_head *twork,
                                enum task_work_notify_mode mode);

struct nz_ctl_work {
    struct callback_head work;
    struct nz_ctl_req __user *ureq;
};

static nz_ctl_tw_add_fn nz_ctl_tw_add;
static atomic_t nz_ctl_inflight = ATOMIC_INIT(0);
static bool nz_ctl_active;
static bool nz_ctl_stopping;

static int __nocfi nz_ctl_call_tw_add(struct task_struct *task,
                                      struct callback_head *twork,
                                      enum task_work_notify_mode mode) {
    return nz_ctl_tw_add(task, twork, mode);
}

static int nz_ctl_dispatch_status(uint32_t target, struct nz_ctl_req *req) {
    char *kbuf;
    struct nz_strbuf sb;
    int ret = 0;

    if (!req->buf_ptr || req->buf_len == 0) return -EINVAL;

    kbuf = kmalloc(NZ_CTL_MAX_STATUS_BUF, GFP_KERNEL);
    if (!kbuf) return -ENOMEM;

    sb.buf = kbuf;
    sb.size = NZ_CTL_MAX_STATUS_BUF;
    sb.len = 0;
    kbuf[0] = '\0';

    switch (target) {
    case NZ_CTL_TARGET_LIFECYCLE:
        ret = nz_lifecycle_format_status(&sb);
        break;
    case NZ_CTL_TARGET_PATH_HIDE:
        ret = nz_path_hide_format_status(&sb);
        break;
    case NZ_CTL_TARGET_MNT_GUARD:
        ret = nz_mnt_guard_format_status(&sb);
        break;
    case NZ_CTL_TARGET_VMA_HIDE:
        ret = nz_vma_hide_format_status(&sb);
        break;
    case NZ_CTL_TARGET_FD_HIDE:
        ret = nz_fd_hide_format_status(&sb);
        break;
    case NZ_CTL_TARGET_INJECT:
        ret = nz_inject_format_status(&sb);
        break;
    default:
        ret = -EINVAL;
        break;
    }

    if (!ret) {
        uint32_t to_copy = (uint32_t) min_t(size_t, sb.len, req->buf_len);

        if (to_copy > 0 &&
            copy_to_user((void __user *) (uintptr_t) req->buf_ptr, kbuf, to_copy)) {
            ret = -EFAULT;
        } else {
            req->out_len = to_copy;
            req->result = (int64_t) sb.len;
        }
    }

    kfree(kbuf);
    return ret;
}

static int nz_ctl_dispatch_cmd(uint32_t target, struct nz_ctl_req *req) {
    char kbuf[NZ_CTL_MAX_CMD_BUF];
    char *cmd;
    int ret;

    if (!req->buf_ptr || req->buf_len == 0 || req->buf_len >= sizeof(kbuf))
        return -EINVAL;

    if (copy_from_user(kbuf, (const void __user *) (uintptr_t) req->buf_ptr,
                       req->buf_len))
        return -EFAULT;
    kbuf[req->buf_len] = '\0';
    cmd = strim(kbuf);

    switch (target) {
    case NZ_CTL_TARGET_LIFECYCLE:
        ret = nz_lifecycle_handle_cmd(cmd);
        break;
    case NZ_CTL_TARGET_PATH_HIDE:
        ret = nz_path_hide_handle_cmd(cmd);
        break;
    case NZ_CTL_TARGET_MNT_GUARD:
        ret = nz_mnt_guard_handle_cmd(cmd);
        break;
    case NZ_CTL_TARGET_VMA_HIDE:
        ret = nz_vma_hide_handle_cmd(cmd);
        break;
    case NZ_CTL_TARGET_FD_HIDE:
        ret = nz_fd_hide_handle_cmd(cmd);
        break;
    case NZ_CTL_TARGET_INJECT:
        ret = nz_inject_handle_cmd(cmd);
        break;
    default:
        ret = -EINVAL;
        break;
    }

    return ret;
}

static void nz_ctl_task_work(struct callback_head *work) {
    struct nz_ctl_work *tw = container_of(work, struct nz_ctl_work, work);
    struct nz_ctl_req req;
    int ret;

    if (READ_ONCE(nz_ctl_stopping)) goto out_free;

    if (copy_from_user(&req, tw->ureq, sizeof(req))) goto out_free;

    req.result = 0;
    req.out_len = 0;

    if (req.magic != NZ_CTL_MAGIC || req.version != NZ_CTL_ABI_VERSION) {
        req.status = -EINVAL;
        goto out_write;
    }

    switch (req.cmd) {
    case NZ_CTL_CMD_PING:
        req.result = (int64_t) nz_feature_caps();
        ret = 0;
        break;
    case NZ_CTL_CMD_OPEN_LIFECYCLE:
        ret = nz_lifecycle_open_fd();
        if (ret >= 0) {
            req.result = ret;
            ret = 0;
        }
        break;
    case NZ_CTL_CMD_READ_STATUS:
        ret = nz_ctl_dispatch_status(req.target, &req);
        break;
    case NZ_CTL_CMD_WRITE_CMD:
        ret = nz_ctl_dispatch_cmd(req.target, &req);
        break;
    case NZ_CTL_CMD_INJECT_ARM: {
        struct nz_inject_req ireq;
        if (!req.buf_ptr || req.buf_len != sizeof(ireq)) {
            ret = -EINVAL;
            break;
        }
        if (copy_from_user(&ireq, (const void __user *)(uintptr_t)req.buf_ptr,
                           sizeof(ireq))) {
            ret = -EFAULT;
            break;
        }
        ireq.lib_path[sizeof(ireq.lib_path) - 1] = '\0';
        ireq.tmp_path[sizeof(ireq.tmp_path) - 1] = '\0';
        ret = nz_inject_arm(&ireq);
        if (ret == 0 &&
            copy_to_user((void __user *)(uintptr_t)req.buf_ptr, &ireq,
                         sizeof(ireq))) {
            ret = -EFAULT;
        }
        break;
    }
    case NZ_CTL_CMD_P2_READ: {
        struct nz_p2_read_req preq;
        if (!req.buf_ptr || req.buf_len != sizeof(preq)) {
            ret = -EINVAL;
            break;
        }
        if (copy_from_user(&preq, (const void __user *)(uintptr_t)req.buf_ptr,
                           sizeof(preq))) {
            ret = -EFAULT;
            break;
        }
        ret = nz_inject_p2_read(&preq);
        break;
    }
    default:
        ret = -EINVAL;
        break;
    }

    req.status = ret;

out_write:
    if (copy_to_user(tw->ureq, &req, sizeof(req))) {
        /* Best effort */
    }
out_free:
    kfree(tw);
    atomic_dec(&nz_ctl_inflight);
    nz_module_put();
}

static int nz_ctl_prctl_pre(struct kprobe *p, struct pt_regs *regs) {
    int option;
    unsigned long arg2, arg3;
#if defined(__aarch64__)
    struct pt_regs *syscall_regs;
#endif
    struct nz_ctl_work *tw;

    (void) p;

    if (READ_ONCE(nz_ctl_stopping)) return 0;

#if defined(__aarch64__)
    syscall_regs = (struct pt_regs *) regs->regs[0];
    if (!syscall_regs) return 0;
    option = (int) syscall_regs->regs[0];
    arg2 = (unsigned long) syscall_regs->regs[1];
    arg3 = (unsigned long) syscall_regs->regs[2];
#elif defined(__x86_64__)
    option = (int) regs->di;
    arg2 = (unsigned long) regs->si;
    arg3 = (unsigned long) regs->dx;
#else
    return 0;
#endif

    if (option != NZ_CTL_PRCTL_OPTION || arg2 != (unsigned long) NZ_CTL_PRCTL_MAGIC || !arg3)
        return 0;

    if (!uid_eq(current_uid(), GLOBAL_ROOT_UID))
        return 0;

    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw) return 0;

    if (!nz_module_get()) {
        kfree(tw);
        return 0;
    }

    tw->ureq = (struct nz_ctl_req __user *) arg3;
    init_task_work(&tw->work, nz_ctl_task_work);
    atomic_inc(&nz_ctl_inflight);

    if (nz_ctl_call_tw_add(current, &tw->work, TWA_RESUME)) {
        atomic_dec(&nz_ctl_inflight);
        nz_module_put();
        kfree(tw);
    }

    return 0;
}

static struct kprobe nz_ctl_prctl_probe = {
#if defined(__aarch64__)
    .symbol_name = "__arm64_sys_prctl",
#else
    .symbol_name = "security_task_prctl",
#endif
    .pre_handler = nz_ctl_prctl_pre,
};

int nz_ctl_init(void) {
    int ret;

    if (nz_ctl_active) return 0;

    nz_ctl_tw_add = (nz_ctl_tw_add_fn) nz_kallsyms_lookup("task_work_add");
    if (!nz_ctl_tw_add) {
        nz_pr_err("neozygisk_ctl: task_work_add unavailable\n");
        return -ENOENT;
    }

    WRITE_ONCE(nz_ctl_stopping, false);
    ret = register_kprobe(&nz_ctl_prctl_probe);
    if (ret) {
        nz_pr_err("neozygisk_ctl: security_task_prctl kprobe failed: %d\n", ret);
        return ret;
    }

    nz_ctl_active = true;
    nz_pr_info("neozygisk_ctl: stealth prctl control channel ready\n");
    return 0;
}

void nz_ctl_exit(void) {
    int retries = 100;

    if (!nz_ctl_active) return;

    WRITE_ONCE(nz_ctl_stopping, true);
    smp_mb();
    unregister_kprobe(&nz_ctl_prctl_probe);
    nz_ctl_active = false;

    while (atomic_read(&nz_ctl_inflight) > 0 && retries-- > 0)
        msleep(10);
}
