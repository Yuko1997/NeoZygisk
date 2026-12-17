// SPDX-License-Identifier: GPL-2.0
/*
 * NeoZygisk runtime kernel module.
 *
 * One module owns the optional kernel-side features:
 *
 *   lifecycle=1  fork/exec/exit event source for the monitor
 *   path_hide=1  VFS-level hiding of the NeoZygisk data directory
 *   mnt_guard=1  copy_mnt_ns normalization and mount filtering
 *
 * A feature that fails to initialize is disabled independently.  It must not
 * prevent the other features or the user-space monitor from starting.
 */

#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/mutex.h>

#include "neozygisk_ctl_uapi.h"
#include "neozygisk_kernel.h"

typedef unsigned long (*nz_kallsyms_fn)(const char *name);

static bool nz_lifecycle_active;
static bool nz_path_hide_active;
static bool nz_mnt_guard_active;
static bool nz_vma_hide_active;
static bool nz_fd_hide_active;
static bool nz_inject_active;
bool nz_hide_module_enabled;

static nz_kallsyms_fn nz_kallsyms_fn_ptr;
static bool nz_kallsyms_probed;
static DEFINE_MUTEX(nz_kallsyms_lock);

u32 nz_feature_caps(void) {
    u32 caps = 0;

    if (READ_ONCE(nz_lifecycle_active)) caps |= NZ_CTL_CAP_LIFECYCLE;
    if (READ_ONCE(nz_path_hide_active)) caps |= NZ_CTL_CAP_PATH_HIDE;
    if (READ_ONCE(nz_mnt_guard_active)) caps |= NZ_CTL_CAP_MNT_GUARD;
    if (READ_ONCE(nz_vma_hide_active)) caps |= NZ_CTL_CAP_VMA_HIDE;
    if (READ_ONCE(nz_fd_hide_active) && nz_fd_hide_is_probe_active())
        caps |= NZ_CTL_CAP_FD_HIDE;
    if (READ_ONCE(nz_inject_active)) caps |= NZ_CTL_CAP_INJECT;
    return caps;
}

module_param_named(hide_module, nz_hide_module_enabled, bool, 0400);
MODULE_PARM_DESC(hide_module,
                 "Hide the resident module from module lists, sysfs and dmesg "
                 "until the next cold reboot (default: false)");

static unsigned long nz_resolve_kprobe_once(const char *name) {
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

static unsigned long __nocfi nz_call_kallsyms_ptr(nz_kallsyms_fn fn,
                                                  const char *name) {
    return fn(name);
}

unsigned long nz_kallsyms_lookup(const char *name) {
    nz_kallsyms_fn fn;

    if (!name || !*name) return 0;

    mutex_lock(&nz_kallsyms_lock);
    if (!nz_kallsyms_probed) {
        unsigned long addr = nz_resolve_kprobe_once("kallsyms_lookup_name");
        if (addr) nz_kallsyms_fn_ptr = (nz_kallsyms_fn) addr;
        nz_kallsyms_probed = true;
    }
    fn = nz_kallsyms_fn_ptr;
    mutex_unlock(&nz_kallsyms_lock);

    if (fn) return nz_call_kallsyms_ptr(fn, name);
    return 0;
}

static int __init nz_kernel_init(void) {
    bool any = false;
    int ret = -EINVAL;

    if (nz_lifecycle_enabled) {
        ret = nz_lifecycle_init();
        if (ret) {
            nz_pr_err("neozygisk_kernel: lifecycle init failed: %d\n", ret);
        } else {
            nz_lifecycle_active = true;
            any = true;
        }
    } else {
        nz_pr_info("neozygisk_kernel: lifecycle disabled\n");
    }

    if (nz_path_hide_enabled) {
        ret = nz_path_hide_init();
        if (ret) {
            nz_pr_err("neozygisk_kernel: path_hide init failed: %d\n", ret);
        } else {
            nz_path_hide_active = true;
            any = true;
        }
    } else {
        nz_pr_info("neozygisk_kernel: path_hide disabled\n");
    }

    if (nz_mnt_guard_enabled) {
        ret = nz_mnt_guard_init();
        if (ret) {
            nz_pr_warn("neozygisk_kernel: mnt_guard unavailable: %d\n", ret);
        } else {
            nz_mnt_guard_active = true;
            any = true;
        }
    }

    if (nz_vma_hide_enabled) {
        ret = nz_vma_hide_init();
        if (ret) {
            nz_pr_warn("neozygisk_kernel: vma_hide unavailable: %d\n", ret);
        } else {
            nz_vma_hide_active = true;
            any = true;
        }
    } else {
        nz_pr_info("neozygisk_kernel: vma_hide disabled\n");
    }

    if (nz_fd_hide_enabled) {
        ret = nz_fd_hide_init();
        if (ret) {
            nz_pr_warn("neozygisk_kernel: fd_hide unavailable: %d\n", ret);
        } else {
            nz_fd_hide_active = true;
            any = true;
        }
    } else {
        nz_pr_info("neozygisk_kernel: fd_hide disabled\n");
    }

    if (nz_inject_enabled) {
        ret = nz_inject_init();
        if (ret) {
            nz_pr_warn("neozygisk_kernel: inject unavailable: %d\n", ret);
        } else {
            nz_inject_active = true;
            any = true;
        }
    } else {
        nz_pr_info("neozygisk_kernel: inject disabled\n");
    }

    if (!any) {
        nz_pr_err("neozygisk_kernel: no features enabled "
                  "(lifecycle=%u path_hide=%u mnt_guard=%u vma_hide=%u fd_hide=%u)\n",
                  nz_lifecycle_enabled ? 1 : 0, nz_path_hide_enabled ? 1 : 0,
                  nz_mnt_guard_enabled ? 1 : 0, nz_vma_hide_enabled ? 1 : 0,
                  nz_fd_hide_enabled ? 1 : 0);
        ret = -EINVAL;
        goto err_rollback;
    }

    nz_pr_info("neozygisk_kernel: loaded lifecycle=%u path_hide=%u mnt_guard=%u vma_hide=%u fd_hide=%u\n",
               nz_lifecycle_active ? 1 : 0, nz_path_hide_active ? 1 : 0,
               nz_mnt_guard_active ? 1 : 0, nz_vma_hide_active ? 1 : 0,
               nz_fd_hide_active ? 1 : 0);
    ret = nz_ctl_init();
    if (ret) {
        nz_pr_err("neozygisk_kernel: ctl init failed: %d\n", ret);
        goto err_rollback;
    }
    if (nz_hide_module_enabled) {
        ret = nz_module_hide_prepare();
        if (ret) {
            nz_pr_err("neozygisk_kernel: module hide failed: %d\n", ret);
            goto err_rollback;
        }
    }
    return 0;

err_rollback:
    nz_module_hide_exit();
    nz_ctl_exit();
    /* Unregister tracepoints before tearing down exit-hooked hide workqueues. */
    if (nz_lifecycle_active) nz_lifecycle_exit();
    if (nz_inject_active) nz_inject_exit();
    if (nz_fd_hide_active) nz_fd_hide_exit();
    if (nz_vma_hide_active) nz_vma_hide_exit();
    nz_mnt_guard_exit();
    if (nz_path_hide_active) nz_path_hide_exit();

    nz_inject_active = false;
    nz_fd_hide_active = false;
    nz_vma_hide_active = false;
    nz_mnt_guard_active = false;
    nz_path_hide_active = false;
    nz_lifecycle_active = false;
    return ret ? ret : -EINVAL;
}

static void __exit nz_kernel_exit(void) {
    /*
     * Call the guard exit unconditionally: init may have created its proc
     * directory before a later symbol/patch failure, and that directory must
     * still be removed even though the feature never became active.
     */
    nz_module_hide_exit();
    nz_ctl_exit();
    /* Unregister tracepoints before tearing down exit-hooked hide workqueues. */
    if (nz_lifecycle_active) nz_lifecycle_exit();
    if (nz_inject_active) nz_inject_exit();
    if (nz_fd_hide_active) nz_fd_hide_exit();
    if (nz_vma_hide_active) nz_vma_hide_exit();
    nz_mnt_guard_exit();
    if (nz_path_hide_active) nz_path_hide_exit();

    nz_inject_active = false;
    nz_fd_hide_active = false;
    nz_vma_hide_active = false;
    nz_mnt_guard_active = false;
    nz_path_hide_active = false;
    nz_lifecycle_active = false;
    nz_pr_info("neozygisk_kernel: unloaded\n");
}

module_init(nz_kernel_init);
module_exit(nz_kernel_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Saran");
MODULE_DESCRIPTION("NeoZygisk runtime kernel features");
MODULE_VERSION("0.3");

/*
 * The runtime is externally built, but hide_module=1 must not leave the
 * kernel's out-of-tree taint/warning behind.  This is metadata only; it does
 * not change symbol or ABI checks.
 */
MODULE_INFO(intree, "Y");
