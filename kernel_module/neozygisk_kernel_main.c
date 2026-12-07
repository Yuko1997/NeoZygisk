// SPDX-License-Identifier: GPL-2.0
/*
 * NeoZygisk runtime kernel module.
 *
 * One module owns the optional kernel-side features:
 *
 *   lifecycle=1  fork/exec/exit event source for the monitor
 *   path_hide=1  stat-based hiding of the NeoZygisk data directory
 *   mnt_guard=1  copy_mnt_ns mount-namespace normalization and filtering
 *
 * A feature that fails to initialize is disabled independently.  It must not
 * prevent the other features or the user-space monitor from starting.
 */

#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>

#include "neozygisk_kernel.h"

static bool nz_lifecycle_active;
static bool nz_path_hide_active;
static bool nz_mnt_guard_active;

static int __init nz_kernel_init(void) {
    bool any = false;
    int ret;

    if (nz_lifecycle_enabled) {
        ret = nz_lifecycle_init();
        if (ret) {
            pr_err("neozygisk_kernel: lifecycle init failed: %d\n", ret);
        } else {
            nz_lifecycle_active = true;
            any = true;
        }
    } else {
        pr_info("neozygisk_kernel: lifecycle disabled\n");
    }

    if (nz_path_hide_enabled) {
        ret = nz_path_hide_init();
        if (ret) {
            pr_err("neozygisk_kernel: path_hide init failed: %d\n", ret);
        } else {
            nz_path_hide_active = true;
            any = true;
        }
    } else {
        pr_info("neozygisk_kernel: path_hide disabled\n");
    }

    if (nz_mnt_guard_enabled) {
        ret = nz_mnt_guard_init();
        if (ret) {
            pr_warn("neozygisk_kernel: mnt_guard unavailable: %d\n", ret);
        } else {
            nz_mnt_guard_active = true;
            any = true;
        }
    }

    if (!any) {
        pr_err("neozygisk_kernel: no features enabled "
               "(lifecycle=%u path_hide=%u mnt_guard=%u)\n",
               nz_lifecycle_enabled ? 1 : 0, nz_path_hide_enabled ? 1 : 0,
               nz_mnt_guard_enabled ? 1 : 0);
        goto err_rollback;
    }

    pr_info("neozygisk_kernel: loaded lifecycle=%u path_hide=%u mnt_guard=%u\n",
            nz_lifecycle_enabled ? 1 : 0, nz_path_hide_enabled ? 1 : 0,
            nz_mnt_guard_enabled ? 1 : 0);
    return 0;

err_rollback:
    nz_mnt_guard_exit();
    if (nz_path_hide_active) nz_path_hide_exit();
    if (nz_lifecycle_active) nz_lifecycle_exit();

    nz_mnt_guard_active = false;
    nz_path_hide_active = false;
    nz_lifecycle_active = false;
    return -EINVAL;
}

static void __exit nz_kernel_exit(void) {
    /*
     * Call the guard exit unconditionally: init may have created its proc
     * directory before a later symbol/patch failure, and that directory must
     * still be removed even though the feature never became active.
     */
    nz_mnt_guard_exit();
    if (nz_path_hide_active) nz_path_hide_exit();
    if (nz_lifecycle_active) nz_lifecycle_exit();

    nz_mnt_guard_active = false;
    nz_path_hide_active = false;
    nz_lifecycle_active = false;
    pr_info("neozygisk_kernel: unloaded\n");
}

module_init(nz_kernel_init);
module_exit(nz_kernel_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Saran");
MODULE_DESCRIPTION("NeoZygisk runtime kernel features");
MODULE_VERSION("0.2");
