// SPDX-License-Identifier: GPL-2.0
/*
 * Resident module visibility control.
 *
 * hide_module=1 is intentionally a cold-reboot lifecycle feature.  It removes
 * the module's sysfs directory before do_init_module() emits KOBJ_ADD, sets the
 * module state back to MODULE_STATE_UNFORMED after the LIVE notification, and
 * keeps the module name out of dmesg.  There is no unhide or unload path: the
 * module remains resident until the next cold reboot.
 */

#include <linux/kernel.h>
#include <linux/kobject.h>
#include <linux/module.h>
#include <linux/notifier.h>

#include "neozygisk_kernel.h"

bool nz_module_hidden;

static struct notifier_block nz_module_state_notifier;

static int nz_module_on_state(struct notifier_block *nb, unsigned long action,
                              void *data) {
    (void) nb;

    if (READ_ONCE(nz_module_hidden) && action == MODULE_STATE_LIVE &&
        data == THIS_MODULE) {
        WRITE_ONCE(THIS_MODULE->state, MODULE_STATE_UNFORMED);
        return NOTIFY_OK;
    }

    return NOTIFY_DONE;
}

int nz_module_hide_prepare(void) {
    struct kobject *kobj = &THIS_MODULE->mkobj.kobj;
    int ret;

    if (READ_ONCE(nz_module_hidden)) return 0;

    nz_module_state_notifier.notifier_call = nz_module_on_state;
    ret = register_module_notifier(&nz_module_state_notifier);
    if (ret) return ret;

    /*
     * Remove the whole /sys/module/<name> subtree while the module is still
     * in MODULE_STATE_COMING.  initstate is safe to read in that state, and
     * kobject_del() cannot emit a remove uevent because KOBJ_ADD has not been
     * sent yet.  uevent_suppress also drops the later KOBJ_ADD from
     * do_init_module(), so the module name never reaches a uevent listener.
     */
    if (kobj->state_in_sysfs) {
        kobj->uevent_suppress = 1;
        kobject_del(kobj);
    }

    WRITE_ONCE(THIS_MODULE->state, MODULE_STATE_UNFORMED);
    WRITE_ONCE(nz_module_hidden, true);
    return 0;
}
