// SPDX-License-Identifier: GPL-2.0
/*
 * Resident module visibility control.
 *
 * hide_module=1 is intentionally a cold-reboot lifecycle feature.  It removes
 * the module's sysfs directory before do_init_module() emits KOBJ_ADD, sets the
 * module state back to MODULE_STATE_UNFORMED after the LIVE notification,
 * unregisters its own module notifier, and unlinks THIS_MODULE from the global
 * modules list so neither /proc/modules, /proc/kallsyms, find_module(), nor
 * duplicate-insmod waiters observe a lingering entry.
 */

#include <linux/atomic.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/kobject.h>
#include <linux/limits.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/notifier.h>
#include <linux/rculist.h>
#include <linux/rcupdate.h>
#include <linux/workqueue.h>

#include "neozygisk_kernel.h"

bool nz_module_hidden;

static struct notifier_block nz_module_state_notifier;
static bool nz_notifier_registered;
static struct delayed_work nz_hide_finalize_work;
static bool nz_hide_work_init;
static atomic_t nz_hide_finalizing = ATOMIC_INIT(0);

static void nz_hide_finalize_fn(struct work_struct *work) {
    struct mutex *mod_mutex;

    (void) work;

    if (READ_ONCE(nz_notifier_registered)) {
        unregister_module_notifier(&nz_module_state_notifier);
        WRITE_ONCE(nz_notifier_registered, false);
    }

    mod_mutex = (struct mutex *) nz_kallsyms_lookup("module_mutex");
    if (mod_mutex) {
        mutex_lock(mod_mutex);
        if (!list_empty(&THIS_MODULE->list))
            list_del_rcu(&THIS_MODULE->list);
        mutex_unlock(mod_mutex);

        synchronize_rcu();
        INIT_LIST_HEAD(&THIS_MODULE->list);
    }
}

static int nz_module_on_state(struct notifier_block *nb, unsigned long action,
                              void *data) {
    (void) nb;

    if (READ_ONCE(nz_module_hidden) && action == MODULE_STATE_LIVE &&
        data == THIS_MODULE) {
        WRITE_ONCE(THIS_MODULE->state, MODULE_STATE_UNFORMED);
        if (atomic_cmpxchg(&nz_hide_finalizing, 0, 1) == 0)
            schedule_delayed_work(&nz_hide_finalize_work,
                                  msecs_to_jiffies(200));
        return NOTIFY_OK;
    }

    return NOTIFY_DONE;
}

int nz_module_hide_prepare(void) {
    struct kobject *kobj = &THIS_MODULE->mkobj.kobj;
    int ret;

    if (READ_ONCE(nz_module_hidden)) return 0;

    INIT_DELAYED_WORK(&nz_hide_finalize_work, nz_hide_finalize_fn);
    nz_hide_work_init = true;

    nz_module_state_notifier.notifier_call = nz_module_on_state;
    nz_module_state_notifier.priority = INT_MIN;
    ret = register_module_notifier(&nz_module_state_notifier);
    if (ret) return ret;
    WRITE_ONCE(nz_notifier_registered, true);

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

void nz_module_hide_exit(void) {
    if (nz_hide_work_init) {
        cancel_delayed_work_sync(&nz_hide_finalize_work);
        nz_hide_work_init = false;
    }
    if (READ_ONCE(nz_notifier_registered)) {
        unregister_module_notifier(&nz_module_state_notifier);
        WRITE_ONCE(nz_notifier_registered, false);
    }
}
