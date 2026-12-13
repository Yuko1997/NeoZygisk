/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _NEOZYGISK_KERNEL_H
#define _NEOZYGISK_KERNEL_H

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/types.h>

extern bool nz_lifecycle_enabled;
extern bool nz_path_hide_enabled;
extern bool nz_mnt_guard_enabled;
extern bool nz_vma_hide_enabled;
extern bool nz_fd_hide_enabled;
extern bool nz_hide_module_enabled;
extern bool nz_module_hidden;

#define NZ_PROC_ROOT "soc_info"

/*
 * hide_module=1 keeps the resident module out of procfs, sysfs and kallsyms.
 * It must also keep the module name out of dmesg.  When built with
 * NZ_STEALTH=1, log format strings are compiled out completely via no_printk()
 * so they do not even reside in .rodata.
 */
#ifdef NZ_STEALTH
#define nz_pr_info(fmt, ...) no_printk(fmt, ##__VA_ARGS__)
#define nz_pr_warn(fmt, ...) no_printk(fmt, ##__VA_ARGS__)
#define nz_pr_err(fmt, ...)  no_printk(fmt, ##__VA_ARGS__)
#else
#define nz_pr_info(fmt, ...)                    \
    do {                                        \
        if (READ_ONCE(nz_hide_module_enabled))  \
            pr_debug(fmt, ##__VA_ARGS__);       \
        else                                    \
            pr_info(fmt, ##__VA_ARGS__);        \
    } while (0)

#define nz_pr_warn(fmt, ...)                    \
    do {                                        \
        if (READ_ONCE(nz_hide_module_enabled))  \
            pr_debug(fmt, ##__VA_ARGS__);       \
        else                                    \
            pr_warn(fmt, ##__VA_ARGS__);        \
    } while (0)

#define nz_pr_err(fmt, ...)                     \
    do {                                        \
        if (READ_ONCE(nz_hide_module_enabled))  \
            pr_debug(fmt, ##__VA_ARGS__);       \
        else                                    \
            pr_err(fmt, ##__VA_ARGS__);         \
    } while (0)
#endif

int nz_lifecycle_init(void);
void nz_lifecycle_exit(void);
int nz_path_hide_init(void);
void nz_path_hide_exit(void);
int nz_mnt_guard_init(void);
void nz_mnt_guard_exit(void);
int nz_vma_hide_init(void);
void nz_vma_hide_exit(void);
void nz_vma_hide_on_exit(struct task_struct *task);
int nz_fd_hide_init(void);
void nz_fd_hide_exit(void);
void nz_fd_hide_on_exit(struct task_struct *task);
int nz_module_hide_prepare(void);
void nz_module_hide_exit(void);
unsigned long nz_kallsyms_lookup(const char *name);
extern struct proc_dir_entry *nz_proc_root;

static inline bool nz_module_get(void) {
    if (READ_ONCE(nz_module_hidden)) {
        __module_get(THIS_MODULE);
        return true;
    }

    return try_module_get(THIS_MODULE);
}

static inline void nz_module_put(void) {
    module_put(THIS_MODULE);
}

#endif /* _NEOZYGISK_KERNEL_H */
