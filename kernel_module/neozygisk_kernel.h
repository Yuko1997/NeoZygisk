/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _NEOZYGISK_KERNEL_H
#define _NEOZYGISK_KERNEL_H

#include <linux/types.h>

extern bool nz_lifecycle_enabled;
extern bool nz_path_hide_enabled;
extern bool nz_mnt_guard_enabled;

int nz_lifecycle_init(void);
void nz_lifecycle_exit(void);
int nz_path_hide_init(void);
void nz_path_hide_exit(void);
int nz_mnt_guard_init(void);
void nz_mnt_guard_exit(void);

#endif /* _NEOZYGISK_KERNEL_H */
