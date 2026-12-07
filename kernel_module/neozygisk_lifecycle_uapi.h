/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _NEOZYGISK_LIFECYCLE_UAPI_H
#define _NEOZYGISK_LIFECYCLE_UAPI_H

#include <linux/types.h>

#define NZ_LIFECYCLE_ABI_MAGIC 0x4e5a4c45u /* "NZLE" */
#define NZ_LIFECYCLE_ABI_VERSION 1u
#define NZ_LIFECYCLE_EVENT_SIZE 336u
#define NZ_LIFECYCLE_COMM_LEN 16
#define NZ_LIFECYCLE_PATH_LEN 256

enum nz_lifecycle_event_type {
    NZ_LIFECYCLE_EVENT_FORK = 1,
    NZ_LIFECYCLE_EVENT_EXEC = 2,
    NZ_LIFECYCLE_EVENT_EXIT = 3,
};

/*
 * Fixed-size record shared by the LKM and the monitor. Keep the timestamp
 * 8-byte aligned and bump the ABI version whenever this layout changes.
 */
struct nz_lifecycle_event {
    __u32 magic;
    __u16 version;
    __u16 type;
    __u32 seq;
    __u32 reserved;
    __u64 ts_ns;
    __s32 pid;
    __s32 tgid;
    __s32 ppid;
    __u32 old_pid;
    __u32 uid;
    __u32 gid;
    char comm[NZ_LIFECYCLE_COMM_LEN];
    char parent_comm[NZ_LIFECYCLE_COMM_LEN];
    char filename[NZ_LIFECYCLE_PATH_LEN];
} __attribute__((packed));

#endif
