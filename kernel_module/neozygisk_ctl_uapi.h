/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _NEOZYGISK_CTL_UAPI_H
#define _NEOZYGISK_CTL_UAPI_H

#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stdint.h>
#endif

#define NZ_CTL_PRCTL_OPTION  0x4E5A4354 /* 'NZCT' */
#define NZ_CTL_PRCTL_MAGIC   0x544C5F31u /* "TL_1" - fits 32-bit unsigned long */
#define NZ_CTL_MAGIC         0x4E5A5F43544C5F31ULL /* "NZ_CTL_1" */
#define NZ_CTL_ABI_VERSION   1u
#define NZ_CTL_UNHANDLED     (-0x4E5A)

enum nz_ctl_cmd {
    NZ_CTL_CMD_PING           = 0,
    NZ_CTL_CMD_OPEN_LIFECYCLE = 1,
    NZ_CTL_CMD_READ_STATUS    = 2,
    NZ_CTL_CMD_WRITE_CMD      = 3,
    NZ_CTL_CMD_INJECT_ARM     = 4,
    NZ_CTL_CMD_P2_READ        = 5,
};

enum nz_ctl_target {
    NZ_CTL_TARGET_LIFECYCLE = 0,
    NZ_CTL_TARGET_PATH_HIDE = 1,
    NZ_CTL_TARGET_MNT_GUARD = 2,
    NZ_CTL_TARGET_VMA_HIDE  = 3,
    NZ_CTL_TARGET_FD_HIDE   = 4,
    NZ_CTL_TARGET_INJECT    = 5,
};

#define NZ_CTL_CAP_LIFECYCLE (1u << 0)
#define NZ_CTL_CAP_PATH_HIDE (1u << 1)
#define NZ_CTL_CAP_MNT_GUARD (1u << 2)
#define NZ_CTL_CAP_VMA_HIDE  (1u << 3)
#define NZ_CTL_CAP_FD_HIDE   (1u << 4)
#define NZ_CTL_CAP_INJECT    (1u << 5)

struct nz_inject_req {
    int32_t pid;
    int32_t mode;
    uint64_t dlopen_addr;
    uint64_t dlsym_addr;
    uint64_t state_va;
    char lib_path[256];
    char tmp_path[256];
};

struct nz_inject_state {
    uint64_t done;
    uint64_t handle;
    uint64_t entry_fn;
    int64_t hooked;
};

struct nz_p2_read_req {
    int32_t pid;
    uint32_t len;
    uint64_t remote_va;
    uint64_t out_buf;
};

struct nz_ctl_req {
    uint64_t magic;
    uint32_t version;
    uint32_t cmd;
    uint32_t target;
    int32_t status;
    int64_t result;
    uint64_t buf_ptr;
    uint32_t buf_len;
    uint32_t out_len;
};

#define NZ_CTL_REQ_SIZE 48

#endif /* _NEOZYGISK_CTL_UAPI_H */
