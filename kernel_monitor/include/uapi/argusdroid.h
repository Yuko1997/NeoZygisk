/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ArgusDroid userspace ABI.
 *
 * Keep this header independent from NeoZygisk.  All structures in ABI v1 are
 * fixed-size and naturally aligned; userspace must validate magic, version and
 * hdr_len before decoding a record.
 */
#ifndef _UAPI_ARGUSDROID_H
#define _UAPI_ARGUSDROID_H

#include <linux/types.h>

#define ARGUS_ABI_MAGIC		0x41524744u	/* "ARGD" */
#define ARGUS_ABI_VERSION	1u
#define ARGUS_HDR_LEN		96u
#define ARGUS_MAX_RECORD	8192u
#define ARGUS_SLOT_SIZE_DEFAULT	1024u
#define ARGUS_SLOT_SIZE_FULL	8192u
#define ARGUS_PATH_MAX		256u
#define ARGUS_ARGV_MAX		512u
#define ARGUS_ENV_MAX		1024u
#define ARGUS_BUF_MAX		4096u
#define ARGUS_PARCEL_MAX	4096u
#define ARGUS_SOCKADDR_MAX	128u
#define ARGUS_STACK_MAX		16u
#define ARGUS_COMM_LEN		16u
#define ARGUS_SYSCALL_WORDS	8u
#define ARGUS_SYSCALL_BITS	(ARGUS_SYSCALL_WORDS * 64u)
#define ARGUS_ACTION_WORDS	64u
#define ARGUS_ACTION_BITS	(ARGUS_ACTION_WORDS * 64u)

/* Event categories.  The category is also the high byte of an action ID. */
#define ARGUS_CAT_EXEC		0x01
#define ARGUS_CAT_FILE		0x02
#define ARGUS_CAT_REG		0x03
#define ARGUS_CAT_PROC		0x04
#define ARGUS_CAT_NET		0x05
#define ARGUS_CAT_IPC		0x06
#define ARGUS_CAT_MEM		0x07
#define ARGUS_CAT_KERNEL	0x08
#define ARGUS_CAT_SEC		0x09
#define ARGUS_CAT_BEHAVIOR	0x0A
#define ARGUS_CAT_MOUNT		0x0B
#define ARGUS_CAT_SYSCALL	0x0C

/* Event filter bits. */
#define ARGUS_EVENT_BIT(type)	(1u << ((type) - 1u))

/* Event header flags. */
#define ARGUS_EVF_COMPAT	(1u << 0)
#define ARGUS_EVF_NO_ENTER	(1u << 1)
#define ARGUS_EVF_NO_EXIT	(1u << 2)
#define ARGUS_EVF_TRUNCATED	(1u << 3)
#define ARGUS_EVF_FAULT		(1u << 4)
#define ARGUS_EVF_SAMPLED	(1u << 5)
#define ARGUS_EVF_DEGRADED	(1u << 6)
#define ARGUS_EVF_AGENT		(1u << 7)
/*
 * P1 semantic kprobes share action IDs with syscall-derived events, but use
 * the dedicated semantic payload structures below.  Userspace must use this
 * bit when selecting the payload size.
 */
#define ARGUS_EVF_SEMANTIC	(1u << 8)

/* Capture flags accepted by the control plane. */
#define ARGUS_CAP_PATH		(1u << 0)
#define ARGUS_CAP_ARGV		(1u << 1)
#define ARGUS_CAP_STACK		(1u << 2)
#define ARGUS_CAP_SOCKADDR	(1u << 3)
#define ARGUS_CAP_BUF		(1u << 4)
#define ARGUS_CAP_ENV		(1u << 5)
#define ARGUS_CAP_BINDER	(1u << 6)

#define ARGUS_TAIL_NONE		0u
#define ARGUS_TAIL_TLV		1u

#define ARGUS_TLV_PATH		1u
#define ARGUS_TLV_ARGV		2u
#define ARGUS_TLV_SOCKADDR	3u
#define ARGUS_TLV_STACK		4u
#define ARGUS_TLV_EXE		5u
#define ARGUS_TLV_BUF		6u
#define ARGUS_TLV_ENV		7u
#define ARGUS_TLV_PARCEL	8u
#define ARGUS_TLV_KEYVAL	9u

#define ARGUS_FILE_OP_OPEN	1u
#define ARGUS_FILE_OP_MMAP	2u
#define ARGUS_FILE_OP_BPRM	3u

/* Action IDs follow the 0xCCAA convention used by DESIGN.md section 16. */
#define ARGUS_ACT_EXEC_CREATE			0x0101
#define ARGUS_ACT_EXEC_DESTROY			0x0102
#define ARGUS_ACT_EXEC_IMAGE			0x0103
#define ARGUS_ACT_EXEC_MODULE_LOAD		0x0104
#define ARGUS_ACT_EXEC_MODULE_UNLOAD		0x0105
#define ARGUS_ACT_EXEC_THREAD_CREATE		0x0106
#define ARGUS_ACT_EXEC_THREAD_EXIT		0x0107
#define ARGUS_ACT_EXEC_SCRIPT			0x0108

#define ARGUS_ACT_FILE_TOUCH			0x0201
#define ARGUS_ACT_FILE_OPEN			0x0202
#define ARGUS_ACT_FILE_READ			0x0203
#define ARGUS_ACT_FILE_WRITE			0x0204
#define ARGUS_ACT_FILE_MODIFIED			0x0205
#define ARGUS_ACT_FILE_READDIR			0x0206
#define ARGUS_ACT_FILE_REMOVE			0x0207
#define ARGUS_ACT_FILE_RENAME			0x0208
#define ARGUS_ACT_FILE_TRUNCATE			0x0209
#define ARGUS_ACT_FILE_CHMOD			0x020A
#define ARGUS_ACT_FILE_CHOWN			0x020B
#define ARGUS_ACT_FILE_SETSEC			0x020C
#define ARGUS_ACT_FILE_LINK			0x020D
#define ARGUS_ACT_FILE_SYMLINK			0x020E
#define ARGUS_ACT_FILE_MKDIR			0x020F
#define ARGUS_ACT_FILE_RMDIR			0x0210
#define ARGUS_ACT_FILE_MKNOD			0x0211
#define ARGUS_ACT_FILE_STAT			0x0212
#define ARGUS_ACT_FILE_ACCESS			0x0213
#define ARGUS_ACT_FILE_MMAP			0x0214
#define ARGUS_ACT_FILE_FSYNC			0x0215
#define ARGUS_ACT_FILE_FALLOCATE		0x0216
#define ARGUS_ACT_FILE_COPY_RANGE		0x0217
#define ARGUS_ACT_FILE_UTIMES			0x0218
#define ARGUS_ACT_FILE_FLOCK			0x0219
#define ARGUS_ACT_FILE_FCNTL			0x021A
#define ARGUS_ACT_FILE_IOCTL			0x021B
#define ARGUS_ACT_FILE_CLOSE			0x021C
#define ARGUS_ACT_FILE_DUP			0x021D
#define ARGUS_ACT_FILE_SETXATTR			0x021E
#define ARGUS_ACT_FILE_GETXATTR			0x021F
#define ARGUS_ACT_FILE_LISTXATTR		0x0220
#define ARGUS_ACT_FILE_REMOVEXATTR		0x0221
#define ARGUS_ACT_FILE_OPEN_BY_HANDLE		0x0222
#define ARGUS_ACT_FILE_WATCH			0x0223
#define ARGUS_ACT_FILE_LEASE			0x0224

#define ARGUS_ACT_REG_PROP_SET			0x0301
#define ARGUS_ACT_REG_PROP_DELETE		0x0302
#define ARGUS_ACT_REG_PROP_GET			0x0303
#define ARGUS_ACT_REG_SETTINGS_GLOBAL		0x0304
#define ARGUS_ACT_REG_SETTINGS_SECURE		0x0305
#define ARGUS_ACT_REG_SETTINGS_SYSTEM		0x0306
#define ARGUS_ACT_REG_SETTINGS_DELETE		0x0307
#define ARGUS_ACT_REG_APP_OPS			0x0308
#define ARGUS_ACT_REG_SELINUX_BOOL		0x0309
#define ARGUS_ACT_REG_SELINUX_POLICY		0x030A
#define ARGUS_ACT_REG_PACKAGE_INSTALL		0x030B
#define ARGUS_ACT_REG_PACKAGE_UNINSTALL		0x030C
#define ARGUS_ACT_REG_PACKAGE_UPDATE		0x030D
#define ARGUS_ACT_REG_SHARED_PREFS		0x030E
#define ARGUS_ACT_REG_DATABASE			0x030F
#define ARGUS_ACT_REG_SYSTEM_CONFIG		0x0310
#define ARGUS_ACT_REG_DEVICE_CONFIG		0x0311
#define ARGUS_ACT_REG_PROP_WAIT			0x0312

#define ARGUS_ACT_PROC_SETUID			0x0401
#define ARGUS_ACT_PROC_SETGID			0x0402
#define ARGUS_ACT_PROC_SETRESUID		0x0403
#define ARGUS_ACT_PROC_SETRESGID		0x0404
#define ARGUS_ACT_PROC_SETFSUID			0x0405
#define ARGUS_ACT_PROC_SETFSGID			0x0406
#define ARGUS_ACT_PROC_CAPSET			0x0407
#define ARGUS_ACT_PROC_PRCTL			0x0408
#define ARGUS_ACT_PROC_SECCOMP			0x0409
#define ARGUS_ACT_PROC_PERSONALITY		0x040A
#define ARGUS_ACT_PROC_PTRACE			0x040B
#define ARGUS_ACT_PROC_VM_READ			0x040C
#define ARGUS_ACT_PROC_VM_WRITE			0x040D
#define ARGUS_ACT_PROC_PIDFD_OPEN		0x040E
#define ARGUS_ACT_PROC_PIDFD_GETFD		0x040F
#define ARGUS_ACT_PROC_KILL			0x0410
#define ARGUS_ACT_PROC_WAIT			0x0411
#define ARGUS_ACT_PROC_SETPRIORITY		0x0412
#define ARGUS_ACT_PROC_SCHED			0x0413
#define ARGUS_ACT_PROC_UNSHARE			0x0414
#define ARGUS_ACT_PROC_SETNS			0x0415
#define ARGUS_ACT_PROC_KCMP			0x0416
#define ARGUS_ACT_PROC_PROC_MEM_OPEN		0x0417
#define ARGUS_ACT_PROC_CRED_COMMIT		0x0418
#define ARGUS_ACT_PROC_NAMESPACE_CHANGE		0x0419
#define ARGUS_ACT_PROC_COREDUMP			0x041A

#define ARGUS_ACT_NET_SOCKET			0x0501
#define ARGUS_ACT_NET_BIND			0x0502
#define ARGUS_ACT_NET_LISTEN			0x0503
#define ARGUS_ACT_NET_CONNECT			0x0504
#define ARGUS_ACT_NET_ACCEPT			0x0505
#define ARGUS_ACT_NET_SENDTO			0x0506
#define ARGUS_ACT_NET_RECVFROM			0x0507
#define ARGUS_ACT_NET_SENDMSG			0x0508
#define ARGUS_ACT_NET_RECVMSG			0x0509
#define ARGUS_ACT_NET_SHUTDOWN			0x050A
#define ARGUS_ACT_NET_CLOSE			0x050B
#define ARGUS_ACT_NET_SETSOCKOPT		0x050C
#define ARGUS_ACT_NET_GETSOCKOPT		0x050D
#define ARGUS_ACT_NET_GETPEERNAME		0x050E
#define ARGUS_ACT_NET_GETSOCKNAME		0x050F
#define ARGUS_ACT_NET_NETLINK_SEND		0x0510
#define ARGUS_ACT_NET_NETLINK_RECV		0x0511
#define ARGUS_ACT_NET_DNS_QUERY			0x0512
#define ARGUS_ACT_NET_RAW_PACKET		0x0513
#define ARGUS_ACT_NET_VSOCK			0x0514

#define ARGUS_ACT_IPC_BINDER_TX			0x0601
#define ARGUS_ACT_IPC_BINDER_REPLY		0x0602
#define ARGUS_ACT_IPC_BINDER_NODE		0x0603
#define ARGUS_ACT_IPC_PIPE			0x0604
#define ARGUS_ACT_IPC_FIFO			0x0605
#define ARGUS_ACT_IPC_UNIX_STREAM		0x0606
#define ARGUS_ACT_IPC_UNIX_DGRAM		0x0607
#define ARGUS_ACT_IPC_MEMFD			0x0608
#define ARGUS_ACT_IPC_ASHMEM			0x0609
#define ARGUS_ACT_IPC_SHM			0x060A
#define ARGUS_ACT_IPC_SIGNAL			0x060B
#define ARGUS_ACT_IPC_EVENTFD			0x060C
#define ARGUS_ACT_IPC_TIMERFD			0x060D
#define ARGUS_ACT_IPC_SIGNALFD			0x060E

#define ARGUS_ACT_MEM_MMAP			0x0701
#define ARGUS_ACT_MEM_MUNMAP			0x0702
#define ARGUS_ACT_MEM_MPROTECT			0x0703
#define ARGUS_ACT_MEM_MREMAP			0x0704
#define ARGUS_ACT_MEM_BRK			0x0705
#define ARGUS_ACT_MEM_MADVISE			0x0706
#define ARGUS_ACT_MEM_MEMFD_CREATE		0x0707
#define ARGUS_ACT_MEM_USERFAULTFD		0x0708
#define ARGUS_ACT_MEM_REMAP_FILE_PAGES		0x0709
#define ARGUS_ACT_MEM_MLOCK			0x070A

#define ARGUS_ACT_KERNEL_MODULE_LOAD		0x0801
#define ARGUS_ACT_KERNEL_MODULE_UNLOAD		0x0802
#define ARGUS_ACT_KERNEL_KPROBE_REG		0x0803
#define ARGUS_ACT_KERNEL_KPROBE_UNREG		0x0804
#define ARGUS_ACT_KERNEL_TEXT_PATCH		0x0805
#define ARGUS_ACT_KERNEL_KALLSYMS_LOOKUP	0x0806
#define ARGUS_ACT_KERNEL_SET_MEMORY		0x0807
#define ARGUS_ACT_KERNEL_DEBUGFS_ACCESS		0x0808
#define ARGUS_ACT_KERNEL_TRACEFS_ACCESS		0x0809
#define ARGUS_ACT_KERNEL_UEVENT			0x080A
#define ARGUS_ACT_KERNEL_SYSCALL_TABLE_PATCH	0x080B
#define ARGUS_ACT_KERNEL_LSM_HOOK_PATCH		0x080C

#define ARGUS_ACT_SEC_SELINUX_DENIAL		0x0901
#define ARGUS_ACT_SEC_SELINUX_ENFORCE		0x0902
#define ARGUS_ACT_SEC_SELINUX_LOAD		0x0903
#define ARGUS_ACT_SEC_CAPSET			0x0904
#define ARGUS_ACT_SEC_KEYCTL			0x0905
#define ARGUS_ACT_SEC_SECCOMP			0x0906
#define ARGUS_ACT_SEC_NAMESPACE			0x0907
#define ARGUS_ACT_SEC_LSM_HOOK			0x0908
#define ARGUS_ACT_SEC_CRED_COMMIT		0x0909
#define ARGUS_ACT_SEC_PTRACE_ACCESS		0x090A

#define ARGUS_ACT_BEH_ROOT_PROBE		0x0A01
#define ARGUS_ACT_BEH_MOUNT_PROBE		0x0A02
#define ARGUS_ACT_BEH_INJECTION_PROBE		0x0A03
#define ARGUS_ACT_BEH_ANTI_DEBUG		0x0A04
#define ARGUS_ACT_BEH_ENV_PROBE			0x0A05
#define ARGUS_ACT_BEH_PACKAGE_ENUM		0x0A06
#define ARGUS_ACT_BEH_PROPERTY_PROBE		0x0A07
#define ARGUS_ACT_BEH_EMULATOR_PROBE		0x0A08
#define ARGUS_ACT_BEH_NETWORK_PROBE		0x0A09
#define ARGUS_ACT_BEH_SHELL_SPAWN		0x0A0A
#define ARGUS_ACT_BEH_DEX_MEMORY		0x0A0B
#define ARGUS_ACT_BEH_RULE_MATCH		0x0A0C

#define ARGUS_ACT_MOUNT_MOUNT			0x0B01
#define ARGUS_ACT_MOUNT_UMOUNT			0x0B02
#define ARGUS_ACT_MOUNT_MOVE			0x0B03
#define ARGUS_ACT_MOUNT_FSMOUNT			0x0B04
#define ARGUS_ACT_MOUNT_OPEN_TREE		0x0B05
#define ARGUS_ACT_MOUNT_SETATTR			0x0B06
#define ARGUS_ACT_MOUNT_NAMESPACE_CREATE	0x0B07
#define ARGUS_ACT_MOUNT_NAMESPACE_SET		0x0B08

#define ARGUS_ACT_SYSCALL_RAW			0x0C01

#define ARGUS_ACTION_INDEX(action)	((__u32)(action) & 0xfffu)
#define ARGUS_ACTION_WORD(action)	(ARGUS_ACTION_INDEX(action) / 64u)
#define ARGUS_ACTION_MASK(action)	(1ull << (ARGUS_ACTION_INDEX(action) % 64u))

struct argus_hdr {
	__u32 magic;
	__u16 abi_version;
	__u16 hdr_len;
	__u16 type;
	__u16 action;
	__u32 flags;
	__u64 seq;
	__u64 ts_ns;
	__u32 cpu;
	__u32 pid;
	__u32 tgid;
	__u32 ppid;
	__u32 uid;
	__u32 gid;
	__u32 mnt_ns_inode;
	__u32 syscall_nr;
	__s32 ret;
	__u32 syscall_seq;
	__u32 tail_len;
	__u16 tail_kind;
	__u16 tail_flags;
	char comm[ARGUS_COMM_LEN];
};

struct argus_tlv {
	__u16 type;
	__u16 len;
	/* __u8 data[]; */
};

struct argus_proc_info {
	__u32 old_pid;
	__u32 pad;
};

struct argus_action_info {
	__u64 arg0;
	__u64 arg1;
	__u64 arg2;
	__u64 arg3;
	__u32 aux0;
	__u32 aux1;
	__u32 aux2;
	__u32 pad;
};

struct argus_syscall_info {
	__u64 args[6];
	__u32 state_flags;
	__u32 pad;
};

struct argus_file_info {
	__u64 dev;
	__u64 ino;
	__u64 mnt_id;
	__u32 op;
	__u32 flags;
	__u32 mode;
	__u32 pad;
};

struct argus_mmap_info {
	__u64 dev;
	__u64 ino;
	__u64 len;
	__u64 offset;
	__u32 prot;
	__u32 flags;
	__s32 fd;
	__u32 pad;
};

struct argus_ptrace_info {
	__u32 target_pid;
	__u32 target_tgid;
	__u32 request;
	__u32 pad;
	__u64 addr;
	__u64 data;
};

struct argus_kill_info {
	__u32 target_pid;
	__u32 target_tgid;
	__s32 sig;
	__u32 pad;
};

struct argus_socket_info {
	__u32 family;
	__u32 type;
	__u32 protocol;
	__u32 addr_len;
};

struct argus_binder_info {
	__u32 debug_id;
	__u32 code;
	__u32 flags;
	__u32 target_handle;
	__u32 to_proc;
	__u32 to_thread;
	__u32 reply;
	__u32 pad;
};

struct argus_mount_info {
	__u32 op;
	__u32 flags;
	__u32 aux;
	__u32 pad;
	__u64 mnt_ns_ptr;
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct argus_hdr) == ARGUS_HDR_LEN,
	       "argus_hdr must stay 96 bytes");
_Static_assert(sizeof(struct argus_proc_info) == 8,
	       "argus_proc_info size changed");
_Static_assert(sizeof(struct argus_action_info) == 48,
	       "argus_action_info size changed");
_Static_assert(sizeof(struct argus_syscall_info) == 56,
	       "argus_syscall_info size changed");
_Static_assert(sizeof(struct argus_file_info) == 40,
	       "argus_file_info size changed");
_Static_assert(sizeof(struct argus_mmap_info) == 48,
	       "argus_mmap_info size changed");
_Static_assert(sizeof(struct argus_ptrace_info) == 32,
	       "argus_ptrace_info size changed");
_Static_assert(sizeof(struct argus_kill_info) == 16,
	       "argus_kill_info size changed");
_Static_assert(sizeof(struct argus_socket_info) == 16,
	       "argus_socket_info size changed");
_Static_assert(sizeof(struct argus_binder_info) == 32,
	       "argus_binder_info size changed");
_Static_assert(sizeof(struct argus_mount_info) == 24,
	       "argus_mount_info size changed");
#endif

#endif /* _UAPI_ARGUSDROID_H */
