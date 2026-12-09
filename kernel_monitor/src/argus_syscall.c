/* SPDX-License-Identifier: GPL-2.0-only */
#include <linux/compat.h>
#include <linux/fcntl.h>
#include <linux/hash.h>
#include <linux/ktime.h>
#include <linux/mman.h>
#include <linux/socket.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/tracepoint.h>
#include <linux/uio.h>

#include <asm/syscall.h>
#include <asm/unistd.h>

#include "argus_internal.h"

struct argus_task_state {
	struct hlist_node node;
	struct task_struct *task;
	unsigned long args[6];
	u64 enter_ns;
	u32 nr;
	u32 syscall_seq;
	bool compat;
	u8 *content;
	u32 content_len;
	u32 content_flags;
	bool content_expected;
	bool content_write;
};

static struct hlist_head *argus_state_table;
static spinlock_t *argus_state_locks;
static struct kmem_cache *argus_state_cache;
static struct tracepoint *argus_enter_tp;
static struct tracepoint *argus_exit_tp;

static void argus_state_free(struct argus_task_state *state)
{
	if (!state)
		return;
	kfree(state->content);
	kmem_cache_free(argus_state_cache, state);
}

static u32 argus_content_limit(void)
{
	u32 overhead = ARGUS_HDR_LEN + sizeof(struct argus_syscall_info) + 512;

	if (argus_slot_size <= overhead)
		return 0;
	return min_t(u32, ARGUS_BUF_MAX, argus_slot_size - overhead);
}

static u32 argus_state_bucket(struct task_struct *task)
{
	return hash_ptr(task, ARGUS_STATE_BUCKET_BITS) &
	       (ARGUS_STATE_BUCKETS - 1);
}

static bool argus_compat_current(void)
{
#ifdef CONFIG_COMPAT
	return in_compat_syscall();
#else
	return false;
#endif
}

int argus_syscall_state_init(void)
{
	u32 i;

	if (argus_state_cache)
		return 0;

	argus_state_cache = kmem_cache_create("argus_task_state",
					      sizeof(struct argus_task_state),
					      0, SLAB_HWCACHE_ALIGN, NULL);
	if (!argus_state_cache)
		return -ENOMEM;

	argus_state_table = kcalloc(ARGUS_STATE_BUCKETS,
				    sizeof(*argus_state_table), GFP_KERNEL);
	argus_state_locks = kcalloc(ARGUS_STATE_BUCKETS,
				    sizeof(*argus_state_locks), GFP_KERNEL);
	if (!argus_state_table || !argus_state_locks)
		goto err;

	for (i = 0; i < ARGUS_STATE_BUCKETS; i++)
		spin_lock_init(&argus_state_locks[i]);
	return 0;

err:
	kfree(argus_state_table);
	kfree(argus_state_locks);
	argus_state_table = NULL;
	argus_state_locks = NULL;
	kmem_cache_destroy(argus_state_cache);
	argus_state_cache = NULL;
	return -ENOMEM;
}

void argus_syscall_state_clear(void)
{
	u32 i;

	if (!argus_state_table || !argus_state_cache)
		return;

	for (i = 0; i < ARGUS_STATE_BUCKETS; i++) {
		struct argus_task_state *state;
		struct hlist_node *tmp;
		unsigned long flags;

		spin_lock_irqsave(&argus_state_locks[i], flags);
		hlist_for_each_entry_safe(state, tmp, &argus_state_table[i],
					  node) {
			hlist_del(&state->node);
			argus_state_free(state);
		}
		spin_unlock_irqrestore(&argus_state_locks[i], flags);
	}
}

void argus_syscall_state_exit(void)
{
	argus_syscall_state_clear();
	kfree(argus_state_table);
	kfree(argus_state_locks);
	argus_state_table = NULL;
	argus_state_locks = NULL;
	kmem_cache_destroy(argus_state_cache);
	argus_state_cache = NULL;
}

void argus_state_remove_task(struct task_struct *task)
{
	struct argus_task_state *state;
	struct hlist_node *tmp;
	unsigned long flags;
	u32 bucket;

	if (!argus_state_table || !argus_state_cache)
		return;

	bucket = argus_state_bucket(task);
	spin_lock_irqsave(&argus_state_locks[bucket], flags);
	hlist_for_each_entry_safe(state, tmp, &argus_state_table[bucket],
				  node) {
		if (state->task != task)
			continue;
		hlist_del(&state->node);
		argus_state_free(state);
	}
	spin_unlock_irqrestore(&argus_state_locks[bucket], flags);
}

static struct argus_task_state *argus_state_take(struct task_struct *task)
{
	struct argus_task_state *state;
	unsigned long flags;
	u32 bucket;

	if (!argus_state_table || !argus_state_cache)
		return NULL;

	bucket = argus_state_bucket(task);
	spin_lock_irqsave(&argus_state_locks[bucket], flags);
	hlist_for_each_entry(state, &argus_state_table[bucket], node) {
		if (state->task != task)
			continue;
		hlist_del(&state->node);
		spin_unlock_irqrestore(&argus_state_locks[bucket], flags);
		return state;
	}
	spin_unlock_irqrestore(&argus_state_locks[bucket], flags);
	return NULL;
}

static int argus_state_insert(struct task_struct *task,
			      const unsigned long args[6], long nr, bool compat,
			      u32 syscall_seq,
			      struct argus_task_state **inserted)
{
	struct argus_task_state *state;
	unsigned long flags;
	u32 bucket;

	state = kmem_cache_alloc(argus_state_cache, GFP_ATOMIC);
	if (!state)
		return -ENOMEM;

	state->task = task;
	memcpy(state->args, args, sizeof(state->args));
	state->enter_ns = ktime_get_ns();
	state->nr = nr;
	state->syscall_seq = syscall_seq;
	state->compat = compat;
	state->content = NULL;
	state->content_len = 0;
	state->content_flags = 0;
	state->content_expected = false;
	state->content_write = false;

	bucket = argus_state_bucket(task);
	spin_lock_irqsave(&argus_state_locks[bucket], flags);
	hlist_add_head(&state->node, &argus_state_table[bucket]);
	spin_unlock_irqrestore(&argus_state_locks[bucket], flags);
	*inserted = state;
	return 0;
}

static bool argus_add_path_arg(const unsigned long args[6], unsigned int idx,
			       struct argus_tlv_cursor *tlv, u32 *flags,
			       char *first_path, bool *first_set,
			       bool *allowed)
{
	char path[ARGUS_PATH_MAX];
	int len;

	len = argus_copy_user_path((const void __user *)args[idx], path,
				   sizeof(path), flags);
	if (len <= 0)
		return false;
	argus_tlv_add_string(tlv, ARGUS_TLV_PATH, path);
	if (!*first_set) {
		strscpy(first_path, path, ARGUS_PATH_MAX);
		*first_set = true;
	}
	if (argus_path_allowed(path))
		*allowed = true;
	return true;
}

static void argus_capture_paths(long nr, const unsigned long args[6],
				struct argus_tlv_cursor *tlv, u32 *flags,
				char *first_path, bool *has_path,
				bool *path_allowed)
{
	bool first_set = false;

	*path_allowed = !argus_cfg.path_count;
	*has_path = true;

	switch (nr) {
#ifdef __NR_openat
	case __NR_openat:
#endif
#ifdef __NR_openat2
	case __NR_openat2:
#endif
#ifdef __NR_newfstatat
	case __NR_newfstatat:
#endif
#ifdef __NR_statx
	case __NR_statx:
#endif
#ifdef __NR_faccessat
	case __NR_faccessat:
#endif
#ifdef __NR_faccessat2
	case __NR_faccessat2:
#endif
#ifdef __NR_readlinkat
	case __NR_readlinkat:
#endif
#ifdef __NR_unlinkat
	case __NR_unlinkat:
#endif
#ifdef __NR_mkdirat
	case __NR_mkdirat:
#endif
#ifdef __NR_mknodat
	case __NR_mknodat:
#endif
#ifdef __NR_fchmodat
	case __NR_fchmodat:
#endif
#ifdef __NR_fchownat
	case __NR_fchownat:
#endif
#ifdef __NR_inotify_add_watch
	case __NR_inotify_add_watch:
#endif
#ifdef __NR_utimensat
	case __NR_utimensat:
#endif
		argus_add_path_arg(args, 1, tlv, flags, first_path,
				   &first_set, path_allowed);
		break;

#ifdef __NR_open
	case __NR_open:
#endif
#ifdef __NR_creat
	case __NR_creat:
#endif
#ifdef __NR_unlink
	case __NR_unlink:
#endif
#ifdef __NR_rmdir
	case __NR_rmdir:
#endif
#ifdef __NR_truncate
	case __NR_truncate:
#endif
#ifdef __NR_chmod
	case __NR_chmod:
#endif
#ifdef __NR_chown
	case __NR_chown:
#endif
#ifdef __NR_lchown
	case __NR_lchown:
#endif
#ifdef __NR_mkdir
	case __NR_mkdir:
#endif
#ifdef __NR_mknod
	case __NR_mknod:
#endif
#ifdef __NR_access
	case __NR_access:
#endif
#ifdef __NR_statfs
	case __NR_statfs:
#endif
#ifdef __NR_utimes
	case __NR_utimes:
#endif
#ifdef __NR_setxattr
	case __NR_setxattr:
#endif
#ifdef __NR_lsetxattr
	case __NR_lsetxattr:
#endif
#ifdef __NR_getxattr
	case __NR_getxattr:
#endif
#ifdef __NR_lgetxattr
	case __NR_lgetxattr:
#endif
#ifdef __NR_listxattr
	case __NR_listxattr:
#endif
#ifdef __NR_llistxattr
	case __NR_llistxattr:
#endif
#ifdef __NR_removexattr
	case __NR_removexattr:
#endif
#ifdef __NR_lremovexattr
	case __NR_lremovexattr:
#endif
		argus_add_path_arg(args, 0, tlv, flags, first_path,
				   &first_set, path_allowed);
		break;

#ifdef __NR_rename
	case __NR_rename:
		argus_add_path_arg(args, 0, tlv, flags, first_path,
				   &first_set, path_allowed);
		argus_add_path_arg(args, 1, tlv, flags, first_path,
				   &first_set, path_allowed);
		break;
#endif
#ifdef __NR_renameat
	case __NR_renameat:
#endif
#ifdef __NR_renameat2
	case __NR_renameat2:
#endif
		argus_add_path_arg(args, 1, tlv, flags, first_path,
				   &first_set, path_allowed);
		argus_add_path_arg(args, 3, tlv, flags, first_path,
				   &first_set, path_allowed);
		break;

#ifdef __NR_link
	case __NR_link:
		argus_add_path_arg(args, 0, tlv, flags, first_path,
				   &first_set, path_allowed);
		argus_add_path_arg(args, 1, tlv, flags, first_path,
				   &first_set, path_allowed);
		break;
#endif
#ifdef __NR_symlink
	case __NR_symlink:
		argus_add_path_arg(args, 1, tlv, flags, first_path,
				   &first_set, path_allowed);
		break;
#endif
#ifdef __NR_linkat
	case __NR_linkat:
		argus_add_path_arg(args, 1, tlv, flags, first_path,
				   &first_set, path_allowed);
		argus_add_path_arg(args, 3, tlv, flags, first_path,
				   &first_set, path_allowed);
		break;
#endif
#ifdef __NR_symlinkat
	case __NR_symlinkat:
		argus_add_path_arg(args, 2, tlv, flags, first_path,
				   &first_set, path_allowed);
		break;
#endif
	default:
		*has_path = false;
		break;
	}
}

static bool argus_proc_mem_path(const char *path)
{
	size_t len;

	if (!path || strncmp(path, "/proc/", 6))
		return false;
	len = strlen(path);
	return len >= 4 && !strcmp(path + len - 4, "/mem");
}

static u16 argus_classify_syscall(long nr, const unsigned long args[6],
				  bool compat)
{
	if (compat)
		return ARGUS_ACT_SYSCALL_RAW;

	switch (nr) {
#ifdef __NR_openat
	case __NR_openat:
		return (args[2] & O_CREAT) ? ARGUS_ACT_FILE_TOUCH :
						     ARGUS_ACT_FILE_OPEN;
#endif
#ifdef __NR_openat2
	case __NR_openat2:
		return ARGUS_ACT_FILE_OPEN;
#endif
#ifdef __NR_open
	case __NR_open:
		return (args[1] & O_CREAT) ? ARGUS_ACT_FILE_TOUCH :
						     ARGUS_ACT_FILE_OPEN;
#endif
#ifdef __NR_creat
	case __NR_creat:
		return ARGUS_ACT_FILE_TOUCH;
#endif
#ifdef __NR_read
	case __NR_read:
#endif
#ifdef __NR_pread64
	case __NR_pread64:
#endif
#ifdef __NR_readv
	case __NR_readv:
#endif
#ifdef __NR_preadv
	case __NR_preadv:
#endif
#ifdef __NR_preadv2
	case __NR_preadv2:
#endif
		return ARGUS_ACT_FILE_READ;

#ifdef __NR_write
	case __NR_write:
#endif
#ifdef __NR_pwrite64
	case __NR_pwrite64:
#endif
#ifdef __NR_writev
	case __NR_writev:
#endif
#ifdef __NR_pwritev
	case __NR_pwritev:
#endif
#ifdef __NR_pwritev2
	case __NR_pwritev2:
#endif
		return ARGUS_ACT_FILE_WRITE;

#ifdef __NR_getdents64
	case __NR_getdents64:
		return ARGUS_ACT_FILE_READDIR;
#endif
#ifdef __NR_unlink
	case __NR_unlink:
#endif
#ifdef __NR_unlinkat
	case __NR_unlinkat:
#endif
		return ARGUS_ACT_FILE_REMOVE;

#ifdef __NR_rmdir
	case __NR_rmdir:
		return ARGUS_ACT_FILE_RMDIR;
#endif
#ifdef __NR_rename
	case __NR_rename:
#endif
#ifdef __NR_renameat
	case __NR_renameat:
#endif
#ifdef __NR_renameat2
	case __NR_renameat2:
#endif
		return ARGUS_ACT_FILE_RENAME;

#ifdef __NR_truncate
	case __NR_truncate:
#endif
#ifdef __NR_ftruncate
	case __NR_ftruncate:
#endif
		return ARGUS_ACT_FILE_TRUNCATE;

#ifdef __NR_newfstatat
	case __NR_newfstatat:
#endif
#ifdef __NR_statx
	case __NR_statx:
#endif
#ifdef __NR_fstat
	case __NR_fstat:
#endif
		return ARGUS_ACT_FILE_STAT;

#ifdef __NR_faccessat
	case __NR_faccessat:
#endif
#ifdef __NR_faccessat2
	case __NR_faccessat2:
#endif
#ifdef __NR_access
	case __NR_access:
#endif
		return ARGUS_ACT_FILE_ACCESS;

#ifdef __NR_mmap
	case __NR_mmap:
		return (args[3] & MAP_ANONYMOUS) ? ARGUS_ACT_MEM_MMAP :
						   ARGUS_ACT_FILE_MMAP;
#endif
#ifdef __NR_mprotect
	case __NR_mprotect:
		return ARGUS_ACT_MEM_MPROTECT;
#endif
#ifdef __NR_munmap
	case __NR_munmap:
		return ARGUS_ACT_MEM_MUNMAP;
#endif
#ifdef __NR_mremap
	case __NR_mremap:
		return ARGUS_ACT_MEM_MREMAP;
#endif
#ifdef __NR_brk
	case __NR_brk:
		return ARGUS_ACT_MEM_BRK;
#endif
#ifdef __NR_madvise
	case __NR_madvise:
		return ARGUS_ACT_MEM_MADVISE;
#endif
#ifdef __NR_memfd_create
	case __NR_memfd_create:
		return ARGUS_ACT_MEM_MEMFD_CREATE;
#endif
#ifdef __NR_userfaultfd
	case __NR_userfaultfd:
		return ARGUS_ACT_MEM_USERFAULTFD;
#endif
#ifdef __NR_mlock
	case __NR_mlock:
#endif
#ifdef __NR_mlock2
	case __NR_mlock2:
#endif
#ifdef __NR_munlock
	case __NR_munlock:
#endif
		return ARGUS_ACT_MEM_MLOCK;

#ifdef __NR_close
	case __NR_close:
		return ARGUS_ACT_FILE_CLOSE;
#endif
#ifdef __NR_dup
	case __NR_dup:
#endif
#ifdef __NR_dup2
	case __NR_dup2:
#endif
#ifdef __NR_dup3
	case __NR_dup3:
#endif
		return ARGUS_ACT_FILE_DUP;

#ifdef __NR_fsync
	case __NR_fsync:
#endif
#ifdef __NR_fdatasync
	case __NR_fdatasync:
#endif
#ifdef __NR_sync_file_range
	case __NR_sync_file_range:
#endif
		return ARGUS_ACT_FILE_FSYNC;

#ifdef __NR_fallocate
	case __NR_fallocate:
		return ARGUS_ACT_FILE_FALLOCATE;
#endif
#ifdef __NR_copy_file_range
	case __NR_copy_file_range:
#endif
#ifdef __NR_sendfile
	case __NR_sendfile:
#endif
#ifdef __NR_splice
	case __NR_splice:
#endif
		return ARGUS_ACT_FILE_COPY_RANGE;

#ifdef __NR_utimensat
	case __NR_utimensat:
#endif
#ifdef __NR_utimes
	case __NR_utimes:
#endif
		return ARGUS_ACT_FILE_UTIMES;

#ifdef __NR_flock
	case __NR_flock:
		return ARGUS_ACT_FILE_FLOCK;
#endif
#ifdef __NR_fcntl
	case __NR_fcntl:
		return ARGUS_ACT_FILE_FCNTL;
#endif
#ifdef __NR_ioctl
	case __NR_ioctl:
		return ARGUS_ACT_FILE_IOCTL;
#endif

#ifdef __NR_chmod
	case __NR_chmod:
#endif
#ifdef __NR_fchmod
	case __NR_fchmod:
#endif
#ifdef __NR_fchmodat
	case __NR_fchmodat:
#endif
		return ARGUS_ACT_FILE_CHMOD;

#ifdef __NR_chown
	case __NR_chown:
#endif
#ifdef __NR_lchown
	case __NR_lchown:
#endif
#ifdef __NR_fchown
	case __NR_fchown:
#endif
#ifdef __NR_fchownat
	case __NR_fchownat:
#endif
		return ARGUS_ACT_FILE_CHOWN;

#ifdef __NR_link
	case __NR_link:
#endif
#ifdef __NR_linkat
	case __NR_linkat:
#endif
		return ARGUS_ACT_FILE_LINK;

#ifdef __NR_symlink
	case __NR_symlink:
#endif
#ifdef __NR_symlinkat
	case __NR_symlinkat:
#endif
		return ARGUS_ACT_FILE_SYMLINK;

#ifdef __NR_mkdir
	case __NR_mkdir:
#endif
#ifdef __NR_mkdirat
	case __NR_mkdirat:
#endif
		return ARGUS_ACT_FILE_MKDIR;

#ifdef __NR_mknod
	case __NR_mknod:
#endif
#ifdef __NR_mknodat
	case __NR_mknodat:
#endif
		return ARGUS_ACT_FILE_MKNOD;

#ifdef __NR_setxattr
	case __NR_setxattr:
#endif
#ifdef __NR_lsetxattr
	case __NR_lsetxattr:
#endif
#ifdef __NR_fsetxattr
	case __NR_fsetxattr:
#endif
		return ARGUS_ACT_FILE_SETXATTR;

#ifdef __NR_getxattr
	case __NR_getxattr:
#endif
#ifdef __NR_lgetxattr
	case __NR_lgetxattr:
#endif
#ifdef __NR_fgetxattr
	case __NR_fgetxattr:
#endif
		return ARGUS_ACT_FILE_GETXATTR;

#ifdef __NR_listxattr
	case __NR_listxattr:
#endif
#ifdef __NR_llistxattr
	case __NR_llistxattr:
#endif
#ifdef __NR_flistxattr
	case __NR_flistxattr:
#endif
		return ARGUS_ACT_FILE_LISTXATTR;

#ifdef __NR_removexattr
	case __NR_removexattr:
#endif
#ifdef __NR_lremovexattr
	case __NR_lremovexattr:
#endif
#ifdef __NR_fremovexattr
	case __NR_fremovexattr:
#endif
		return ARGUS_ACT_FILE_REMOVEXATTR;

#ifdef __NR_open_by_handle_at
	case __NR_open_by_handle_at:
		return ARGUS_ACT_FILE_OPEN_BY_HANDLE;
#endif
#ifdef __NR_inotify_add_watch
	case __NR_inotify_add_watch:
		return ARGUS_ACT_FILE_WATCH;
#endif

#ifdef __NR_setuid
	case __NR_setuid:
#endif
#ifdef __NR_seteuid
	case __NR_seteuid:
#endif
		return ARGUS_ACT_PROC_SETUID;

#ifdef __NR_setgid
	case __NR_setgid:
#endif
#ifdef __NR_setegid
	case __NR_setegid:
#endif
		return ARGUS_ACT_PROC_SETGID;

#ifdef __NR_setresuid
	case __NR_setresuid:
#endif
#ifdef __NR_setreuid
	case __NR_setreuid:
#endif
		return ARGUS_ACT_PROC_SETRESUID;

#ifdef __NR_setresgid
	case __NR_setresgid:
#endif
#ifdef __NR_setregid
	case __NR_setregid:
#endif
		return ARGUS_ACT_PROC_SETRESGID;

#ifdef __NR_setfsuid
	case __NR_setfsuid:
		return ARGUS_ACT_PROC_SETFSUID;
#endif
#ifdef __NR_setfsgid
	case __NR_setfsgid:
		return ARGUS_ACT_PROC_SETFSGID;
#endif
#ifdef __NR_capset
	case __NR_capset:
		return ARGUS_ACT_PROC_CAPSET;
#endif
#ifdef __NR_prctl
	case __NR_prctl:
		return ARGUS_ACT_PROC_PRCTL;
#endif
#ifdef __NR_seccomp
	case __NR_seccomp:
		return ARGUS_ACT_PROC_SECCOMP;
#endif
#ifdef __NR_personality
	case __NR_personality:
		return ARGUS_ACT_PROC_PERSONALITY;
#endif
#ifdef __NR_ptrace
	case __NR_ptrace:
		return ARGUS_ACT_PROC_PTRACE;
#endif
#ifdef __NR_process_vm_readv
	case __NR_process_vm_readv:
		return ARGUS_ACT_PROC_VM_READ;
#endif
#ifdef __NR_process_vm_writev
	case __NR_process_vm_writev:
		return ARGUS_ACT_PROC_VM_WRITE;
#endif
#ifdef __NR_pidfd_open
	case __NR_pidfd_open:
		return ARGUS_ACT_PROC_PIDFD_OPEN;
#endif
#ifdef __NR_pidfd_getfd
	case __NR_pidfd_getfd:
		return ARGUS_ACT_PROC_PIDFD_GETFD;
#endif
#ifdef __NR_kill
	case __NR_kill:
#endif
#ifdef __NR_tkill
	case __NR_tkill:
#endif
#ifdef __NR_tgkill
	case __NR_tgkill:
#endif
		return ARGUS_ACT_PROC_KILL;

#ifdef __NR_wait4
	case __NR_wait4:
#endif
#ifdef __NR_waitid
	case __NR_waitid:
#endif
		return ARGUS_ACT_PROC_WAIT;

#ifdef __NR_setpriority
	case __NR_setpriority:
#endif
#ifdef __NR_nice
	case __NR_nice:
#endif
		return ARGUS_ACT_PROC_SETPRIORITY;

#ifdef __NR_sched_setscheduler
	case __NR_sched_setscheduler:
#endif
#ifdef __NR_sched_setaffinity
	case __NR_sched_setaffinity:
#endif
		return ARGUS_ACT_PROC_SCHED;

#ifdef __NR_unshare
	case __NR_unshare:
		return ARGUS_ACT_PROC_UNSHARE;
#endif
#ifdef __NR_setns
	case __NR_setns:
		return ARGUS_ACT_PROC_SETNS;
#endif
#ifdef __NR_kcmp
	case __NR_kcmp:
		return ARGUS_ACT_PROC_KCMP;
#endif

#ifdef __NR_socket
	case __NR_socket:
#endif
#ifdef __NR_socketpair
	case __NR_socketpair:
#endif
		return ARGUS_ACT_NET_SOCKET;

#ifdef __NR_bind
	case __NR_bind:
		return ARGUS_ACT_NET_BIND;
#endif
#ifdef __NR_listen
	case __NR_listen:
		return ARGUS_ACT_NET_LISTEN;
#endif
#ifdef __NR_connect
	case __NR_connect:
		return ARGUS_ACT_NET_CONNECT;
#endif
#ifdef __NR_accept
	case __NR_accept:
#endif
#ifdef __NR_accept4
	case __NR_accept4:
#endif
		return ARGUS_ACT_NET_ACCEPT;

#ifdef __NR_sendto
	case __NR_sendto:
		return ARGUS_ACT_NET_SENDTO;
#endif
#ifdef __NR_recvfrom
	case __NR_recvfrom:
		return ARGUS_ACT_NET_RECVFROM;
#endif
#ifdef __NR_sendmsg
	case __NR_sendmsg:
		return ARGUS_ACT_NET_SENDMSG;
#endif
#ifdef __NR_recvmsg
	case __NR_recvmsg:
		return ARGUS_ACT_NET_RECVMSG;
#endif
#ifdef __NR_shutdown
	case __NR_shutdown:
		return ARGUS_ACT_NET_SHUTDOWN;
#endif
#ifdef __NR_setsockopt
	case __NR_setsockopt:
		return ARGUS_ACT_NET_SETSOCKOPT;
#endif
#ifdef __NR_getsockopt
	case __NR_getsockopt:
		return ARGUS_ACT_NET_GETSOCKOPT;
#endif
#ifdef __NR_getpeername
	case __NR_getpeername:
		return ARGUS_ACT_NET_GETPEERNAME;
#endif
#ifdef __NR_getsockname
	case __NR_getsockname:
		return ARGUS_ACT_NET_GETSOCKNAME;
#endif

#ifdef __NR_pipe
	case __NR_pipe:
#endif
#ifdef __NR_pipe2
	case __NR_pipe2:
#endif
		return ARGUS_ACT_IPC_PIPE;

#ifdef __NR_eventfd
	case __NR_eventfd:
#endif
#ifdef __NR_eventfd2
	case __NR_eventfd2:
#endif
		return ARGUS_ACT_IPC_EVENTFD;

#ifdef __NR_timerfd_create
	case __NR_timerfd_create:
		return ARGUS_ACT_IPC_TIMERFD;
#endif
#ifdef __NR_signalfd4
	case __NR_signalfd4:
		return ARGUS_ACT_IPC_SIGNALFD;
#endif
#ifdef __NR_shmget
	case __NR_shmget:
#endif
#ifdef __NR_shmat
	case __NR_shmat:
#endif
#ifdef __NR_shmdt
	case __NR_shmdt:
#endif
#ifdef __NR_shmctl
	case __NR_shmctl:
#endif
		return ARGUS_ACT_IPC_SHM;

#ifdef __NR_init_module
	case __NR_init_module:
#endif
#ifdef __NR_finit_module
	case __NR_finit_module:
#endif
		return ARGUS_ACT_KERNEL_MODULE_LOAD;

#ifdef __NR_delete_module
	case __NR_delete_module:
		return ARGUS_ACT_KERNEL_MODULE_UNLOAD;
#endif
#ifdef __NR_keyctl
	case __NR_keyctl:
#endif
#ifdef __NR_add_key
	case __NR_add_key:
#endif
#ifdef __NR_request_key
	case __NR_request_key:
#endif
		return ARGUS_ACT_SEC_KEYCTL;
	default:
		return ARGUS_ACT_SYSCALL_RAW;
	}
}

static bool argus_choose_action(long nr, const unsigned long args[6],
				bool compat, u32 uid, u32 tgid, u16 *action)
{
	u16 mapped = argus_classify_syscall(nr, args, compat);
	u16 raw = ARGUS_ACT_SYSCALL_RAW;

	if (argus_event_precheck(mapped >> 8, mapped, uid, tgid)) {
		*action = mapped;
		return true;
	}
	if (mapped != raw &&
	    argus_event_precheck(raw >> 8, raw, uid, tgid)) {
		*action = raw;
		return true;
	}
	return false;
}

static void argus_capture_sockaddr(long nr, const unsigned long args[6],
				   struct argus_tlv_cursor *tlv, u32 *flags)
{
	const void __user *uaddr = NULL;
	const void __user *ulen_ptr = NULL;
	u32 addrlen = 0;
	u8 sockaddr[ARGUS_SOCKADDR_MAX];
	u32 copied = 0;

	if (!(READ_ONCE(argus_cfg.flags) & ARGUS_CAP_SOCKADDR))
		return;

	switch (nr) {
#ifdef __NR_connect
	case __NR_connect:
		uaddr = (const void __user *)args[1];
		addrlen = args[2];
		break;
#endif
#ifdef __NR_bind
	case __NR_bind:
		uaddr = (const void __user *)args[1];
		addrlen = args[2];
		break;
#endif
#ifdef __NR_sendto
	case __NR_sendto:
		uaddr = (const void __user *)args[4];
		addrlen = args[5];
		break;
#endif
#ifdef __NR_recvfrom
	case __NR_recvfrom:
		uaddr = (const void __user *)args[4];
		ulen_ptr = (const void __user *)args[5];
		break;
#endif
#ifdef __NR_accept
	case __NR_accept:
#endif
#ifdef __NR_accept4
	case __NR_accept4:
#endif
#ifdef __NR_getpeername
	case __NR_getpeername:
#endif
#ifdef __NR_getsockname
	case __NR_getsockname:
#endif
		uaddr = (const void __user *)args[1];
		ulen_ptr = (const void __user *)args[2];
		break;
	default:
		return;
	}

	if (!uaddr)
		return;
	if (ulen_ptr) {
		u32 user_len;
		const void __user *safe_len =
			(const void __user *)untagged_addr((unsigned long)ulen_ptr);

		if (argus_copy_from_user_nofault(&user_len, safe_len,
						 sizeof(user_len))) {
			*flags |= ARGUS_EVF_FAULT;
			return;
		}
		if (user_len > ARGUS_SOCKADDR_MAX)
			*flags |= ARGUS_EVF_TRUNCATED;
		addrlen = min_t(u32, user_len, ARGUS_SOCKADDR_MAX);
	}
	if (!argus_copy_user_sockaddr(uaddr, addrlen, sockaddr, sizeof(sockaddr),
				      &copied, flags))
		argus_tlv_add(tlv, ARGUS_TLV_SOCKADDR, sockaddr, copied);
}

static u32 argus_copy_user_content(const void __user *uptr, u8 *dst, u32 cap,
				   u32 *flags)
{
	const void __user *unsafe;
	unsigned long not_copied;

	if (!uptr || !cap)
		return 0;
	unsafe = (const void __user *)untagged_addr((unsigned long)uptr);
	not_copied = argus_copy_from_user_nofault(dst, unsafe, cap);
	if (not_copied) {
		*flags |= ARGUS_EVF_FAULT;
		return cap - (u32)not_copied;
	}
	return cap;
}

static u32 argus_capture_iovec(const void __user *uiov, unsigned long iovcnt,
			       u8 *dst, u32 cap, u32 *flags,
			       bool limit_is_exact)
{
	struct iovec iov[8];
	unsigned int count;
	u32 copied = 0;
	unsigned int i;

	if (!uiov || !iovcnt || !cap)
		return 0;
	count = min_t(unsigned long, iovcnt, ARRAY_SIZE(iov));
	if (iovcnt > count && !limit_is_exact)
		*flags |= ARGUS_EVF_TRUNCATED;
	if (argus_copy_from_user_nofault(iov,
					 (const void __user *)untagged_addr(
						 (unsigned long)uiov),
					 count * sizeof(iov[0]))) {
		*flags |= ARGUS_EVF_FAULT;
		return 0;
	}

	for (i = 0; i < count && copied < cap; i++) {
		u32 want;
		u32 got;

		if (!iov[i].iov_base || !iov[i].iov_len)
			continue;
		want = min_t(u64, iov[i].iov_len, cap - copied);
		got = argus_copy_user_content(iov[i].iov_base, dst + copied,
					      want, flags);
		copied += got;
		if (got < want || iov[i].iov_len > want) {
			if (!limit_is_exact)
				*flags |= ARGUS_EVF_TRUNCATED;
			break;
		}
	}
	if (copied < cap && iovcnt > count)
		*flags |= ARGUS_EVF_TRUNCATED;
	return copied;
}

static u32 argus_capture_msghdr_content(const void __user *umsg, u8 *dst,
					u32 cap, u32 *flags,
					bool limit_is_exact)
{
	struct user_msghdr msg;

	if (!umsg || !cap)
		return 0;
	if (argus_copy_from_user_nofault(&msg,
					 (const void __user *)untagged_addr(
						 (unsigned long)umsg),
					 sizeof(msg))) {
		*flags |= ARGUS_EVF_FAULT;
		return 0;
	}
	return argus_capture_iovec(msg.msg_iov, msg.msg_iovlen, dst, cap,
				   flags, limit_is_exact);
}

static void argus_capture_content_enter(struct argus_task_state *state, long nr,
					const unsigned long args[6],
					bool compat)
{
	const void __user *uptr = NULL;
	const void __user *uiov = NULL;
	const void __user *umsg = NULL;
	unsigned long iovcnt = 0;
	u32 limit;
	u32 flags = 0;
	u32 len = 0;
	u64 source_total = 0;
	bool read_like = false;
	bool write_like = false;

	if (compat || !(READ_ONCE(argus_cfg.flags) & ARGUS_CAP_BUF))
		return;

	switch (nr) {
#ifdef __NR_write
	case __NR_write:
#endif
#ifdef __NR_pwrite64
	case __NR_pwrite64:
#endif
#ifdef __NR_sendto
	case __NR_sendto:
#endif
		write_like = true;
		uptr = (const void __user *)args[1];
		source_total = args[2];
		limit = min_t(u64, source_total, argus_content_limit());
		break;
#ifdef __NR_writev
	case __NR_writev:
#endif
#ifdef __NR_pwritev
	case __NR_pwritev:
#endif
#ifdef __NR_pwritev2
	case __NR_pwritev2:
#endif
		write_like = true;
		uiov = (const void __user *)args[1];
		iovcnt = args[2];
		limit = argus_content_limit();
		break;
#ifdef __NR_sendmsg
	case __NR_sendmsg:
		write_like = true;
		umsg = (const void __user *)args[1];
		limit = argus_content_limit();
		break;
#endif

#ifdef __NR_read
	case __NR_read:
#endif
#ifdef __NR_pread64
	case __NR_pread64:
#endif
#ifdef __NR_recvfrom
	case __NR_recvfrom:
#endif
		read_like = true;
		uptr = (const void __user *)args[1];
		limit = argus_content_limit();
		break;
#ifdef __NR_readv
	case __NR_readv:
#endif
#ifdef __NR_preadv
	case __NR_preadv:
#endif
#ifdef __NR_preadv2
	case __NR_preadv2:
#endif
		read_like = true;
		uiov = (const void __user *)args[1];
		iovcnt = args[2];
		limit = argus_content_limit();
		break;
#ifdef __NR_recvmsg
	case __NR_recvmsg:
		read_like = true;
		umsg = (const void __user *)args[1];
		limit = argus_content_limit();
		break;
#endif
	default:
		return;
	}

	if (!read_like && !write_like)
		return;
	if (write_like && uptr && !source_total)
		return;
	state->content_expected = true;
	state->content_write = write_like;
	if (read_like)
		return;

	if (!limit) {
		state->content_flags = ARGUS_EVF_TRUNCATED;
		argus_stat_inc(ARGUS_STAT_BUF_TRUNCATED);
		return;
	}

	state->content = kmalloc(limit, GFP_ATOMIC);
	if (!state->content) {
		state->content_flags = ARGUS_EVF_DEGRADED;
		argus_stat_inc(ARGUS_STAT_BUF_FAILED);
		return;
	}

	if (uptr)
		len = argus_copy_user_content(uptr, state->content, limit,
					      &flags);
	else if (uiov)
		len = argus_capture_iovec(uiov, iovcnt, state->content, limit,
					  &flags, false);
	else if (umsg)
		len = argus_capture_msghdr_content(umsg, state->content, limit,
						   &flags, false);
	if (source_total > limit)
		flags |= ARGUS_EVF_TRUNCATED;

	state->content_len = len;
	state->content_flags = flags;
	if (flags & ARGUS_EVF_TRUNCATED)
		argus_stat_inc(ARGUS_STAT_BUF_TRUNCATED);
	if (flags & ARGUS_EVF_FAULT)
		argus_stat_inc(ARGUS_STAT_BUF_FAILED);
}

static void argus_capture_content_exit(struct argus_task_state *state, long nr,
				       const unsigned long args[6], long ret,
				       struct argus_scratch *scratch,
				       struct argus_tlv_cursor *tlv, u32 *flags)
{
	u32 limit = argus_content_limit();
	u32 want;
	u32 flags_inner = 0;
	u32 len = 0;
	const void __user *uptr = NULL;
	const void __user *uiov = NULL;
	const void __user *umsg = NULL;
	unsigned long iovcnt = 0;

	if (!(READ_ONCE(argus_cfg.flags) & ARGUS_CAP_BUF) ||
	    !state->content_expected)
		return;

	if (state->content) {
		argus_tlv_add(tlv, ARGUS_TLV_BUF, state->content,
			      state->content_len);
		*flags |= state->content_flags;
		return;
	}
	if (state->content_write) {
		*flags |= state->content_flags;
		*flags |= ARGUS_EVF_DEGRADED;
		argus_stat_inc(ARGUS_STAT_BUF_DROPPED);
		return;
	}
	if (ret <= 0)
		return;
	if (!limit) {
		*flags |= ARGUS_EVF_TRUNCATED;
		argus_stat_inc(ARGUS_STAT_BUF_TRUNCATED);
		return;
	}

	want = min_t(u64, ret, limit);
	if ((u64)ret > limit)
		*flags |= ARGUS_EVF_TRUNCATED;
	switch (nr) {
#ifdef __NR_read
	case __NR_read:
#endif
#ifdef __NR_pread64
	case __NR_pread64:
#endif
#ifdef __NR_recvfrom
	case __NR_recvfrom:
#endif
		uptr = (const void __user *)args[1];
		break;
#ifdef __NR_readv
	case __NR_readv:
#endif
#ifdef __NR_preadv
	case __NR_preadv:
#endif
#ifdef __NR_preadv2
	case __NR_preadv2:
#endif
		uiov = (const void __user *)args[1];
		iovcnt = args[2];
		break;
#ifdef __NR_recvmsg
	case __NR_recvmsg:
		umsg = (const void __user *)args[1];
		break;
#endif
	default:
		return;
	}

	if (uptr)
		len = argus_copy_user_content(uptr, scratch->content, want,
					      &flags_inner);
	else if (uiov)
		len = argus_capture_iovec(uiov, iovcnt, scratch->content, want,
					  &flags_inner, true);
	else if (umsg)
		len = argus_capture_msghdr_content(umsg, scratch->content, want,
						   &flags_inner, true);
	*flags |= flags_inner;
	if (!len)
		return;
	argus_tlv_add(tlv, ARGUS_TLV_BUF, scratch->content, len);
	if (flags_inner & ARGUS_EVF_TRUNCATED)
		argus_stat_inc(ARGUS_STAT_BUF_TRUNCATED);
	if (flags_inner & ARGUS_EVF_FAULT)
		argus_stat_inc(ARGUS_STAT_BUF_FAILED);
}

static void argus_emit_enter_only(struct pt_regs *regs, long nr,
				  const unsigned long args[6], bool compat)
{
	struct argus_syscall_info info = {};
	struct argus_hdr hdr;
	int i;

	if (!argus_event_precheck(ARGUS_CAT_SYSCALL, ARGUS_ACT_SYSCALL_RAW,
				  from_kuid_munged(&init_user_ns,
						   current_uid()),
				  task_tgid_nr(current)))
		return;

	for (i = 0; i < 6; i++)
		info.args[i] = args[i];

	argus_hdr_current(&hdr, ARGUS_CAT_SYSCALL, ARGUS_ACT_SYSCALL_RAW);
	hdr.flags = ARGUS_EVF_NO_EXIT;
	if (compat)
		hdr.flags |= ARGUS_EVF_COMPAT;
	hdr.syscall_nr = nr;
	hdr.syscall_seq = atomic_inc_return(&argus_syscall_seq);
	argus_stat_inc(ARGUS_STAT_ENTER_ONLY);
	argus_emit(&hdr, &info, sizeof(info), NULL, 0, false);
}

static void argus_on_sys_enter(void *data, struct pt_regs *regs, long nr)
{
	unsigned long args[6];
	u32 uid;
	u32 tgid;
	bool compat;
	u16 action;
	u32 seq;
	int ret;
	struct argus_task_state *state;

	(void)data;
	if (!atomic_read(&argus_running) || nr < 0)
		return;

	uid = from_kuid_munged(&init_user_ns, current_uid());
	tgid = task_tgid_nr(current);
	if (!argus_uid_match(uid) || !argus_pid_match(tgid))
		return;

	compat = argus_compat_current();
	if (!argus_syscall_enabled(nr, compat))
		return;

	syscall_get_arguments(current, regs, args);
	if (!argus_choose_action(nr, args, compat, uid, tgid, &action))
		return;

	seq = atomic_inc_return(&argus_syscall_seq);
	ret = argus_state_insert(current, args, nr, compat, seq, &state);
	if (ret) {
		argus_stat_inc(ARGUS_STAT_STATE_FAIL);
		argus_emit_enter_only(regs, nr, args, compat);
	} else {
		argus_capture_content_enter(state, nr, args, compat);
	}
}

static void argus_on_sys_exit(void *data, struct pt_regs *regs, long ret)
{
	struct argus_task_state *state;
	struct argus_syscall_info info = {};
	struct argus_hdr hdr;
	struct argus_tlv_cursor tlv;
	struct argus_scratch *scratch = NULL;
	unsigned long scratch_flags = 0;
	char first_path[ARGUS_PATH_MAX] = {};
	unsigned long nr;
	u32 uid;
	u32 tgid;
	u32 flags;
	u16 action;
	bool compat;
	bool sampled = false;
	bool has_path = false;
	bool path_allowed = true;
	bool capture_path;
	int i;

	(void)data;
	if (!atomic_read(&argus_running))
		return;

	uid = from_kuid_munged(&init_user_ns, current_uid());
	tgid = task_tgid_nr(current);
	if (!argus_uid_match(uid) || !argus_pid_match(tgid))
		return;

	state = argus_state_take(current);
	if (!state) {
		bool exit_compat = argus_compat_current();

		nr = syscall_get_nr(current, regs);
		if (nr < 0 || !argus_syscall_enabled(nr, exit_compat))
			return;
		if (!argus_event_precheck(ARGUS_CAT_SYSCALL,
					  ARGUS_ACT_SYSCALL_RAW, uid, tgid))
			return;
		argus_hdr_current(&hdr, ARGUS_CAT_SYSCALL,
				  ARGUS_ACT_SYSCALL_RAW);
		hdr.flags = ARGUS_EVF_NO_ENTER;
		if (exit_compat)
			hdr.flags |= ARGUS_EVF_COMPAT;
		hdr.syscall_nr = nr;
		hdr.ret = (s32)ret;
		argus_stat_inc(ARGUS_STAT_EXIT_ONLY);
		argus_emit(&hdr, &info, sizeof(info), NULL, 0, false);
		return;
	}

	nr = state->nr;
	compat = state->compat;
	memcpy(info.args, state->args, sizeof(info.args));
	info.state_flags = compat ? ARGUS_EVF_COMPAT : 0;
	flags = compat ? ARGUS_EVF_COMPAT : 0;

	action = argus_classify_syscall(nr, state->args, compat);

	if (argus_ring_pressure() >= 90u) {
		argus_stat_inc(ARGUS_STAT_DROPPED);
		goto out;
	}
	if (!argus_sample_pass(&sampled)) {
		argus_stat_inc(ARGUS_STAT_FILTERED);
		goto out;
	}
	if (sampled)
		flags |= ARGUS_EVF_SAMPLED;

	scratch = argus_scratch_begin(&scratch_flags);
	argus_tlv_reset(&tlv, scratch->tlv, sizeof(scratch->tlv));

	capture_path = !compat &&
		       ((READ_ONCE(argus_cfg.flags) & ARGUS_CAP_PATH) ||
			READ_ONCE(argus_cfg.path_count));
	if (capture_path && argus_ring_pressure() < 75u) {
		argus_capture_paths(nr, state->args, &tlv, &flags,
				    first_path, &has_path, &path_allowed);
		if (has_path && READ_ONCE(argus_cfg.path_count) &&
		    !path_allowed) {
			argus_stat_inc(ARGUS_STAT_FILTERED);
			goto out;
		}
	} else {
		if (capture_path)
			flags |= ARGUS_EVF_DEGRADED;
	}

	if (action == ARGUS_ACT_FILE_OPEN && first_path[0] &&
	    argus_proc_mem_path(first_path) &&
	    argus_event_precheck(ARGUS_CAT_PROC, ARGUS_ACT_PROC_PROC_MEM_OPEN,
				 uid, tgid))
		action = ARGUS_ACT_PROC_PROC_MEM_OPEN;

	if (!argus_event_precheck(action >> 8, action, uid, tgid)) {
		if (argus_event_precheck(ARGUS_CAT_SYSCALL,
					 ARGUS_ACT_SYSCALL_RAW, uid, tgid))
			action = ARGUS_ACT_SYSCALL_RAW;
		else {
			argus_stat_inc(ARGUS_STAT_FILTERED);
			goto out;
		}
	}

	if (!compat)
		argus_capture_sockaddr(nr, state->args, &tlv, &flags);
	argus_capture_content_exit(state, nr, state->args, ret, scratch, &tlv,
				   &flags);
	if (tlv.truncated)
		flags |= ARGUS_EVF_TRUNCATED;

	argus_hdr_current(&hdr, action >> 8, action);
	hdr.flags = flags;
	hdr.syscall_nr = nr;
	hdr.ret = (s32)ret;
	hdr.syscall_seq = state->syscall_seq;

	for (i = 0; i < 6; i++)
		info.args[i] = state->args[i];
	argus_emit(&hdr, &info, sizeof(info), tlv.buf, tlv.len, false);

out:
	if (scratch)
		argus_scratch_end(scratch, scratch_flags);
	argus_state_free(state);
}

int argus_syscall_register(void)
{
	int ret;

	ret = argus_syscall_state_init();
	if (ret)
		return ret;

	ret = argus_tracepoint_register(&argus_enter_tp, "sys_enter",
					argus_on_sys_enter);
	if (ret)
		goto fail;

	ret = argus_tracepoint_register(&argus_exit_tp, "sys_exit",
					argus_on_sys_exit);
	if (ret)
		goto fail_enter;

	return 0;

fail_enter:
	argus_tracepoint_unregister(&argus_enter_tp, argus_on_sys_enter);
fail:
	argus_stat_inc(ARGUS_STAT_PROBE_FAIL);
	return ret;
}

void argus_syscall_unregister(void)
{
	argus_tracepoint_unregister(&argus_exit_tp, argus_on_sys_exit);
	argus_tracepoint_unregister(&argus_enter_tp, argus_on_sys_enter);
}
