// SPDX-License-Identifier: GPL-2.0
/*
 * NeoZygisk mount audit LKM.
 *
 * Read-only observation of mount namespace activity:
 *   path_mount(), path_umount(), move_mount(), fsmount(), open_tree(),
 *   mount_setattr(), pivot_root(), copy_mnt_ns(), setns().
 *
 * Events are written to a bounded ring buffer from kprobe context and
 * exposed through /proc/neozygisk_mnt_audit. The module never changes a
 * mount namespace and never holds or forwards namespace FDs.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/uaccess.h>
#include <linux/spinlock.h>
#include <linux/seqlock.h>
#include <linux/ktime.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/nsproxy.h>
#include <linux/mount.h>
#include <mount.h>
#include <linux/user_namespace.h>
#include <linux/string.h>
#include <linux/atomic.h>
#include <linux/dcache.h>
#include <linux/file.h>
#include <linux/fdtable.h>
#include <linux/fcntl.h>
#include <linux/err.h>
#include <uapi/linux/mount.h>

#define NZ_AUDIT_ABI_MAGIC 0x4E5A4D41u /* "NZMA" */
#define NZ_AUDIT_ABI_VERSION 5u
#define NZ_AUDIT_MAX_EVENTS 1024
#define NZ_AUDIT_MAXACTIVE 128
#define NZ_AUDIT_PATH_MAX 160
#define NZ_AUDIT_DEV_MAX 64
#define NZ_AUDIT_TYPE_MAX 32

enum nz_audit_op {
	NZ_OP_MOUNT = 1,
	NZ_OP_UMOUNT = 2,
	NZ_OP_MOVE = 3,
	NZ_OP_FSMOUNT = 4,
	NZ_OP_OPEN_TREE = 5,
	NZ_OP_MOUNT_SETATTR = 6,
	NZ_OP_PIVOT_ROOT = 7,
	NZ_OP_NS_CREATE = 8,
	NZ_OP_NS_SET = 9,
};

enum nz_str_flags {
	NZ_STR_PATH_TRUNC = 0x0001,
	NZ_STR_PATH2_TRUNC = 0x0002,
	NZ_STR_DEV_TRUNC = 0x0004,
	NZ_STR_TYPE_TRUNC = 0x0008,
	NZ_STR_ATTR_INVALID = 0x0010,
	NZ_STR_PATH_INVALID = 0x0020,
	NZ_STR_PATH2_INVALID = 0x0040,
	NZ_STR_NS_INVALID = 0x0080,
};

struct nz_mount_attr {
	u64 attr_set;
	u64 attr_clr;
	u64 propagation;
	u64 userns_fd;
};

struct nz_audit_event {
	u64 seq;
	u64 ts_ns;
	u64 mnt_ns_ptr;
	u64 target_ns_ptr;
	u64 attr_set;
	u64 attr_clr;
	u64 attr_propagation;
	u32 pid;
	u32 tgid;
	u32 uid;
	u32 gid;
	u32 euid;
	u32 egid;
	u32 fsuid;
	u32 fsgid;
	u32 mnt_ns_inode;
	u32 target_ns_inode;
	u32 op;
	u32 flags;
	u32 aux;
	u32 usize;
	u32 attr_userns_fd;
	u32 dfd;
	u32 dfd2;
	u32 fd;
	u32 str_flags;
	s32 ret;
	s32 mnt_id;
	s32 mnt_id2;
	char comm[TASK_COMM_LEN];
	char path[NZ_AUDIT_PATH_MAX];
	char path2[NZ_AUDIT_PATH_MAX];
	char dev[NZ_AUDIT_DEV_MAX];
	char type[NZ_AUDIT_TYPE_MAX];
};

struct nz_reader {
	struct nz_audit_event *events;
	u32 count;
	u64 generation;
	u64 seq;
	u64 dropped;
	int mount_nmissed;
	int umount_nmissed;
	int move_nmissed;
	int fsmount_nmissed;
	int open_tree_nmissed;
	int mount_setattr_nmissed;
	int pivot_root_nmissed;
	int ns_create_nmissed;
	int ns_set_nmissed;
	u32 snapshot_retries;
	u32 snapshot_fallback;
};

static struct nz_audit_event nz_ring[NZ_AUDIT_MAX_EVENTS];
static u32 nz_head;
static u32 nz_count;
static u64 nz_seq;
static u64 nz_generation;
static u64 nz_dropped;
static DEFINE_SPINLOCK(nz_lock);
static seqcount_t nz_seqcount;

static bool nz_enabled = true;
module_param_named(enable, nz_enabled, bool, 0644);
MODULE_PARM_DESC(enable, "Enable mount audit events (default: true)");

static struct proc_dir_entry *nz_proc;
static atomic_t nz_open_count = ATOMIC_INIT(0);

static void nz_show_escaped(struct seq_file *m, const char *value)
{
	const unsigned char *p = (const unsigned char *)value;

	while (*p) {
		unsigned char c = *p++;

		if (c == ' ' || c == '\t' || c == '\n' || c == '\\' ||
		    c < 0x20 || c >= 0x7f)
			seq_printf(m, "\\%03o", c);
		else
			seq_putc(m, c);
	}
}

static void nz_show_str(struct seq_file *m, const char *key, const char *value)
{
	seq_putc(m, ' ');
	seq_puts(m, key);
	seq_putc(m, '=');
	nz_show_escaped(m, value);
}

static void nz_copy_user_str(struct nz_audit_event *data, char *dst,
			     size_t len, const char __user *src,
			     u32 trunc_bit, u32 invalid_bit)
{
	size_t i;

	if (!src) {
		dst[0] = '\0';
		data->str_flags |= invalid_bit;
		return;
	}

	pagefault_disable();
	for (i = 0; i < len - 1; i++) {
		char c;

		if (raw_copy_from_user(&c, src + i, 1)) {
			pagefault_enable();
			dst[0] = '\0';
			data->str_flags |= invalid_bit;
			return;
		}
		dst[i] = c;
		if (!c) {
			pagefault_enable();
			return;
		}
	}
	pagefault_enable();
	dst[len - 1] = '\0';
	data->str_flags |= trunc_bit;
}

static bool nz_copy_user_buf(void *dst, const void __user *src, size_t len)
{
	unsigned long left;

	pagefault_disable();
	left = raw_copy_from_user(dst, src, len);
	pagefault_enable();
	if (left) {
		memset((char *)dst + len - left, 0, left);
		return false;
	}
	return true;
}

static void nz_copy_kernel_str(struct nz_audit_event *data, char *dst,
			       size_t len, const char *src, u32 trunc_bit)
{
	if (!src) {
		dst[0] = '\0';
		return;
	}
	if (strscpy(dst, src, len) < 0)
		data->str_flags |= trunc_bit;
}

static void nz_copy_path(struct nz_audit_event *data, char *dst, size_t len,
			 const struct path *path, u32 trunc_bit,
			 u32 invalid_bit)
{
	char *ret;

	if (!path || !path->dentry) {
		dst[0] = '\0';
		data->str_flags |= invalid_bit;
		return;
	}

	ret = d_path(path, dst, len);
	if (IS_ERR(ret)) {
		dst[0] = '\0';
		data->str_flags |= trunc_bit;
	} else if (ret != dst) {
		memmove(dst, ret, strlen(ret) + 1);
	}
	if (!dst[0])
		data->str_flags |= invalid_bit;
}

static void nz_copy_attr(struct nz_audit_event *data,
			 const void __user *uattr, u32 usize)
{
	struct nz_mount_attr attr;
	size_t len;

	if (!uattr || usize < sizeof(u64)) {
		data->str_flags |= NZ_STR_ATTR_INVALID;
		return;
	}

	memset(&attr, 0, sizeof(attr));
	len = min_t(size_t, usize, sizeof(attr));
	if (!nz_copy_user_buf(&attr, uattr, len)) {
		data->str_flags |= NZ_STR_ATTR_INVALID;
		return;
	}

	data->attr_set = attr.attr_set;
	data->attr_clr = attr.attr_clr;
	data->attr_propagation = attr.propagation;
	data->attr_userns_fd = (u32)attr.userns_fd;
}

static struct file *nz_get_file_raw(unsigned int fd)
{
	struct files_struct *files = current->files;
	struct file *file;

	if (!files)
		return NULL;

	rcu_read_lock();
	file = files_lookup_fd_raw(files, fd);
	if (file && !get_file_rcu(file))
		file = NULL;
	rcu_read_unlock();
	return file;
}

static void nz_copy_fd_info(struct nz_audit_event *data, int fd, char *dst,
			    size_t len, u32 trunc_bit, u32 invalid_bit,
			    bool primary)
{
	struct mount *mnt;
	struct file *file;

	if (fd < 0) {
		dst[0] = '\0';
		data->str_flags |= invalid_bit;
		return;
	}

	file = nz_get_file_raw((unsigned int)fd);
	if (!file) {
		dst[0] = '\0';
		data->str_flags |= invalid_bit;
		return;
	}

	nz_copy_path(data, dst, len, &file->f_path, trunc_bit, invalid_bit);
	if (file->f_path.mnt) {
		mnt = real_mount(file->f_path.mnt);
		if (primary)
			data->mnt_id = mnt->mnt_id;
		else
			data->mnt_id2 = mnt->mnt_id;
		if (primary && mnt->mnt_ns) {
			data->target_ns_ptr = (u64)(uintptr_t)mnt->mnt_ns;
			data->target_ns_inode = mnt->mnt_ns->ns.inum;
		}
	}
	fput(file);
}

static void nz_capture_path(struct nz_audit_event *data,
			    const struct path *path)
{
	struct mount *mnt;

	if (!path || !path->mnt) {
		data->str_flags |= NZ_STR_PATH_INVALID;
		return;
	}

	mnt = real_mount(path->mnt);
	data->mnt_id = mnt->mnt_id;
	nz_copy_path(data, data->path, sizeof(data->path), path,
		     NZ_STR_PATH_TRUNC, NZ_STR_PATH_INVALID);
	if (mnt->mnt_ns) {
		data->target_ns_ptr = (u64)(uintptr_t)mnt->mnt_ns;
		data->target_ns_inode = mnt->mnt_ns->ns.inum;
	}
}

static void nz_capture_mnt_ns(struct nz_audit_event *data,
			      struct mnt_namespace *ns)
{
	if (!ns) {
		data->str_flags |= NZ_STR_NS_INVALID;
		return;
	}

	data->target_ns_ptr = (u64)(uintptr_t)ns;
	data->target_ns_inode = ns->ns.inum;
	if (ns->root)
		data->mnt_id = ns->root->mnt_id;
}

static void nz_fill_common(struct nz_audit_event *data)
{
	struct nsproxy *nsproxy;

	memset(data, 0, sizeof(*data));
	data->ts_ns = ktime_get_ns();
	data->pid = current->pid;
	data->tgid = current->tgid;
	data->uid = from_kuid(&init_user_ns, current_uid());
	data->gid = from_kgid(&init_user_ns, current_gid());
	data->euid = from_kuid(&init_user_ns, current_euid());
	data->egid = from_kgid(&init_user_ns, current_egid());
	data->fsuid = from_kuid(&init_user_ns, current_fsuid());
	data->fsgid = from_kgid(&init_user_ns, current_fsgid());
	data->mnt_id = -1;
	data->mnt_id2 = -1;
	data->dfd = -1;
	data->dfd2 = -1;
	data->fd = -1;

	nsproxy = current->nsproxy;
	if (nsproxy && nsproxy->mnt_ns) {
		data->mnt_ns_ptr = (u64)(uintptr_t)nsproxy->mnt_ns;
		data->mnt_ns_inode = nsproxy->mnt_ns->ns.inum;
		data->target_ns_ptr = data->mnt_ns_ptr;
		data->target_ns_inode = data->mnt_ns_inode;
	}

	strscpy(data->comm, current->comm, sizeof(data->comm));
}

static void nz_emit(u32 op, const struct nz_audit_event *data, s32 ret)
{
	unsigned long flags;
	struct nz_audit_event *event;

	if (!READ_ONCE(nz_enabled))
		return;

	spin_lock_irqsave(&nz_lock, flags);
	write_seqcount_begin(&nz_seqcount);

	if (nz_count < NZ_AUDIT_MAX_EVENTS)
		nz_count++;
	else
		nz_dropped++;

	event = &nz_ring[nz_head];
	*event = *data;
	event->seq = ++nz_seq;
	event->op = op;
	event->ret = ret;

	nz_head = (nz_head + 1) % NZ_AUDIT_MAX_EVENTS;

	write_seqcount_end(&nz_seqcount);
	spin_unlock_irqrestore(&nz_lock, flags);
}

#ifdef CONFIG_ARM64
#define NZ_ARG(r, n) ((r)->regs[(n)])
#else
#error "This module currently targets arm64 only"
#endif

static int nz_mount_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nz_audit_event *data = (struct nz_audit_event *)ri->data;
	struct path *path = (struct path *)(uintptr_t)NZ_ARG(regs, 1);

	nz_fill_common(data);
	data->flags = (u32)NZ_ARG(regs, 3);
	nz_copy_kernel_str(data, data->dev, sizeof(data->dev),
			   (const char *)(uintptr_t)NZ_ARG(regs, 0),
			   NZ_STR_DEV_TRUNC);
	nz_copy_kernel_str(data, data->type, sizeof(data->type),
			   (const char *)(uintptr_t)NZ_ARG(regs, 2),
			   NZ_STR_TYPE_TRUNC);
	nz_capture_path(data, path);
	return 0;
}

static int nz_mount_return(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nz_audit_event *data = (struct nz_audit_event *)ri->data;

	nz_emit(NZ_OP_MOUNT, data, (s32)regs_return_value(regs));
	return 0;
}

static int nz_umount_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nz_audit_event *data = (struct nz_audit_event *)ri->data;
	struct path *path = (struct path *)(uintptr_t)NZ_ARG(regs, 0);

	nz_fill_common(data);
	data->flags = (u32)NZ_ARG(regs, 1);
	nz_capture_path(data, path);
	return 0;
}

static int nz_umount_return(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nz_audit_event *data = (struct nz_audit_event *)ri->data;

	nz_emit(NZ_OP_UMOUNT, data, (s32)regs_return_value(regs));
	return 0;
}

static int nz_move_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nz_audit_event *data = (struct nz_audit_event *)ri->data;
	struct pt_regs *sys = (struct pt_regs *)(uintptr_t)NZ_ARG(regs, 0);
	int from_dfd = (int)NZ_ARG(sys, 0);
	int to_dfd = (int)NZ_ARG(sys, 2);
	u32 flags = (u32)NZ_ARG(sys, 4);

	nz_fill_common(data);
	data->flags = flags;
	data->dfd = from_dfd;
	data->dfd2 = to_dfd;
	nz_copy_user_str(data, data->path, sizeof(data->path),
			 (const char __user *)(uintptr_t)NZ_ARG(sys, 1),
			 NZ_STR_PATH_TRUNC, NZ_STR_PATH_INVALID);
	nz_copy_user_str(data, data->path2, sizeof(data->path2),
			 (const char __user *)(uintptr_t)NZ_ARG(sys, 3),
			 NZ_STR_PATH2_TRUNC, NZ_STR_PATH2_INVALID);

	if (flags & MOVE_MOUNT_F_EMPTY_PATH)
		nz_copy_fd_info(data, from_dfd, data->path, sizeof(data->path),
				NZ_STR_PATH_TRUNC, NZ_STR_PATH_INVALID, false);
	if (flags & MOVE_MOUNT_T_EMPTY_PATH)
		nz_copy_fd_info(data, to_dfd, data->path2,
				sizeof(data->path2), NZ_STR_PATH2_TRUNC,
				NZ_STR_PATH2_INVALID, true);
	return 0;
}

static int nz_move_return(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nz_audit_event *data = (struct nz_audit_event *)ri->data;

	nz_emit(NZ_OP_MOVE, data, (s32)regs_return_value(regs));
	return 0;
}

static int nz_fsmount_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nz_audit_event *data = (struct nz_audit_event *)ri->data;
	struct pt_regs *sys = (struct pt_regs *)(uintptr_t)NZ_ARG(regs, 0);

	nz_fill_common(data);
	data->fd = (u32)NZ_ARG(sys, 0);
	data->flags = (u32)NZ_ARG(sys, 1);
	data->aux = (u32)NZ_ARG(sys, 2);
	return 0;
}

static int nz_fsmount_return(struct kretprobe_instance *ri,
			     struct pt_regs *regs)
{
	struct nz_audit_event *data = (struct nz_audit_event *)ri->data;
	long ret = (long)regs_return_value(regs);

	if (ret >= 0)
		nz_copy_fd_info(data, (int)ret, data->path2,
				sizeof(data->path2), NZ_STR_PATH2_TRUNC,
				NZ_STR_PATH2_INVALID, true);
	nz_emit(NZ_OP_FSMOUNT, data, (s32)ret);
	return 0;
}

static int nz_open_tree_entry(struct kretprobe_instance *ri,
			      struct pt_regs *regs)
{
	struct nz_audit_event *data = (struct nz_audit_event *)ri->data;
	struct pt_regs *sys = (struct pt_regs *)(uintptr_t)NZ_ARG(regs, 0);

	nz_fill_common(data);
	data->dfd = (u32)NZ_ARG(sys, 0);
	data->flags = (u32)NZ_ARG(sys, 2);
	nz_copy_user_str(data, data->path, sizeof(data->path),
			 (const char __user *)(uintptr_t)NZ_ARG(sys, 1),
			 NZ_STR_PATH_TRUNC, NZ_STR_PATH_INVALID);
	if (data->flags & AT_EMPTY_PATH)
		nz_copy_fd_info(data, (int)data->dfd, data->path,
				sizeof(data->path), NZ_STR_PATH_TRUNC,
				NZ_STR_PATH_INVALID, true);
	return 0;
}

static int nz_open_tree_return(struct kretprobe_instance *ri,
			       struct pt_regs *regs)
{
	struct nz_audit_event *data = (struct nz_audit_event *)ri->data;
	long ret = (long)regs_return_value(regs);

	if (ret >= 0)
		nz_copy_fd_info(data, (int)ret, data->path2,
				sizeof(data->path2), NZ_STR_PATH2_TRUNC,
				NZ_STR_PATH2_INVALID, true);
	nz_emit(NZ_OP_OPEN_TREE, data, (s32)ret);
	return 0;
}

static int nz_mount_setattr_entry(struct kretprobe_instance *ri,
				  struct pt_regs *regs)
{
	struct nz_audit_event *data = (struct nz_audit_event *)ri->data;
	struct pt_regs *sys = (struct pt_regs *)(uintptr_t)NZ_ARG(regs, 0);

	nz_fill_common(data);
	data->dfd = (u32)NZ_ARG(sys, 0);
	data->flags = (u32)NZ_ARG(sys, 2);
	data->usize = (u32)NZ_ARG(sys, 4);
	nz_copy_user_str(data, data->path, sizeof(data->path),
			 (const char __user *)(uintptr_t)NZ_ARG(sys, 1),
			 NZ_STR_PATH_TRUNC, NZ_STR_PATH_INVALID);
	nz_copy_attr(data, (const void __user *)(uintptr_t)NZ_ARG(sys, 3),
		     data->usize);
	if (data->flags & AT_EMPTY_PATH)
		nz_copy_fd_info(data, (int)data->dfd, data->path,
				sizeof(data->path), NZ_STR_PATH_TRUNC,
				NZ_STR_PATH_INVALID, true);
	return 0;
}

static int nz_mount_setattr_return(struct kretprobe_instance *ri,
				   struct pt_regs *regs)
{
	struct nz_audit_event *data = (struct nz_audit_event *)ri->data;

	nz_emit(NZ_OP_MOUNT_SETATTR, data, (s32)regs_return_value(regs));
	return 0;
}

static int nz_pivot_root_entry(struct kretprobe_instance *ri,
			       struct pt_regs *regs)
{
	struct nz_audit_event *data = (struct nz_audit_event *)ri->data;
	struct pt_regs *sys = (struct pt_regs *)(uintptr_t)NZ_ARG(regs, 0);
	struct nsproxy *nsproxy;

	nz_fill_common(data);
	nz_copy_user_str(data, data->path, sizeof(data->path),
			 (const char __user *)(uintptr_t)NZ_ARG(sys, 0),
			 NZ_STR_PATH_TRUNC, NZ_STR_PATH_INVALID);
	nz_copy_user_str(data, data->path2, sizeof(data->path2),
			 (const char __user *)(uintptr_t)NZ_ARG(sys, 1),
			 NZ_STR_PATH2_TRUNC, NZ_STR_PATH2_INVALID);

	nsproxy = current->nsproxy;
	if (nsproxy && nsproxy->mnt_ns && nsproxy->mnt_ns->root)
		data->mnt_id2 = nsproxy->mnt_ns->root->mnt_id;
	return 0;
}

static int nz_pivot_root_return(struct kretprobe_instance *ri,
				struct pt_regs *regs)
{
	struct nz_audit_event *data = (struct nz_audit_event *)ri->data;
	long ret = (long)regs_return_value(regs);

	if (ret == 0 && current->nsproxy)
		nz_capture_mnt_ns(data, current->nsproxy->mnt_ns);
	nz_emit(NZ_OP_PIVOT_ROOT, data, (s32)ret);
	return 0;
}

static int nz_ns_create_entry(struct kretprobe_instance *ri,
			      struct pt_regs *regs)
{
	struct nz_audit_event *data = (struct nz_audit_event *)ri->data;
	unsigned long flags = NZ_ARG(regs, 0);

	if (!(flags & CLONE_NEWNS))
		return 1;

	nz_fill_common(data);
	data->flags = (u32)flags;
	return 0;
}

static int nz_ns_create_return(struct kretprobe_instance *ri,
			       struct pt_regs *regs)
{
	struct nz_audit_event *data = (struct nz_audit_event *)ri->data;
	unsigned long ret = regs_return_value(regs);

	if ((data->flags & CLONE_NEWNS) && ret && !IS_ERR_VALUE(ret)) {
		nz_capture_mnt_ns(data, (struct mnt_namespace *)ret);
		nz_emit(NZ_OP_NS_CREATE, data, 0);
	}
	return 0;
}

static int nz_ns_set_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nz_audit_event *data = (struct nz_audit_event *)ri->data;
	struct pt_regs *sys = (struct pt_regs *)(uintptr_t)NZ_ARG(regs, 0);
	u32 flags = (u32)NZ_ARG(sys, 1);

	if (flags && !(flags & CLONE_NEWNS))
		return 1;

	nz_fill_common(data);
	data->fd = (u32)NZ_ARG(sys, 0);
	data->flags = flags;
	return 0;
}

static int nz_ns_set_return(struct kretprobe_instance *ri,
			    struct pt_regs *regs)
{
	struct nz_audit_event *data = (struct nz_audit_event *)ri->data;
	struct mnt_namespace *ns;
	long ret = (long)regs_return_value(regs);

	if (ret == 0 && current->nsproxy) {
		ns = current->nsproxy->mnt_ns;
		if (ns && (u64)(uintptr_t)ns != data->mnt_ns_ptr) {
			nz_capture_mnt_ns(data, ns);
			nz_emit(NZ_OP_NS_SET, data, 0);
		}
	}
	return 0;
}

static struct kretprobe nz_mount_probe = {
	.kp.symbol_name = "path_mount",
	.entry_handler = nz_mount_entry,
	.handler = nz_mount_return,
	.data_size = sizeof(struct nz_audit_event),
	.maxactive = NZ_AUDIT_MAXACTIVE,
};

static struct kretprobe nz_umount_probe = {
	.kp.symbol_name = "path_umount",
	.entry_handler = nz_umount_entry,
	.handler = nz_umount_return,
	.data_size = sizeof(struct nz_audit_event),
	.maxactive = NZ_AUDIT_MAXACTIVE,
};

static struct kretprobe nz_move_probe = {
	.kp.symbol_name = "__arm64_sys_move_mount",
	.entry_handler = nz_move_entry,
	.handler = nz_move_return,
	.data_size = sizeof(struct nz_audit_event),
	.maxactive = NZ_AUDIT_MAXACTIVE,
};

static struct kretprobe nz_fsmount_probe = {
	.kp.symbol_name = "__arm64_sys_fsmount",
	.entry_handler = nz_fsmount_entry,
	.handler = nz_fsmount_return,
	.data_size = sizeof(struct nz_audit_event),
	.maxactive = NZ_AUDIT_MAXACTIVE,
};

static struct kretprobe nz_open_tree_probe = {
	.kp.symbol_name = "__arm64_sys_open_tree",
	.entry_handler = nz_open_tree_entry,
	.handler = nz_open_tree_return,
	.data_size = sizeof(struct nz_audit_event),
	.maxactive = NZ_AUDIT_MAXACTIVE,
};

static struct kretprobe nz_mount_setattr_probe = {
	.kp.symbol_name = "__arm64_sys_mount_setattr",
	.entry_handler = nz_mount_setattr_entry,
	.handler = nz_mount_setattr_return,
	.data_size = sizeof(struct nz_audit_event),
	.maxactive = NZ_AUDIT_MAXACTIVE,
};

static struct kretprobe nz_pivot_root_probe = {
	.kp.symbol_name = "__arm64_sys_pivot_root",
	.entry_handler = nz_pivot_root_entry,
	.handler = nz_pivot_root_return,
	.data_size = sizeof(struct nz_audit_event),
	.maxactive = NZ_AUDIT_MAXACTIVE,
};

static struct kretprobe nz_ns_create_probe = {
	.kp.symbol_name = "copy_mnt_ns",
	.entry_handler = nz_ns_create_entry,
	.handler = nz_ns_create_return,
	.data_size = sizeof(struct nz_audit_event),
	.maxactive = NZ_AUDIT_MAXACTIVE,
};

static struct kretprobe nz_ns_set_probe = {
	.kp.symbol_name = "__arm64_sys_setns",
	.entry_handler = nz_ns_set_entry,
	.handler = nz_ns_set_return,
	.data_size = sizeof(struct nz_audit_event),
	.maxactive = NZ_AUDIT_MAXACTIVE,
};

static void nz_copy_ring(struct nz_reader *reader)
{
	u32 start;
	u32 i;

	reader->count = nz_count;
	reader->generation = nz_generation;
	reader->seq = nz_seq;
	reader->dropped = nz_dropped;
	reader->mount_nmissed = nz_mount_probe.nmissed;
	reader->umount_nmissed = nz_umount_probe.nmissed;
	reader->move_nmissed = nz_move_probe.nmissed;
	reader->fsmount_nmissed = nz_fsmount_probe.nmissed;
	reader->open_tree_nmissed = nz_open_tree_probe.nmissed;
	reader->mount_setattr_nmissed = nz_mount_setattr_probe.nmissed;
	reader->pivot_root_nmissed = nz_pivot_root_probe.nmissed;
	reader->ns_create_nmissed = nz_ns_create_probe.nmissed;
	reader->ns_set_nmissed = nz_ns_set_probe.nmissed;
	start = (nz_head + NZ_AUDIT_MAX_EVENTS - reader->count) %
		NZ_AUDIT_MAX_EVENTS;
	for (i = 0; i < reader->count; i++)
		reader->events[i] =
			nz_ring[(start + i) % NZ_AUDIT_MAX_EVENTS];
}

static void nz_snapshot(struct nz_reader *reader)
{
	unsigned long flags;
	u32 attempt;
	bool consistent = false;

	for (attempt = 0; attempt < 8; attempt++) {
		unsigned int seq = read_seqcount_begin(&nz_seqcount);

		nz_copy_ring(reader);
		if (!read_seqcount_retry(&nz_seqcount, seq)) {
			consistent = true;
			break;
		}
	}

	if (!consistent) {
		spin_lock_irqsave(&nz_lock, flags);
		nz_copy_ring(reader);
		spin_unlock_irqrestore(&nz_lock, flags);
		reader->snapshot_retries = 8;
		reader->snapshot_fallback = 1;
	} else {
		reader->snapshot_retries = attempt;
		reader->snapshot_fallback = 0;
	}
}

static void *nz_seq_start(struct seq_file *m, loff_t *pos)
{
	struct nz_reader *reader = m->private;

	if (*pos == 0)
		return SEQ_START_TOKEN;
	if (*pos > reader->count)
		return NULL;
	return &reader->events[*pos - 1];
}

static void *nz_seq_next(struct seq_file *m, void *v, loff_t *pos)
{
	struct nz_reader *reader = m->private;

	(*pos)++;
	if (*pos > reader->count)
		return NULL;
	return &reader->events[*pos - 1];
}

static void nz_seq_stop(struct seq_file *m, void *v)
{
}

static int nz_seq_show(struct seq_file *m, void *v)
{
	struct nz_reader *reader = m->private;
	const struct nz_audit_event *event;

	if (v == SEQ_START_TOKEN) {
		seq_printf(m,
			"abi_magic=0x%08x abi_version=%u record_size=%u max_events=%u path_max=%u dev_max=%u type_max=%u enabled=%u generation=%llu seq=%llu dropped=%llu buffered=%u mount_nmissed=%d umount_nmissed=%d move_nmissed=%d fsmount_nmissed=%d open_tree_nmissed=%d mount_setattr_nmissed=%d pivot_root_nmissed=%d ns_create_nmissed=%d ns_set_nmissed=%d snapshot_retries=%u snapshot_fallback=%u\n",
			NZ_AUDIT_ABI_MAGIC, NZ_AUDIT_ABI_VERSION,
			(unsigned int)sizeof(struct nz_audit_event),
			NZ_AUDIT_MAX_EVENTS, NZ_AUDIT_PATH_MAX,
			NZ_AUDIT_DEV_MAX, NZ_AUDIT_TYPE_MAX,
			READ_ONCE(nz_enabled) ? 1 : 0,
			(unsigned long long)reader->generation,
			(unsigned long long)reader->seq,
			(unsigned long long)reader->dropped,
			reader->count, reader->mount_nmissed,
			reader->umount_nmissed, reader->move_nmissed,
			reader->fsmount_nmissed, reader->open_tree_nmissed,
			reader->mount_setattr_nmissed,
			reader->pivot_root_nmissed,
			reader->ns_create_nmissed, reader->ns_set_nmissed,
			reader->snapshot_retries,
			reader->snapshot_fallback);
		return 0;
	}

	event = v;
	seq_printf(m,
		"seq=%llu ts_ns=%llu pid=%u tgid=%u uid=%u gid=%u euid=%u egid=%u fsuid=%u fsgid=%u op=%u flags=0x%x aux=0x%x usize=%u ret=%d ns_inode=%u ns_ptr=0x%llx target_ns_inode=%u target_ns_ptr=0x%llx mnt_id=%d mnt_id2=%d dfd=%d dfd2=%d fd=%d attr_set=0x%llx attr_clr=0x%llx attr_prop=0x%llx attr_userns_fd=%u str_flags=0x%x",
		(unsigned long long)event->seq,
		(unsigned long long)event->ts_ns,
		event->pid, event->tgid, event->uid, event->gid,
		event->euid, event->egid, event->fsuid, event->fsgid,
		event->op, event->flags, event->aux, event->usize,
		event->ret, event->mnt_ns_inode,
		(unsigned long long)event->mnt_ns_ptr,
		event->target_ns_inode,
		(unsigned long long)event->target_ns_ptr,
		event->mnt_id, event->mnt_id2,
		(int)event->dfd, (int)event->dfd2, (int)event->fd,
		(unsigned long long)event->attr_set,
		(unsigned long long)event->attr_clr,
		(unsigned long long)event->attr_propagation,
		event->attr_userns_fd, event->str_flags);
	nz_show_str(m, "dev", event->dev);
	nz_show_str(m, "type", event->type);
	nz_show_str(m, "path", event->path);
	nz_show_str(m, "path2", event->path2);
	nz_show_str(m, "comm", event->comm);
	seq_putc(m, '\n');
	return 0;
}

static const struct seq_operations nz_seq_ops = {
	.start = nz_seq_start,
	.next = nz_seq_next,
	.stop = nz_seq_stop,
	.show = nz_seq_show,
};

static int nz_audit_open(struct inode *inode, struct file *file)
{
	struct nz_reader *reader;
	struct seq_file *m;
	int ret;

	if (atomic_inc_return(&nz_open_count) > 1) {
		atomic_dec(&nz_open_count);
		return -EBUSY;
	}

	ret = seq_open(file, &nz_seq_ops);
	if (ret) {
		atomic_dec(&nz_open_count);
		return ret;
	}

	m = file->private_data;
	reader = kzalloc(sizeof(*reader), GFP_KERNEL);
	if (!reader) {
		seq_release(inode, file);
		atomic_dec(&nz_open_count);
		return -ENOMEM;
	}

	reader->events = kvzalloc(NZ_AUDIT_MAX_EVENTS *
				  sizeof(struct nz_audit_event), GFP_KERNEL);
	if (!reader->events) {
		kfree(reader);
		seq_release(inode, file);
		atomic_dec(&nz_open_count);
		return -ENOMEM;
	}

	m->private = reader;
	nz_snapshot(reader);
	return 0;
}

static int nz_audit_release(struct inode *inode, struct file *file)
{
	struct seq_file *m = file->private_data;
	struct nz_reader *reader = m ? m->private : NULL;

	if (reader) {
		kvfree(reader->events);
		kfree(reader);
	}
	atomic_dec(&nz_open_count);
	return seq_release(inode, file);
}

static ssize_t nz_audit_write(struct file *file, const char __user *ubuf,
			      size_t count, loff_t *ppos)
{
	char cmd[32];

	if (count == 0)
		return 0;
	if (count >= sizeof(cmd))
		return -EINVAL;
	if (copy_from_user(cmd, ubuf, count))
		return -EFAULT;
	cmd[count] = '\0';

	if (sysfs_streq(cmd, "on")) {
		WRITE_ONCE(nz_enabled, true);
		return count;
	}
	if (sysfs_streq(cmd, "off")) {
		WRITE_ONCE(nz_enabled, false);
		return count;
	}
	if (sysfs_streq(cmd, "clear")) {
		unsigned long flags;

		spin_lock_irqsave(&nz_lock, flags);
		write_seqcount_begin(&nz_seqcount);
		nz_head = 0;
		nz_count = 0;
		nz_seq = 0;
		nz_dropped = 0;
		nz_generation++;
		write_seqcount_end(&nz_seqcount);
		spin_unlock_irqrestore(&nz_lock, flags);
		return count;
	}

	return -EINVAL;
}

static const struct proc_ops nz_proc_ops = {
	.proc_open = nz_audit_open,
	.proc_read = seq_read,
	.proc_lseek = seq_lseek,
	.proc_release = nz_audit_release,
	.proc_write = nz_audit_write,
};

static int __init nz_audit_init(void)
{
	int ret;

	seqcount_init(&nz_seqcount);

	nz_proc = proc_create("neozygisk_mnt_audit", 0600, NULL, &nz_proc_ops);
	if (!nz_proc) {
		pr_err("neozygisk_mnt_audit: failed to create proc entry\n");
		return -ENOMEM;
	}

	ret = register_kretprobe(&nz_mount_probe);
	if (ret) {
		pr_err("neozygisk_mnt_audit: path_mount kretprobe failed: %d\n", ret);
		goto err_proc;
	}

	ret = register_kretprobe(&nz_umount_probe);
	if (ret) {
		pr_err("neozygisk_mnt_audit: path_umount kretprobe failed: %d\n", ret);
		goto err_mount;
	}

	ret = register_kretprobe(&nz_move_probe);
	if (ret) {
		pr_err("neozygisk_mnt_audit: move_mount kretprobe failed: %d\n", ret);
		goto err_umount;
	}

	ret = register_kretprobe(&nz_fsmount_probe);
	if (ret) {
		pr_err("neozygisk_mnt_audit: fsmount kretprobe failed: %d\n", ret);
		goto err_move;
	}

	ret = register_kretprobe(&nz_open_tree_probe);
	if (ret) {
		pr_err("neozygisk_mnt_audit: open_tree kretprobe failed: %d\n", ret);
		goto err_fsmount;
	}

	ret = register_kretprobe(&nz_mount_setattr_probe);
	if (ret) {
		pr_err("neozygisk_mnt_audit: mount_setattr kretprobe failed: %d\n", ret);
		goto err_open_tree;
	}

	ret = register_kretprobe(&nz_pivot_root_probe);
	if (ret) {
		pr_err("neozygisk_mnt_audit: pivot_root kretprobe failed: %d\n", ret);
		goto err_mount_setattr;
	}

	ret = register_kretprobe(&nz_ns_create_probe);
	if (ret) {
		pr_err("neozygisk_mnt_audit: copy_mnt_ns kretprobe failed: %d\n", ret);
		goto err_pivot_root;
	}

	ret = register_kretprobe(&nz_ns_set_probe);
	if (ret) {
		pr_err("neozygisk_mnt_audit: setns kretprobe failed: %d\n", ret);
		goto err_ns_create;
	}

	pr_info("neozygisk_mnt_audit: loaded, abi=%u control=/proc/neozygisk_mnt_audit\n",
		NZ_AUDIT_ABI_VERSION);
	return 0;

err_ns_create:
	unregister_kretprobe(&nz_ns_create_probe);
err_pivot_root:
	unregister_kretprobe(&nz_pivot_root_probe);
err_mount_setattr:
	unregister_kretprobe(&nz_mount_setattr_probe);
err_open_tree:
	unregister_kretprobe(&nz_open_tree_probe);
err_fsmount:
	unregister_kretprobe(&nz_fsmount_probe);
err_move:
	unregister_kretprobe(&nz_move_probe);
err_umount:
	unregister_kretprobe(&nz_umount_probe);
err_mount:
	unregister_kretprobe(&nz_mount_probe);
err_proc:
	proc_remove(nz_proc);
	return ret;
}

static void __exit nz_audit_exit(void)
{
	unregister_kretprobe(&nz_ns_set_probe);
	unregister_kretprobe(&nz_ns_create_probe);
	unregister_kretprobe(&nz_pivot_root_probe);
	unregister_kretprobe(&nz_mount_setattr_probe);
	unregister_kretprobe(&nz_open_tree_probe);
	unregister_kretprobe(&nz_fsmount_probe);
	unregister_kretprobe(&nz_move_probe);
	unregister_kretprobe(&nz_umount_probe);
	unregister_kretprobe(&nz_mount_probe);
	proc_remove(nz_proc);
	pr_info("neozygisk_mnt_audit: unloaded\n");
}

module_init(nz_audit_init);
module_exit(nz_audit_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Saran");
MODULE_DESCRIPTION("NeoZygisk read-only mount audit module");
MODULE_VERSION("0.5");
