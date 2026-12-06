// SPDX-License-Identifier: GPL-2.0
/*
 * NeoZygisk mount audit LKM.
 *
 * Read-only observation of mount topology changes:
 *   path_mount(), path_umount(), __arm64_sys_move_mount(),
 *   __arm64_sys_fsmount().
 *
 * Events are written to a bounded ring buffer from kretprobe context and
 * exposed through /proc/neozygisk_mnt_audit. The module never changes a mount
 * namespace and never holds or forwards namespace FDs.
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

#define NZ_AUDIT_ABI_MAGIC 0x4E5A4D41u /* "NZMA" */
#define NZ_AUDIT_ABI_VERSION 4u
#define NZ_AUDIT_MAX_EVENTS 4096
#define NZ_AUDIT_MAXACTIVE 128

enum nz_audit_op {
	NZ_OP_MOUNT = 1,
	NZ_OP_UMOUNT = 2,
	NZ_OP_MOVE = 3,
	NZ_OP_FSMOUNT = 4,
	NZ_OP_OPEN_TREE = 5,
	NZ_OP_MOUNT_SETATTR = 6,
};

struct nz_audit_event {
	u64 seq;
	u64 ts_ns;
	u64 mnt_ns_ptr;
	u32 pid;
	u32 tgid;
	u32 uid;
	u32 gid;
	u32 mnt_ns_inode;
	u32 op;
	u32 flags;
	u32 aux;
	s32 ret;
	char comm[TASK_COMM_LEN];
};

struct nz_probe_data {
	u64 ts_ns;
	u64 mnt_ns_ptr;
	u32 pid;
	u32 tgid;
	u32 uid;
	u32 gid;
	u32 mnt_ns_inode;
	u32 flags;
	u32 aux;
	char comm[TASK_COMM_LEN];
};

struct nz_reader {
	struct nz_audit_event *events;
	u32 count;
	u64 seq;
	u64 dropped;
	int mount_nmissed;
	int umount_nmissed;
	int move_nmissed;
	int fsmount_nmissed;
	int open_tree_nmissed;
	int mount_setattr_nmissed;
	u32 snapshot_retries;
	u32 snapshot_incomplete;
};

static struct nz_audit_event nz_ring[NZ_AUDIT_MAX_EVENTS];
static u32 nz_head;
static u32 nz_tail;
static u32 nz_count;
static u64 nz_seq;
static u64 nz_dropped;
static DEFINE_SPINLOCK(nz_lock);
static seqcount_t nz_seqcount;

static bool nz_enabled = true;
module_param_named(enable, nz_enabled, bool, 0644);
MODULE_PARM_DESC(enable, "Enable mount audit events (default: true)");

static struct proc_dir_entry *nz_proc;
static atomic_t nz_open_count = ATOMIC_INIT(0);

static void nz_emit(u32 op, const struct nz_probe_data *data, s32 ret)
{
	unsigned long flags;
	struct nz_audit_event *event;

	if (!READ_ONCE(nz_enabled))
		return;

	spin_lock_irqsave(&nz_lock, flags);
	write_seqcount_begin(&nz_seqcount);

	if (nz_count == NZ_AUDIT_MAX_EVENTS) {
		nz_tail = (nz_tail + 1) % NZ_AUDIT_MAX_EVENTS;
		nz_count--;
		nz_dropped++;
	}

	event = &nz_ring[nz_head];
	event->seq = ++nz_seq;
	event->ts_ns = data->ts_ns;
	event->mnt_ns_ptr = data->mnt_ns_ptr;
	event->pid = data->pid;
	event->tgid = data->tgid;
	event->uid = data->uid;
	event->gid = data->gid;
	event->mnt_ns_inode = data->mnt_ns_inode;
	event->op = op;
	event->flags = data->flags;
	event->aux = data->aux;
	event->ret = ret;
	memcpy(event->comm, data->comm, TASK_COMM_LEN);

	nz_head = (nz_head + 1) % NZ_AUDIT_MAX_EVENTS;
	nz_count++;

	write_seqcount_end(&nz_seqcount);
	spin_unlock_irqrestore(&nz_lock, flags);
}

static void nz_fill_common(struct nz_probe_data *data, unsigned long flags,
			   unsigned long aux)
{
	struct nsproxy *nsproxy = current->nsproxy;

	data->ts_ns = ktime_get_ns();
	data->pid = current->pid;
	data->tgid = current->tgid;
	data->uid = from_kuid_munged(&init_user_ns, current_uid());
	data->gid = from_kgid_munged(&init_user_ns, current_gid());
	data->flags = (u32)flags;
	data->aux = (u32)aux;
	if (nsproxy && nsproxy->mnt_ns) {
		data->mnt_ns_ptr = (u64)(uintptr_t)nsproxy->mnt_ns;
		data->mnt_ns_inode = nsproxy->mnt_ns->ns.inum;
	} else {
		data->mnt_ns_ptr = 0;
		data->mnt_ns_inode = 0;
	}
	strscpy(data->comm, current->comm, sizeof(data->comm));
}

#ifdef CONFIG_ARM64
#define NZ_ARG(r, n) ((r)->regs[(n)])
#else
#error "This module currently targets arm64 only"
#endif

static int nz_mount_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nz_probe_data *data = (struct nz_probe_data *)ri->data;

	/* path_mount(dev_name, path, type_page, flags, data) */
	nz_fill_common(data, NZ_ARG(regs, 3), 0);
	return 0;
}

static int nz_mount_return(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nz_probe_data *data = (struct nz_probe_data *)ri->data;

	nz_emit(NZ_OP_MOUNT, data, (s32)regs_return_value(regs));
	return 0;
}

static int nz_umount_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nz_probe_data *data = (struct nz_probe_data *)ri->data;

	/* path_umount(path, flags) */
	nz_fill_common(data, NZ_ARG(regs, 1), 0);
	return 0;
}

static int nz_umount_return(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nz_probe_data *data = (struct nz_probe_data *)ri->data;

	nz_emit(NZ_OP_UMOUNT, data, (s32)regs_return_value(regs));
	return 0;
}

static int nz_move_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nz_probe_data *data = (struct nz_probe_data *)ri->data;
	struct pt_regs *sys = (struct pt_regs *)(uintptr_t)NZ_ARG(regs, 0);

	/* move_mount(from_dfd, from_path, to_dfd, to_path, flags) */
	nz_fill_common(data, NZ_ARG(sys, 4), 0);
	return 0;
}

static int nz_move_return(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nz_probe_data *data = (struct nz_probe_data *)ri->data;

	nz_emit(NZ_OP_MOVE, data, (s32)regs_return_value(regs));
	return 0;
}

static int nz_fsmount_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nz_probe_data *data = (struct nz_probe_data *)ri->data;
	struct pt_regs *sys = (struct pt_regs *)(uintptr_t)NZ_ARG(regs, 0);

	/* fsmount(fs_fd, flags, ms_flags) */
	nz_fill_common(data, NZ_ARG(sys, 1), NZ_ARG(sys, 2));
	return 0;
}

static int nz_fsmount_return(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nz_probe_data *data = (struct nz_probe_data *)ri->data;

	nz_emit(NZ_OP_FSMOUNT, data, (s32)regs_return_value(regs));
	return 0;
}

static int nz_open_tree_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nz_probe_data *data = (struct nz_probe_data *)ri->data;
	struct pt_regs *sys = (struct pt_regs *)(uintptr_t)NZ_ARG(regs, 0);

	/* open_tree(dfd, filename, flags) */
	nz_fill_common(data, NZ_ARG(sys, 2), 0);
	return 0;
}

static int nz_open_tree_return(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct nz_probe_data *data = (struct nz_probe_data *)ri->data;

	nz_emit(NZ_OP_OPEN_TREE, data, (s32)regs_return_value(regs));
	return 0;
}

static int nz_mount_setattr_entry(struct kretprobe_instance *ri,
				  struct pt_regs *regs)
{
	struct nz_probe_data *data = (struct nz_probe_data *)ri->data;
	struct pt_regs *sys = (struct pt_regs *)(uintptr_t)NZ_ARG(regs, 0);

	/* mount_setattr(dfd, path, flags, uattr, usize) */
	nz_fill_common(data, NZ_ARG(sys, 2), NZ_ARG(sys, 4));
	return 0;
}

static int nz_mount_setattr_return(struct kretprobe_instance *ri,
				   struct pt_regs *regs)
{
	struct nz_probe_data *data = (struct nz_probe_data *)ri->data;

	nz_emit(NZ_OP_MOUNT_SETATTR, data, (s32)regs_return_value(regs));
	return 0;
}

static struct kretprobe nz_mount_probe = {
	.kp.symbol_name = "path_mount",
	.entry_handler = nz_mount_entry,
	.handler = nz_mount_return,
	.data_size = sizeof(struct nz_probe_data),
	.maxactive = NZ_AUDIT_MAXACTIVE,
};

static struct kretprobe nz_umount_probe = {
	.kp.symbol_name = "path_umount",
	.entry_handler = nz_umount_entry,
	.handler = nz_umount_return,
	.data_size = sizeof(struct nz_probe_data),
	.maxactive = NZ_AUDIT_MAXACTIVE,
};

static struct kretprobe nz_move_probe = {
	.kp.symbol_name = "__arm64_sys_move_mount",
	.entry_handler = nz_move_entry,
	.handler = nz_move_return,
	.data_size = sizeof(struct nz_probe_data),
	.maxactive = NZ_AUDIT_MAXACTIVE,
};

static struct kretprobe nz_fsmount_probe = {
	.kp.symbol_name = "__arm64_sys_fsmount",
	.entry_handler = nz_fsmount_entry,
	.handler = nz_fsmount_return,
	.data_size = sizeof(struct nz_probe_data),
	.maxactive = NZ_AUDIT_MAXACTIVE,
};

static struct kretprobe nz_open_tree_probe = {
	.kp.symbol_name = "__arm64_sys_open_tree",
	.entry_handler = nz_open_tree_entry,
	.handler = nz_open_tree_return,
	.data_size = sizeof(struct nz_probe_data),
	.maxactive = NZ_AUDIT_MAXACTIVE,
};

static struct kretprobe nz_mount_setattr_probe = {
	.kp.symbol_name = "__arm64_sys_mount_setattr",
	.entry_handler = nz_mount_setattr_entry,
	.handler = nz_mount_setattr_return,
	.data_size = sizeof(struct nz_probe_data),
	.maxactive = NZ_AUDIT_MAXACTIVE,
};

static void nz_copy_ring(struct nz_reader *reader)
{
	u32 start;
	u32 i;

	reader->count = nz_count;
	reader->seq = nz_seq;
	reader->dropped = nz_dropped;
	reader->mount_nmissed = nz_mount_probe.nmissed;
	reader->umount_nmissed = nz_umount_probe.nmissed;
	reader->move_nmissed = nz_move_probe.nmissed;
	reader->fsmount_nmissed = nz_fsmount_probe.nmissed;
	reader->open_tree_nmissed = nz_open_tree_probe.nmissed;
	reader->mount_setattr_nmissed = nz_mount_setattr_probe.nmissed;
	start = (nz_head + NZ_AUDIT_MAX_EVENTS - reader->count) %
		NZ_AUDIT_MAX_EVENTS;
	for (i = 0; i < reader->count; i++)
		reader->events[i] =
			nz_ring[(start + i) % NZ_AUDIT_MAX_EVENTS];
}

static void *nz_seq_start(struct seq_file *m, loff_t *pos)
{
	struct nz_reader *reader = m->private;

	if (*pos == 0) {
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
			reader->snapshot_incomplete = 1;
		} else {
			reader->snapshot_retries = attempt;
			reader->snapshot_incomplete = 0;
		}
	}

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
			"abi_magic=0x%08x abi_version=%u record_size=%u max_events=%u enabled=%u seq=%llu dropped=%llu buffered=%u mount_nmissed=%d umount_nmissed=%d move_nmissed=%d fsmount_nmissed=%d open_tree_nmissed=%d mount_setattr_nmissed=%d snapshot_retries=%u snapshot_incomplete=%u\n",
			NZ_AUDIT_ABI_MAGIC, NZ_AUDIT_ABI_VERSION,
			(unsigned int)sizeof(struct nz_audit_event),
			NZ_AUDIT_MAX_EVENTS, READ_ONCE(nz_enabled) ? 1 : 0,
			(unsigned long long)reader->seq,
			(unsigned long long)reader->dropped,
			reader->count, reader->mount_nmissed,
			reader->umount_nmissed, reader->move_nmissed,
			reader->fsmount_nmissed, reader->open_tree_nmissed,
			reader->mount_setattr_nmissed,
			reader->snapshot_retries,
			reader->snapshot_incomplete);
		return 0;
	}

	event = v;
	seq_printf(m,
		"seq=%llu ts_ns=%llu pid=%u tgid=%u uid=%u gid=%u op=%u flags=0x%x aux=0x%x ret=%d ns_inode=%u ns_ptr=0x%llx comm=%s\n",
		(unsigned long long)event->seq,
		(unsigned long long)event->ts_ns,
		event->pid, event->tgid, event->uid, event->gid,
		event->op, event->flags, event->aux, event->ret,
		event->mnt_ns_inode,
		(unsigned long long)event->mnt_ns_ptr,
		event->comm);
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
		nz_tail = 0;
		nz_count = 0;
		nz_seq = 0;
		nz_dropped = 0;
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

	pr_info("neozygisk_mnt_audit: loaded, abi=%u control=/proc/neozygisk_mnt_audit\n",
		NZ_AUDIT_ABI_VERSION);
	return 0;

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
MODULE_VERSION("0.4");
