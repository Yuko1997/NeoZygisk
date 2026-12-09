/* SPDX-License-Identifier: GPL-2.0-only */
#include <linux/binfmts.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/kdev_t.h>
#include <linux/kprobes.h>
#include <linux/net.h>
#include <linux/sched.h>
#include <linux/socket.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include <mount.h>
#include <net/sock.h>

#include "argus_internal.h"

#if IS_ENABLED(CONFIG_ANDROID_BINDER_IPC)
#include <binder_internal.h>
#endif

struct argus_file_ctx {
	struct file *file;
};

struct argus_mmap_ctx {
	struct file *file;
	unsigned long prot;
	unsigned long flags;
};

struct argus_bprm_ctx {
	struct linux_binprm *bprm;
};

struct argus_ptrace_ctx {
	struct task_struct *child;
	unsigned int mode;
};

struct argus_kill_ctx {
	struct task_struct *target;
	int sig;
};

struct argus_socket_ctx {
	struct socket *sock;
	int addrlen;
	u8 addr[ARGUS_SOCKADDR_MAX];
};

static struct kretprobe argus_file_open_probe;
static struct kretprobe argus_mmap_file_probe;
static struct kretprobe argus_bprm_check_probe;
static struct kretprobe argus_ptrace_probe;
static struct kretprobe argus_kill_probe;
static struct kretprobe argus_socket_connect_probe;
static struct tracepoint *argus_binder_tp;
static bool argus_file_open_registered;
static bool argus_mmap_file_registered;
static bool argus_bprm_check_registered;
static bool argus_ptrace_registered;
static bool argus_kill_registered;
static bool argus_socket_connect_registered;

static bool argus_semantic_precheck(u16 type, u16 action)
{
	u32 uid = from_kuid_munged(&init_user_ns, current_uid());
	u32 tgid = task_tgid_nr(current);

	return argus_event_precheck(type, action, uid, tgid);
}

static u64 argus_file_dev(struct file *file)
{
	if (!file || !file->f_inode || !file->f_inode->i_sb)
		return 0;
	return huge_encode_dev(file->f_inode->i_sb->s_dev);
}

static u64 argus_file_ino(struct file *file)
{
	if (!file || !file->f_inode)
		return 0;
	return file->f_inode->i_ino;
}

static u32 argus_file_mnt_id(struct file *file)
{
	if (!file || !file->f_path.mnt)
		return 0;
	return real_mount(file->f_path.mnt)->mnt_id;
}

static void argus_emit_semantic_file(u16 action, struct file *file, u32 op,
				     u32 flags)
{
	struct argus_file_info info = {};
	struct argus_hdr hdr;

	if (!file || !file->f_inode)
		return;

	info.dev = argus_file_dev(file);
	info.ino = argus_file_ino(file);
	info.mnt_id = argus_file_mnt_id(file);
	info.op = op;
	info.flags = flags;
	info.mode = file->f_inode->i_mode;

	argus_hdr_current(&hdr, ARGUS_CAT_FILE, action);
	hdr.flags = ARGUS_EVF_SEMANTIC;
	argus_emit(&hdr, &info, sizeof(info), NULL, 0, true);
}

static void argus_emit_semantic_mmap(struct file *file, unsigned long prot,
				     unsigned long flags)
{
	struct argus_mmap_info info = {};
	struct argus_hdr hdr;

	if (!file || !file->f_inode)
		return;

	info.dev = argus_file_dev(file);
	info.ino = argus_file_ino(file);
	info.prot = prot;
	info.flags = flags;
	info.fd = -1;

	argus_hdr_current(&hdr, ARGUS_CAT_FILE, ARGUS_ACT_FILE_MMAP);
	hdr.flags = ARGUS_EVF_SEMANTIC;
	argus_emit(&hdr, &info, sizeof(info), NULL, 0, true);
}

static int argus_file_open_entry(struct kretprobe_instance *ri,
				 struct pt_regs *regs)
{
	struct argus_file_ctx *ctx = (struct argus_file_ctx *)ri->data;
	struct file *file = (struct file *)regs->regs[0];

	if (!argus_semantic_precheck(ARGUS_CAT_FILE, ARGUS_ACT_FILE_OPEN))
		return 1;
	ctx->file = file;
	return 0;
}

static int argus_file_open_ret(struct kretprobe_instance *ri,
			       struct pt_regs *regs)
{
	struct argus_file_ctx *ctx = (struct argus_file_ctx *)ri->data;

	if (regs->regs[0] == 0 && ctx->file)
		argus_emit_semantic_file(ARGUS_ACT_FILE_OPEN, ctx->file,
					 ARGUS_FILE_OP_OPEN,
					 ctx->file->f_flags);
	return 0;
}

static int argus_mmap_file_entry(struct kretprobe_instance *ri,
				 struct pt_regs *regs)
{
	struct argus_mmap_ctx *ctx = (struct argus_mmap_ctx *)ri->data;

	if (!argus_semantic_precheck(ARGUS_CAT_FILE, ARGUS_ACT_FILE_MMAP))
		return 1;
	ctx->file = (struct file *)regs->regs[0];
	ctx->prot = regs->regs[1];
	ctx->flags = regs->regs[2];
	return 0;
}

static int argus_mmap_file_ret(struct kretprobe_instance *ri,
			       struct pt_regs *regs)
{
	struct argus_mmap_ctx *ctx = (struct argus_mmap_ctx *)ri->data;

	if (regs->regs[0] == 0)
		argus_emit_semantic_mmap(ctx->file, ctx->prot, ctx->flags);
	return 0;
}

static int argus_bprm_check_entry(struct kretprobe_instance *ri,
				  struct pt_regs *regs)
{
	struct argus_bprm_ctx *ctx = (struct argus_bprm_ctx *)ri->data;

	if (!argus_semantic_precheck(ARGUS_CAT_EXEC, ARGUS_ACT_EXEC_IMAGE))
		return 1;
	ctx->bprm = (struct linux_binprm *)regs->regs[0];
	return 0;
}

static int argus_bprm_check_ret(struct kretprobe_instance *ri,
				struct pt_regs *regs)
{
	struct argus_bprm_ctx *ctx = (struct argus_bprm_ctx *)ri->data;
	struct argus_proc_info info = {};
	struct argus_tlv_cursor tlv;
	struct argus_hdr hdr;
	u8 tlv_buf[320];
	u32 flags = ARGUS_EVF_SEMANTIC;
	char path[ARGUS_PATH_MAX] = {};

	if (regs->regs[0] != 0 || !ctx->bprm)
		return 0;
	if (ctx->bprm->filename) {
		if (strscpy(path, ctx->bprm->filename, sizeof(path)) < 0)
			flags |= ARGUS_EVF_TRUNCATED;
	}
	if (path[0] && !argus_path_allowed(path))
		return 0;
	argus_tlv_reset(&tlv, tlv_buf, sizeof(tlv_buf));
	if (path[0])
		argus_tlv_add_string(&tlv, ARGUS_TLV_EXE, path);

	argus_hdr_current(&hdr, ARGUS_CAT_EXEC, ARGUS_ACT_EXEC_IMAGE);
	hdr.flags = flags;
	argus_emit(&hdr, &info, sizeof(info), tlv_buf, tlv.len, true);
	return 0;
}

static int argus_ptrace_entry(struct kretprobe_instance *ri,
			      struct pt_regs *regs)
{
	struct argus_ptrace_ctx *ctx = (struct argus_ptrace_ctx *)ri->data;

	if (!argus_semantic_precheck(ARGUS_CAT_PROC, ARGUS_ACT_PROC_PTRACE))
		return 1;
	ctx->child = (struct task_struct *)regs->regs[0];
	ctx->mode = (unsigned int)regs->regs[1];
	return 0;
}

static int argus_ptrace_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct argus_ptrace_ctx *ctx = (struct argus_ptrace_ctx *)ri->data;
	struct argus_ptrace_info info = {};
	struct argus_hdr hdr;

	if (regs->regs[0] != 0 || !ctx->child)
		return 0;
	info.target_pid = task_pid_nr(ctx->child);
	info.target_tgid = task_tgid_nr(ctx->child);
	info.request = ctx->mode;

	argus_hdr_current(&hdr, ARGUS_CAT_PROC, ARGUS_ACT_PROC_PTRACE);
	hdr.flags = ARGUS_EVF_SEMANTIC;
	argus_emit(&hdr, &info, sizeof(info), NULL, 0, true);
	return 0;
}

static int argus_kill_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct argus_kill_ctx *ctx = (struct argus_kill_ctx *)ri->data;

	if (!argus_semantic_precheck(ARGUS_CAT_PROC, ARGUS_ACT_PROC_KILL))
		return 1;
	ctx->target = (struct task_struct *)regs->regs[0];
	ctx->sig = (int)regs->regs[2];
	return 0;
}

static int argus_kill_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct argus_kill_ctx *ctx = (struct argus_kill_ctx *)ri->data;
	struct argus_kill_info info = {};
	struct argus_hdr hdr;

	if (regs->regs[0] != 0 || !ctx->target)
		return 0;
	info.target_pid = task_pid_nr(ctx->target);
	info.target_tgid = task_tgid_nr(ctx->target);
	info.sig = ctx->sig;

	argus_hdr_current(&hdr, ARGUS_CAT_PROC, ARGUS_ACT_PROC_KILL);
	hdr.flags = ARGUS_EVF_SEMANTIC;
	argus_emit(&hdr, &info, sizeof(info), NULL, 0, true);
	return 0;
}

static int argus_socket_connect_entry(struct kretprobe_instance *ri,
				      struct pt_regs *regs)
{
	struct argus_socket_ctx *ctx = (struct argus_socket_ctx *)ri->data;
	struct socket *sock = (struct socket *)regs->regs[0];
	const void *addr = (const void *)regs->regs[1];
	int addrlen = (int)regs->regs[2];

	if (!argus_semantic_precheck(ARGUS_CAT_NET, ARGUS_ACT_NET_CONNECT))
		return 1;
	ctx->sock = sock;
	ctx->addrlen = (addr && addrlen > 0) ? addrlen : 0;
	if (addr && addrlen > 0) {
		if (addrlen > (int)sizeof(ctx->addr)) {
			addrlen = (int)sizeof(ctx->addr);
			ctx->addrlen = -addrlen - 1;
		}
		memcpy(ctx->addr, addr, min_t(int, addrlen, sizeof(ctx->addr)));
	}
	return 0;
}

static int argus_socket_connect_ret(struct kretprobe_instance *ri,
				    struct pt_regs *regs)
{
	struct argus_socket_ctx *ctx = (struct argus_socket_ctx *)ri->data;
	struct argus_socket_info info = {};
	struct argus_tlv_cursor tlv;
	struct argus_hdr hdr;
	u8 tlv_buf[192];
	u32 flags = ARGUS_EVF_SEMANTIC;
	int addrlen;

	if (regs->regs[0] != 0 || !ctx->sock)
		return 0;
	addrlen = ctx->addrlen;
	if (addrlen < 0) {
		addrlen = -addrlen - 1;
		flags |= ARGUS_EVF_TRUNCATED;
	}
	if (addrlen < 0)
		addrlen = 0;
	info.family = ctx->sock->sk ? ctx->sock->sk->sk_family : 0;
	info.type = ctx->sock->type;
	info.protocol = ctx->sock->sk ? ctx->sock->sk->sk_protocol : 0;
	info.addr_len = addrlen;

	argus_tlv_reset(&tlv, tlv_buf, sizeof(tlv_buf));
	if (addrlen > 0)
		argus_tlv_add(&tlv, ARGUS_TLV_SOCKADDR, ctx->addr, addrlen);

	argus_hdr_current(&hdr, ARGUS_CAT_NET, ARGUS_ACT_NET_CONNECT);
	hdr.flags = flags;
	argus_emit(&hdr, &info, sizeof(info), tlv_buf, tlv.len, true);
	return 0;
}

#if IS_ENABLED(CONFIG_ANDROID_BINDER_IPC)
static void argus_on_binder_transaction(void *data, bool reply,
					struct binder_transaction *txn,
					struct binder_node *target_node)
{
	struct argus_binder_info info = {};
	struct argus_hdr hdr;
	u16 action;

	(void)data;
	if (!txn || !atomic_read(&argus_running))
		return;

	action = reply ? ARGUS_ACT_IPC_BINDER_REPLY : ARGUS_ACT_IPC_BINDER_TX;
	if (!argus_semantic_precheck(ARGUS_CAT_IPC, action))
		return;

	info.debug_id = txn->debug_id;
	info.code = txn->code;
	info.flags = txn->flags;
	info.target_handle = target_node ? target_node->debug_id : 0;
	info.to_proc = txn->to_proc ? txn->to_proc->pid : 0;
	info.to_thread = txn->to_thread ? txn->to_thread->pid : 0;
	info.reply = reply;

	argus_hdr_current(&hdr, ARGUS_CAT_IPC, action);
	hdr.flags = ARGUS_EVF_SEMANTIC;
	argus_emit(&hdr, &info, sizeof(info), NULL, 0, true);
}
#endif

static void argus_kretprobe_init(struct kretprobe *probe, const char *symbol,
				 kretprobe_handler_t entry,
				 kretprobe_handler_t handler, size_t data_size)
{
	memset(probe, 0, sizeof(*probe));
	probe->kp.symbol_name = symbol;
	probe->entry_handler = entry;
	probe->handler = handler;
	probe->data_size = data_size;
	probe->maxactive = 128;
}

static void argus_try_register(struct kretprobe *probe, bool *registered)
{
	int ret = register_kretprobe(probe);

	if (ret) {
		argus_stat_inc(ARGUS_STAT_PROBE_FAIL);
		pr_warn("argusdroid: kretprobe %s failed: %d\n",
			probe->kp.symbol_name, ret);
		return;
	}
	*registered = true;
}

int argus_semantic_register(void)
{
	argus_kretprobe_init(&argus_file_open_probe, "security_file_open",
			     argus_file_open_entry, argus_file_open_ret,
			     sizeof(struct argus_file_ctx));
	argus_kretprobe_init(&argus_mmap_file_probe, "security_mmap_file",
			     argus_mmap_file_entry, argus_mmap_file_ret,
			     sizeof(struct argus_mmap_ctx));
	argus_kretprobe_init(&argus_bprm_check_probe, "security_bprm_check",
			     argus_bprm_check_entry, argus_bprm_check_ret,
			     sizeof(struct argus_bprm_ctx));
	argus_kretprobe_init(&argus_ptrace_probe, "security_ptrace_access_check",
			     argus_ptrace_entry, argus_ptrace_ret,
			     sizeof(struct argus_ptrace_ctx));
	argus_kretprobe_init(&argus_kill_probe, "security_task_kill",
			     argus_kill_entry, argus_kill_ret,
			     sizeof(struct argus_kill_ctx));
	argus_kretprobe_init(&argus_socket_connect_probe,
			     "security_socket_connect",
			     argus_socket_connect_entry,
			     argus_socket_connect_ret,
			     sizeof(struct argus_socket_ctx));

	argus_try_register(&argus_file_open_probe, &argus_file_open_registered);
	argus_try_register(&argus_mmap_file_probe, &argus_mmap_file_registered);
	argus_try_register(&argus_bprm_check_probe, &argus_bprm_check_registered);
	argus_try_register(&argus_ptrace_probe, &argus_ptrace_registered);
	argus_try_register(&argus_kill_probe, &argus_kill_registered);
	argus_try_register(&argus_socket_connect_probe,
			   &argus_socket_connect_registered);

#if IS_ENABLED(CONFIG_ANDROID_BINDER_IPC)
	if (argus_tracepoint_register(&argus_binder_tp, "binder_transaction",
				      argus_on_binder_transaction)) {
		argus_stat_inc(ARGUS_STAT_PROBE_FAIL);
		pr_warn("argusdroid: binder_transaction tracepoint unavailable\n");
	}
#endif
	return 0;
}

void argus_semantic_unregister(void)
{
	if (argus_socket_connect_registered) {
		unregister_kretprobe(&argus_socket_connect_probe);
		argus_socket_connect_registered = false;
	}
	if (argus_kill_registered) {
		unregister_kretprobe(&argus_kill_probe);
		argus_kill_registered = false;
	}
	if (argus_ptrace_registered) {
		unregister_kretprobe(&argus_ptrace_probe);
		argus_ptrace_registered = false;
	}
	if (argus_bprm_check_registered) {
		unregister_kretprobe(&argus_bprm_check_probe);
		argus_bprm_check_registered = false;
	}
	if (argus_mmap_file_registered) {
		unregister_kretprobe(&argus_mmap_file_probe);
		argus_mmap_file_registered = false;
	}
	if (argus_file_open_registered) {
		unregister_kretprobe(&argus_file_open_probe);
		argus_file_open_registered = false;
	}

#if IS_ENABLED(CONFIG_ANDROID_BINDER_IPC)
	argus_tracepoint_unregister(&argus_binder_tp,
				    argus_on_binder_transaction);
#endif
}
