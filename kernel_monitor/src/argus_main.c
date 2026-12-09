/* SPDX-License-Identifier: GPL-2.0-only */
#include <linux/errno.h>
#include <linux/init.h>
#include <linux/kstrtox.h>
#include <linux/module.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/tracepoint.h>

#include "argus_internal.h"

struct argus_config argus_cfg;
DEFINE_MUTEX(argus_config_lock);
struct argus_cpu_ring *argus_rings;
struct argus_cpu_stats __percpu *argus_stats;
DECLARE_WAIT_QUEUE_HEAD(argus_read_wait);
atomic64_t argus_seq = ATOMIC64_INIT(0);
atomic_t argus_syscall_seq = ATOMIC_INIT(0);
atomic_t argus_running = ATOMIC_INIT(0);
atomic_t argus_reader_open = ATOMIC_INIT(0);

u32 argus_ring_slots = ARGUS_DEFAULT_RING_SLOTS;
u32 argus_slot_size = ARGUS_DEFAULT_SLOT_SIZE;

module_param_named(ring_slots, argus_ring_slots, uint, 0444);
MODULE_PARM_DESC(ring_slots, "Per-CPU ring slots (default 2048)");
module_param_named(slot_size, argus_slot_size, uint, 0444);
MODULE_PARM_DESC(slot_size, "Bytes per ring slot (default 1024)");

static struct proc_dir_entry *argus_stream_entry;
static struct proc_dir_entry *argus_ctl_entry;

static bool argus_is_running(void)
{
	return atomic_read(&argus_running) != 0;
}

void argus_config_reset(void)
{
	memset(&argus_cfg, 0, sizeof(argus_cfg));
	argus_cfg.sample = 1;
}

int argus_config_validate(void)
{
	if (!argus_cfg.uids.count && !argus_cfg.pids.count)
		return -EINVAL;
	if (!argus_cfg.event_mask)
		return -EINVAL;
	if (!argus_cfg_any_action())
		return -EINVAL;
	if (argus_cfg.sample < 1 || argus_cfg.sample > 1024)
		return -EINVAL;
	return 0;
}

static void argus_hdr_identity(struct argus_hdr *hdr, struct task_struct *task)
{
	if (!task)
		task = current;

	hdr->pid = task_pid_nr(task);
	hdr->tgid = task_tgid_nr(task);
	hdr->ppid = task_ppid_nr(task);
	hdr->uid = from_kuid_munged(&init_user_ns, task_uid(task));
	hdr->gid = from_kgid_munged(&init_user_ns, task_cred_xxx(task, gid));
	/*
	 * P0 leaves this to userspace, which can read the stable
	 * /proc/<pid>/ns/mnt inode without pulling fs internals into the LKM.
	 */
	hdr->mnt_ns_inode = 0;
	get_task_comm(hdr->comm, task);
}

void argus_hdr_current(struct argus_hdr *hdr, u16 type, u16 action)
{
	memset(hdr, 0, sizeof(*hdr));
	hdr->type = type;
	hdr->action = action;
	argus_hdr_identity(hdr, current);
}

void argus_hdr_task(struct argus_hdr *hdr, struct task_struct *task, u16 type,
		    u16 action)
{
	memset(hdr, 0, sizeof(*hdr));
	hdr->type = type;
	hdr->action = action;
	argus_hdr_identity(hdr, task);
}

static int argus_start_locked(void)
{
	int ret;

	if (argus_is_running())
		return -EBUSY;

	ret = argus_config_validate();
	if (ret)
		return ret;

	ret = argus_proc_register();
	if (ret)
		return ret;

	ret = argus_syscall_register();
	if (ret)
		goto err_proc;

	argus_semantic_register();
	atomic_set(&argus_running, 1);
	pr_info("argusdroid: capture started\n");
	return 0;

err_proc:
	argus_proc_unregister();
	tracepoint_synchronize_unregister();
	return ret;
}

static int argus_stop_locked(void)
{
	if (!atomic_xchg(&argus_running, 0))
		return 0;

	argus_semantic_unregister();
	argus_syscall_unregister();
	argus_proc_unregister();
	tracepoint_synchronize_unregister();
	argus_syscall_state_clear();
	wake_up_interruptible_all(&argus_read_wait);
	pr_info("argusdroid: capture stopped\n");
	return 0;
}

int argus_start(void)
{
	int ret;

	mutex_lock(&argus_config_lock);
	ret = argus_start_locked();
	mutex_unlock(&argus_config_lock);
	return ret;
}

int argus_stop(void)
{
	int ret;

	mutex_lock(&argus_config_lock);
	ret = argus_stop_locked();
	mutex_unlock(&argus_config_lock);
	return ret;
}

static int argus_parse_hex_mask(const char *text, u64 mask[ARGUS_SYSCALL_WORDS])
{
	size_t len;
	size_t i;

	memset(mask, 0, ARGUS_SYSCALL_WORDS * sizeof(mask[0]));
	if (!text)
		return -EINVAL;
	if (!strncmp(text, "0x", 2) || !strncmp(text, "0X", 2))
		text += 2;
	len = strlen(text);
	if (!len || len > ARGUS_SYSCALL_BITS / 4)
		return -EINVAL;

	for (i = 0; i < len; i++) {
		unsigned int digit;
		unsigned int bit_base = (len - 1 - i) * 4;
		unsigned int bit;

		if (text[i] >= '0' && text[i] <= '9')
			digit = text[i] - '0';
		else if (text[i] >= 'a' && text[i] <= 'f')
			digit = text[i] - 'a' + 10;
		else if (text[i] >= 'A' && text[i] <= 'F')
			digit = text[i] - 'A' + 10;
		else
			return -EINVAL;

		for (bit = 0; bit < 4; bit++) {
			unsigned int nr = bit_base + bit;

			if (nr >= ARGUS_SYSCALL_BITS)
				break;
			if (digit & (1u << bit))
				mask[nr / 64] |= 1ull << (nr % 64);
		}
	}
	return 0;
}

static int argus_parse_u32_hex(const char *text, u32 *value)
{
	if (!text)
		return -EINVAL;
	return kstrtou32(text, 16, value);
}

static int argus_cmd_uid(char *args)
{
	char *op = strsep(&args, " \t");
	char *value = strsep(&args, " \t");
	u32 uid;

	if (!op)
		return -EINVAL;
	if (!strcmp(op, "clear"))
		return argus_uid_clear(), 0;
	if (!value || kstrtou32(value, 10, &uid))
		return -EINVAL;
	if (!strcmp(op, "add"))
		return argus_uid_add(uid);
	if (!strcmp(op, "del"))
		return argus_uid_del(uid);
	return -EINVAL;
}

static int argus_cmd_pid(char *args)
{
	char *op = strsep(&args, " \t");
	char *value = strsep(&args, " \t");
	u32 pid;

	if (!op)
		return -EINVAL;
	if (!strcmp(op, "clear"))
		return argus_pid_clear(), 0;
	if (!value || kstrtou32(value, 10, &pid))
		return -EINVAL;
	if (!strcmp(op, "add"))
		return argus_pid_add(pid);
	if (!strcmp(op, "del"))
		return argus_pid_del(pid);
	return -EINVAL;
}

static int argus_cmd_syscall(char *args)
{
	char *op = strsep(&args, " \t");
	char *text = strsep(&args, " \t");
	int ret;

	if (!op || strcmp(op, "mask") || !text)
		return -EINVAL;

	ret = argus_parse_hex_mask(text, argus_cfg.syscall_mask);
	if (ret)
		return ret;

	if (args)
		args = strim(args);
	if (!args || !*args)
		return 0;

	op = strsep(&args, " \t");
	text = strsep(&args, " \t");
	if (!op || strcmp(op, "compat") || !text)
		return -EINVAL;
	return argus_parse_hex_mask(text, argus_cfg.compat_mask);
}

static int argus_cmd_event(char *args)
{
	char *op = strsep(&args, " \t");
	char *text = strsep(&args, " \t");
	u32 mask;

	if (!op || !text || strcmp(op, "mask"))
		return -EINVAL;
	if (argus_parse_u32_hex(text, &mask))
		return -EINVAL;
	argus_cfg.event_mask = mask;
	return 0;
}

static int argus_cmd_action(char *args)
{
	char *op = strsep(&args, " \t");
	char *text = strsep(&args, " \t");
	u32 action;

	if (!op)
		return -EINVAL;
	if (!strcmp(op, "clear")) {
		memset(argus_cfg.action_mask, 0,
		       sizeof(argus_cfg.action_mask));
		return 0;
	}
	if (!text || argus_parse_u32_hex(text, &action))
		return -EINVAL;
	if (action > U16_MAX || ARGUS_ACTION_INDEX(action) >= ARGUS_ACTION_BITS)
		return -EINVAL;
	if (!strcmp(op, "on"))
		argus_cfg.action_mask[ARGUS_ACTION_WORD(action)] |=
			ARGUS_ACTION_MASK(action);
	else if (!strcmp(op, "off"))
		argus_cfg.action_mask[ARGUS_ACTION_WORD(action)] &=
			~ARGUS_ACTION_MASK(action);
	else
		return -EINVAL;
	return 0;
}

static int argus_cmd_path(char *args)
{
	char *op = strsep(&args, " \t");
	char *value = strsep(&args, " \t");
	u32 i;

	if (!op)
		return -EINVAL;
	if (!strcmp(op, "clear")) {
		argus_cfg.path_count = 0;
		memset(argus_cfg.paths, 0, sizeof(argus_cfg.paths));
		return 0;
	}

	if (!strcmp(op, "add")) {
		size_t len;

		if (!value)
			return -EINVAL;
		len = strlen(value);
		if (!len || len >= ARGUS_PREFIX_MAX)
			return -EINVAL;
		if (argus_cfg.path_count >= ARGUS_MAX_PREFIXES)
			return -ENOSPC;
		for (i = 0; i < argus_cfg.path_count; i++) {
			if (!strcmp(argus_cfg.paths[i], value))
				return 0;
		}
		strscpy(argus_cfg.paths[argus_cfg.path_count], value,
			ARGUS_PREFIX_MAX);
		argus_cfg.path_count++;
		return 0;
	}

	if (!strcmp(op, "del")) {
		if (!value)
			return -EINVAL;
		for (i = 0; i < argus_cfg.path_count; i++) {
			if (strcmp(argus_cfg.paths[i], value))
				continue;
			if (argus_cfg.path_count - i - 1)
				memmove(&argus_cfg.paths[i][0],
					&argus_cfg.paths[i + 1][0],
					(argus_cfg.path_count - i - 1) *
						ARGUS_PREFIX_MAX);
			argus_cfg.path_count--;
			memset(argus_cfg.paths[argus_cfg.path_count], 0,
			       ARGUS_PREFIX_MAX);
			return 0;
		}
		return -ENOENT;
	}
	return -EINVAL;
}

static int argus_cmd_rate(char *args)
{
	u32 rate;

	if (!args || kstrtou32(strim(args), 10, &rate))
		return -EINVAL;
	argus_cfg.rate_limit = rate;
	return 0;
}

static int argus_cmd_sample(char *args)
{
	u32 sample;

	if (!args || kstrtou32(strim(args), 10, &sample))
		return -EINVAL;
	if (sample < 1 || sample > 1024)
		return -EINVAL;
	argus_cfg.sample = sample;
	return 0;
}

static int argus_cmd_flags(char *args)
{
	u32 flags;

	if (!args || argus_parse_u32_hex(strim(args), &flags))
		return -EINVAL;
	argus_cfg.flags = flags;
	return 0;
}

static int argus_process_command(char *line)
{
	char *cmd;
	char *args;

	line = strim(line);
	if (!line[0])
		return 0;

	cmd = strsep(&line, " \t");
	args = line ? strim(line) : NULL;

	if (!strcmp(cmd, "start"))
		return argus_start_locked();
	if (!strcmp(cmd, "stop"))
		return argus_stop_locked();
	if (!strcmp(cmd, "stats"))
		return 0;

	if (argus_is_running())
		return -EBUSY;

	if (!strcmp(cmd, "reset")) {
		argus_config_reset();
		return 0;
	}
	if (!strcmp(cmd, "clear")) {
		argus_ring_clear();
		argus_stats_reset();
		argus_syscall_state_clear();
		return 0;
	}

	if (!strcmp(cmd, "uid"))
		return argus_cmd_uid(args);
	if (!strcmp(cmd, "pid"))
		return argus_cmd_pid(args);
	if (!strcmp(cmd, "syscall"))
		return argus_cmd_syscall(args);
	if (!strcmp(cmd, "event"))
		return argus_cmd_event(args);
	if (!strcmp(cmd, "action"))
		return argus_cmd_action(args);
	if (!strcmp(cmd, "path"))
		return argus_cmd_path(args);
	if (!strcmp(cmd, "rate"))
		return argus_cmd_rate(args);
	if (!strcmp(cmd, "sample"))
		return argus_cmd_sample(args);
	if (!strcmp(cmd, "flags"))
		return argus_cmd_flags(args);

	return -EINVAL;
}

static ssize_t argus_ctl_write(struct file *file, const char __user *buf,
			       size_t len, loff_t *ppos)
{
	char *kbuf;
	char *cursor;
	char *line;
	int ret = 0;

	(void)file;
	(void)ppos;

	if (!len || len > 4096)
		return -EINVAL;

	kbuf = kmalloc(len + 1, GFP_KERNEL);
	if (!kbuf)
		return -ENOMEM;
	if (copy_from_user(kbuf, buf, len)) {
		kfree(kbuf);
		return -EFAULT;
	}
	kbuf[len] = '\0';

	mutex_lock(&argus_config_lock);
	cursor = kbuf;
	while ((line = strsep(&cursor, "\n"))) {
		ret = argus_process_command(line);
		if (ret)
			break;
	}
	mutex_unlock(&argus_config_lock);

	kfree(kbuf);
	return ret ? ret : len;
}

static int argus_ctl_show(struct seq_file *seq, void *v)
{
	struct argus_stats_total stats;
	unsigned int i;
	u32 action_count = 0;

	(void)v;
	mutex_lock(&argus_config_lock);
	argus_stats_sum(&stats);

	seq_printf(seq,
		   "abi=%u magic=0x%08x hdr_len=%u max_record=%u "
		   "ring_slots=%u slot_size=%u\n",
		   ARGUS_ABI_VERSION, ARGUS_ABI_MAGIC, ARGUS_HDR_LEN,
		   ARGUS_MAX_RECORD, argus_ring_slots, argus_slot_size);
	seq_printf(seq, "state=%s\n",
		   argus_is_running() ? "running" : "stopped");

	seq_printf(seq, "uid_count=%u", argus_cfg.uids.count);
	for (i = 0; i < argus_cfg.uids.count; i++)
		seq_printf(seq, " uid[%u]=%u", i, argus_cfg.uids.ids[i]);
	seq_putc(seq, '\n');

	seq_printf(seq, "pid_count=%u", argus_cfg.pids.count);
	for (i = 0; i < argus_cfg.pids.count; i++)
		seq_printf(seq, " pid[%u]=%u", i, argus_cfg.pids.ids[i]);
	seq_putc(seq, '\n');

	seq_puts(seq, "syscall_mask=0x");
	for (i = ARGUS_SYSCALL_WORDS; i > 0; i--)
		seq_printf(seq, "%016llx",
			   (unsigned long long)argus_cfg.syscall_mask[i - 1]);
	seq_puts(seq, "\ncompat_mask=0x");
	for (i = ARGUS_SYSCALL_WORDS; i > 0; i--)
		seq_printf(seq, "%016llx",
			   (unsigned long long)argus_cfg.compat_mask[i - 1]);
	seq_putc(seq, '\n');

	seq_printf(seq, "event_mask=0x%08x rate_limit=%u sample=%u flags=0x%08x\n",
		   argus_cfg.event_mask, argus_cfg.rate_limit,
		   argus_cfg.sample, argus_cfg.flags);

	for (i = 0; i < ARGUS_ACTION_WORDS; i++)
		action_count += hweight64(argus_cfg.action_mask[i]);
	seq_printf(seq, "action_count=%u action_mask=0x", action_count);
	for (i = ARGUS_ACTION_WORDS; i > 0; i--)
		seq_printf(seq, "%016llx",
			   (unsigned long long)argus_cfg.action_mask[i - 1]);
	seq_putc(seq, '\n');

	seq_printf(seq, "path_count=%u", argus_cfg.path_count);
	for (i = 0; i < argus_cfg.path_count; i++)
		seq_printf(seq, " path[%u]=%s", i, argus_cfg.paths[i]);
	seq_putc(seq, '\n');

	seq_printf(seq,
		   "emitted=%llu dropped=%llu filtered=%llu ring_full=%llu "
		   "rate_limited=%llu state_fail=%llu path_fail=%llu "
		   "probe_fail=%llu enter_only=%llu exit_only=%llu "
		   "buf_truncated=%llu buf_failed=%llu buf_dropped=%llu\n",
		   (unsigned long long)stats.values[ARGUS_STAT_EMITTED],
		   (unsigned long long)stats.values[ARGUS_STAT_DROPPED],
		   (unsigned long long)stats.values[ARGUS_STAT_FILTERED],
		   (unsigned long long)stats.values[ARGUS_STAT_RING_FULL],
		   (unsigned long long)stats.values[ARGUS_STAT_RATE_LIMITED],
		   (unsigned long long)stats.values[ARGUS_STAT_STATE_FAIL],
		   (unsigned long long)stats.values[ARGUS_STAT_PATH_FAIL],
		   (unsigned long long)stats.values[ARGUS_STAT_PROBE_FAIL],
		   (unsigned long long)stats.values[ARGUS_STAT_ENTER_ONLY],
		   (unsigned long long)stats.values[ARGUS_STAT_EXIT_ONLY],
		   (unsigned long long)stats.values[ARGUS_STAT_BUF_TRUNCATED],
		   (unsigned long long)stats.values[ARGUS_STAT_BUF_FAILED],
		   (unsigned long long)stats.values[ARGUS_STAT_BUF_DROPPED]);
	mutex_unlock(&argus_config_lock);
	return 0;
}

static void *argus_ctl_seq_start(struct seq_file *seq, loff_t *pos)
{
	(void)seq;
	return *pos == 0 ? SEQ_START_TOKEN : NULL;
}

static void *argus_ctl_seq_next(struct seq_file *seq, void *v, loff_t *pos)
{
	(void)seq;
	(void)v;
	(*pos)++;
	return NULL;
}

static void argus_ctl_seq_stop(struct seq_file *seq, void *v)
{
	(void)seq;
	(void)v;
}

static const struct seq_operations argus_ctl_seq_ops = {
	.start = argus_ctl_seq_start,
	.next = argus_ctl_seq_next,
	.stop = argus_ctl_seq_stop,
	.show = argus_ctl_show,
};

static int argus_ctl_open(struct inode *inode, struct file *file)
{
	int ret;

	if (!try_module_get(THIS_MODULE))
		return -ENODEV;
	ret = seq_open(file, &argus_ctl_seq_ops);
	if (ret)
		module_put(THIS_MODULE);
	(void)inode;
	return ret;
}

static int argus_ctl_release(struct inode *inode, struct file *file)
{
	int ret = seq_release(inode, file);

	module_put(THIS_MODULE);
	return ret;
}

static const struct proc_ops argus_ctl_ops = {
	.proc_open = argus_ctl_open,
	.proc_read = seq_read,
	.proc_lseek = seq_lseek,
	.proc_release = argus_ctl_release,
	.proc_write = argus_ctl_write,
};

static int argus_stream_open(struct inode *inode, struct file *file)
{
	int ret;

	if (atomic_cmpxchg(&argus_reader_open, 0, 1))
		return -EBUSY;
	if (!try_module_get(THIS_MODULE)) {
		atomic_set(&argus_reader_open, 0);
		return -ENODEV;
	}
	ret = nonseekable_open(inode, file);
	if (ret) {
		module_put(THIS_MODULE);
		atomic_set(&argus_reader_open, 0);
	}
	return ret;
}

static int argus_stream_release(struct inode *inode, struct file *file)
{
	(void)inode;
	(void)file;
	atomic_set(&argus_reader_open, 0);
	module_put(THIS_MODULE);
	return 0;
}

static ssize_t argus_stream_read(struct file *file, char __user *buf,
				 size_t len, loff_t *ppos)
{
	ssize_t ret;

	(void)ppos;

	if (len < ARGUS_HDR_LEN)
		return -EINVAL;

	ret = argus_ring_read_user(buf, len);
	if (ret != -EAGAIN)
		return ret;
	if (!argus_is_running())
		return 0;
	if (file->f_flags & O_NONBLOCK)
		return -EAGAIN;

	ret = wait_event_interruptible(argus_read_wait,
				       argus_ring_has_data() ||
					       !argus_is_running());
	if (ret)
		return -ERESTARTSYS;

	ret = argus_ring_read_user(buf, len);
	if (ret == -EAGAIN && !argus_is_running())
		return 0;
	return ret;
}

static const struct proc_ops argus_stream_ops = {
	.proc_open = argus_stream_open,
	.proc_read = argus_stream_read,
	.proc_poll = argus_ring_poll,
	.proc_release = argus_stream_release,
};

static void argus_remove_proc(void)
{
	if (argus_stream_entry) {
		proc_remove(argus_stream_entry);
		argus_stream_entry = NULL;
	}
	if (argus_ctl_entry) {
		proc_remove(argus_ctl_entry);
		argus_ctl_entry = NULL;
	}
}

static int __init argus_init(void)
{
	int ret;

	argus_stats = alloc_percpu(struct argus_cpu_stats);
	if (!argus_stats)
		return -ENOMEM;

	argus_config_reset();
	ret = argus_scratch_init();
	if (ret)
		goto err_stats;

	ret = argus_ring_init(argus_ring_slots, argus_slot_size);
	if (ret)
		goto err_scratch;

	argus_stream_entry =
		proc_create("argusdroid", 0400, NULL, &argus_stream_ops);
	if (!argus_stream_entry) {
		ret = -ENOMEM;
		goto err_ring;
	}

	argus_ctl_entry =
		proc_create("argusdroid_ctl", 0600, NULL, &argus_ctl_ops);
	if (!argus_ctl_entry) {
		ret = -ENOMEM;
		goto err_stream;
	}

	pr_info("argusdroid: loaded abi=%u slots=%u slot_size=%u\n",
		ARGUS_ABI_VERSION, argus_ring_slots, argus_slot_size);
	return 0;

err_stream:
	proc_remove(argus_stream_entry);
	argus_stream_entry = NULL;
err_ring:
	argus_ring_destroy();
err_scratch:
	argus_scratch_exit();
err_stats:
	free_percpu(argus_stats);
	argus_stats = NULL;
	return ret;
}

static void __exit argus_exit(void)
{
	argus_stop();
	argus_syscall_state_exit();
	argus_remove_proc();
	argus_ring_destroy();
	argus_scratch_exit();
	free_percpu(argus_stats);
	argus_stats = NULL;
	pr_info("argusdroid: unloaded\n");
}

module_init(argus_init);
module_exit(argus_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("ArgusDroid independent Android behavior monitor");
MODULE_AUTHOR("ArgusDroid");
MODULE_VERSION("0.1.0");
