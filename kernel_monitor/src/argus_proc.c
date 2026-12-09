/* SPDX-License-Identifier: GPL-2.0-only */
#include <linux/binfmts.h>
#include <linux/string.h>
#include <linux/tracepoint.h>

#include "argus_internal.h"

static struct tracepoint *argus_fork_tp;
static struct tracepoint *argus_exec_tp;
static struct tracepoint *argus_free_tp;

static bool argus_is_shell_path(const char *path)
{
	const char *base;

	if (!path || !path[0])
		return false;
	base = strrchr(path, '/');
	base = base ? base + 1 : path;
	return !strcmp(base, "sh") || !strcmp(base, "su") ||
	       !strcmp(base, "toybox") || !strcmp(base, "busybox");
}

static void argus_emit_exec_behavior(struct task_struct *task,
				     const char *path, u32 old_pid)
{
	struct argus_proc_info info = {
		.old_pid = old_pid,
	};
	struct argus_hdr hdr;
	struct argus_tlv_cursor tlv;
	u8 tlv_buf[320];
	u32 flags = 0;

	if (!argus_event_precheck(ARGUS_CAT_BEHAVIOR, ARGUS_ACT_BEH_SHELL_SPAWN,
				  from_kuid_munged(&init_user_ns,
						   task_uid(task)),
				  task_tgid_nr(task)))
		return;

	argus_tlv_reset(&tlv, tlv_buf, sizeof(tlv_buf));
	if (path && path[0])
		argus_tlv_add_string(&tlv, ARGUS_TLV_EXE, path);
	if (tlv.truncated)
		flags |= ARGUS_EVF_TRUNCATED;

	argus_hdr_task(&hdr, task, ARGUS_CAT_BEHAVIOR,
		       ARGUS_ACT_BEH_SHELL_SPAWN);
	hdr.flags = flags;
	argus_emit(&hdr, &info, sizeof(info), tlv_buf, tlv.len, true);
}

static void argus_on_fork(void *data, struct task_struct *parent,
			  struct task_struct *child)
{
	struct argus_proc_info info = {
		.old_pid = task_pid_nr(parent),
	};
	struct argus_hdr hdr;
	u16 action;

	(void)data;
	if (!atomic_read(&argus_running))
		return;

	action = task_pid_nr(child) == task_tgid_nr(child) ?
			 ARGUS_ACT_EXEC_CREATE :
			 ARGUS_ACT_EXEC_THREAD_CREATE;
	if (action == ARGUS_ACT_EXEC_THREAD_CREATE &&
	    !argus_event_precheck(ARGUS_CAT_EXEC, action,
				  from_kuid_munged(&init_user_ns,
						   task_uid(child)),
				  task_tgid_nr(child)))
		return;

	argus_hdr_task(&hdr, child, ARGUS_CAT_EXEC, action);
	argus_emit(&hdr, &info, sizeof(info), NULL, 0, true);
}

static void argus_on_exec(void *data, struct task_struct *task, pid_t old_pid,
			  struct linux_binprm *bprm)
{
	struct argus_proc_info info = {
		.old_pid = old_pid,
	};
	struct argus_hdr hdr;
	struct argus_tlv_cursor tlv;
	u8 tlv_buf[320];
	char path[ARGUS_PATH_MAX];
	u32 flags = 0;
	ssize_t path_len;

	(void)data;
	if (!atomic_read(&argus_running))
		return;

	path[0] = '\0';
	if (bprm && bprm->filename) {
		path_len = strscpy(path, bprm->filename, sizeof(path));
		if (path_len < 0)
			flags |= ARGUS_EVF_TRUNCATED;
	}
	if (path[0] && !argus_path_allowed(path))
		return;

	argus_tlv_reset(&tlv, tlv_buf, sizeof(tlv_buf));
	if (path[0])
		argus_tlv_add_string(&tlv, ARGUS_TLV_EXE, path);
	if (tlv.truncated)
		flags |= ARGUS_EVF_TRUNCATED;

	argus_hdr_task(&hdr, task, ARGUS_CAT_EXEC, ARGUS_ACT_EXEC_IMAGE);
	hdr.flags = flags;
	argus_emit(&hdr, &info, sizeof(info), tlv_buf, tlv.len, true);

	if (argus_is_shell_path(path))
		argus_emit_exec_behavior(task, path, old_pid);
}

static void argus_on_free(void *data, struct task_struct *task)
{
	struct argus_proc_info info = {
		.old_pid = 0,
	};
	struct argus_hdr hdr;
	u16 action;

	(void)data;
	argus_state_remove_task(task);
	if (!atomic_read(&argus_running))
		return;

	action = task_pid_nr(task) == task_tgid_nr(task) ?
			 ARGUS_ACT_EXEC_DESTROY :
			 ARGUS_ACT_EXEC_THREAD_EXIT;
	if (action == ARGUS_ACT_EXEC_THREAD_EXIT &&
	    !argus_event_precheck(ARGUS_CAT_EXEC, action,
				  from_kuid_munged(&init_user_ns,
						   task_uid(task)),
				  task_tgid_nr(task)))
		return;

	argus_hdr_task(&hdr, task, ARGUS_CAT_EXEC, action);
	argus_emit(&hdr, &info, sizeof(info), NULL, 0, true);
}

int argus_proc_register(void)
{
	int ret;

	ret = argus_tracepoint_register(&argus_fork_tp, "sched_process_fork",
					argus_on_fork);
	if (ret)
		goto fail;

	ret = argus_tracepoint_register(&argus_exec_tp, "sched_process_exec",
					argus_on_exec);
	if (ret)
		goto fail_fork;

	ret = argus_tracepoint_register(&argus_free_tp, "sched_process_free",
					argus_on_free);
	if (ret)
		goto fail_exec;

	return 0;

fail_exec:
	argus_tracepoint_unregister(&argus_exec_tp, argus_on_exec);
fail_fork:
	argus_tracepoint_unregister(&argus_fork_tp, argus_on_fork);
fail:
	argus_stat_inc(ARGUS_STAT_PROBE_FAIL);
	return ret;
}

void argus_proc_unregister(void)
{
	argus_tracepoint_unregister(&argus_free_tp, argus_on_free);
	argus_tracepoint_unregister(&argus_exec_tp, argus_on_exec);
	argus_tracepoint_unregister(&argus_fork_tp, argus_on_fork);
}
