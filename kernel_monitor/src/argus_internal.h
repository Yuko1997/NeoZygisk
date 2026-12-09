/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ARGUS_INTERNAL_H
#define _ARGUS_INTERNAL_H

#include <linux/atomic.h>
#include <linux/bitmap.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/mutex.h>
#include <linux/percpu.h>
#include <linux/poll.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/spinlock.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/wait.h>

#include <argusdroid.h>

#define ARGUS_MAX_UIDS			256u
#define ARGUS_MAX_PIDS			256u
#define ARGUS_MAX_PREFIXES		8u
#define ARGUS_PREFIX_MAX		128u
#define ARGUS_RING_RESERVE		64u
#define ARGUS_UID_BITMAP_BITS		(1u << 20)
#define ARGUS_PID_BITMAP_BITS		65536u
#define ARGUS_ID_HASH_SLOTS		64u
#define ARGUS_STATE_BUCKETS		8192u
#define ARGUS_STATE_BUCKET_BITS		13u
#define ARGUS_RATE_BUCKETS		64u
#define ARGUS_READ_BOUNCE_MAX		(256u * 1024u)
#define ARGUS_TLV_SCRATCH_MAX		768u
#define ARGUS_SCRATCH_TLV_MAX		ARGUS_MAX_RECORD
#define ARGUS_SCRATCH_CONTENT_MAX	ARGUS_BUF_MAX
#define ARGUS_DEFAULT_RING_SLOTS	2048u
#define ARGUS_DEFAULT_SLOT_SIZE		1024u
#define ARGUS_MIN_RING_SLOTS		64u
#define ARGUS_MAX_RING_SLOTS		65536u
#define ARGUS_MIN_SLOT_SIZE		512u
#define ARGUS_MAX_SLOT_SIZE		ARGUS_MAX_RECORD

enum argus_stat_id {
	ARGUS_STAT_EMITTED,
	ARGUS_STAT_DROPPED,
	ARGUS_STAT_FILTERED,
	ARGUS_STAT_RING_FULL,
	ARGUS_STAT_RATE_LIMITED,
	ARGUS_STAT_STATE_FAIL,
	ARGUS_STAT_PATH_FAIL,
	ARGUS_STAT_ENTER_ONLY,
	ARGUS_STAT_EXIT_ONLY,
	ARGUS_STAT_PROBE_FAIL,
	ARGUS_STAT_BUF_TRUNCATED,
	ARGUS_STAT_BUF_FAILED,
	ARGUS_STAT_BUF_DROPPED,
	ARGUS_STAT_COUNT,
};

struct argus_cpu_stats {
	u64 values[ARGUS_STAT_COUNT];
};

struct argus_stats_total {
	u64 values[ARGUS_STAT_COUNT];
};

struct argus_uid_filter {
	u32 count;
	u32 ids[ARGUS_MAX_UIDS];
	DECLARE_BITMAP(bitmap, ARGUS_UID_BITMAP_BITS);
	u32 hash[ARGUS_ID_HASH_SLOTS];
	DECLARE_BITMAP(hash_used, ARGUS_ID_HASH_SLOTS);
};

struct argus_pid_filter {
	u32 count;
	u32 ids[ARGUS_MAX_PIDS];
	DECLARE_BITMAP(bitmap, ARGUS_PID_BITMAP_BITS);
	u32 hash[ARGUS_ID_HASH_SLOTS];
	DECLARE_BITMAP(hash_used, ARGUS_ID_HASH_SLOTS);
};

struct argus_config {
	u32 flags;
	u32 event_mask;
	u64 action_mask[ARGUS_ACTION_WORDS];
	u32 sample;
	u32 rate_limit;
	struct argus_uid_filter uids;
	struct argus_pid_filter pids;
	u64 syscall_mask[ARGUS_SYSCALL_WORDS];
	u64 compat_mask[ARGUS_SYSCALL_WORDS];
	u32 path_count;
	char paths[ARGUS_MAX_PREFIXES][ARGUS_PREFIX_MAX];
};

struct argus_cpu_ring {
	spinlock_t lock;
	u8 *data;
	u32 *lengths;
	u32 head;
	u32 tail;
	u32 count;
	u32 slots;
	u32 slot_size;
	u64 dropped;
};

struct argus_tlv_cursor {
	u8 *buf;
	u32 cap;
	u32 len;
	bool truncated;
};

struct argus_rate_bucket {
	u32 uid;
	bool used;
	u64 last_ns;
	s64 tokens_milli;
	spinlock_t lock;
};

struct argus_scratch {
	spinlock_t lock;
	u8 tlv[ARGUS_SCRATCH_TLV_MAX];
	u8 content[ARGUS_SCRATCH_CONTENT_MAX];
};

extern struct argus_config argus_cfg;
extern struct mutex argus_config_lock;
extern struct argus_cpu_ring *argus_rings;
extern struct argus_cpu_stats __percpu *argus_stats;
extern wait_queue_head_t argus_read_wait;
extern atomic64_t argus_seq;
extern atomic_t argus_syscall_seq;
extern atomic_t argus_running;
extern atomic_t argus_reader_open;
extern u32 argus_ring_slots;
extern u32 argus_slot_size;

struct tracepoint;

extern struct argus_scratch __percpu *argus_scratch;

/* argus_main.c */
void argus_config_reset(void);
int argus_config_validate(void);
void argus_hdr_current(struct argus_hdr *hdr, u16 type, u16 action);
void argus_hdr_task(struct argus_hdr *hdr, struct task_struct *task, u16 type,
		    u16 action);
int argus_start(void);
int argus_stop(void);

/* argus_stats.c */
void argus_stat_inc(enum argus_stat_id id);
void argus_stats_reset(void);
void argus_stats_sum(struct argus_stats_total *total);

/* argus_scratch.c */
int argus_scratch_init(void);
void argus_scratch_exit(void);
struct argus_scratch *argus_scratch_begin(unsigned long *flags);
void argus_scratch_end(struct argus_scratch *scratch, unsigned long flags);

/* argus_filter.c */
bool argus_uid_match(u32 uid);
bool argus_pid_match(u32 tgid);
bool argus_event_enabled(u16 type);
bool argus_action_enabled(u16 action);
bool argus_syscall_enabled(long nr, bool compat);
bool argus_event_precheck(u16 type, u16 action, u32 uid, u32 tgid);
bool argus_sample_pass(bool *sampled);
bool argus_rate_allow(u32 uid);
bool argus_path_allowed(const char *path);
int argus_uid_add(u32 uid);
int argus_uid_del(u32 uid);
void argus_uid_clear(void);
int argus_pid_add(u32 pid);
int argus_pid_del(u32 pid);
void argus_pid_clear(void);

/* argus_ring.c */
int argus_ring_init(u32 slots, u32 slot_size);
void argus_ring_destroy(void);
void argus_ring_clear(void);
bool argus_ring_has_data(void);
u32 argus_ring_pressure(void);
int argus_emit(struct argus_hdr *hdr, const void *payload, u32 payload_len,
	       const void *tail, u32 tail_len, bool critical);
ssize_t argus_ring_read_user(char __user *buf, size_t len);
__poll_t argus_ring_poll(struct file *file, poll_table *wait);

/* argus_path.c */
unsigned long argus_copy_from_user_nofault(void *dst,
					    const void __user *src,
					    unsigned long n);
void argus_tlv_reset(struct argus_tlv_cursor *cur, u8 *buf, u32 cap);
bool argus_tlv_add(struct argus_tlv_cursor *cur, u16 type, const void *data,
		   u32 len);
bool argus_tlv_add_string(struct argus_tlv_cursor *cur, u16 type,
			  const char *str);
int argus_copy_user_path(const void __user *uptr, char *dst, size_t dst_len,
			 u32 *flags);
int argus_copy_user_sockaddr(const void __user *uptr, u32 addrlen, u8 *dst,
			     size_t dst_len, u32 *out_len, u32 *flags);

/* argus_proc.c */
int argus_proc_register(void);
void argus_proc_unregister(void);
void argus_state_remove_task(struct task_struct *task);

/* argus_syscall.c */
int argus_syscall_state_init(void);
void argus_syscall_state_exit(void);
int argus_syscall_register(void);
void argus_syscall_unregister(void);
void argus_syscall_state_clear(void);

/* argus_semantic.c */
int argus_semantic_register(void);
void argus_semantic_unregister(void);

/* argus_trace.c */
struct tracepoint *argus_find_tracepoint(const char *name);
int argus_tracepoint_register(struct tracepoint **slot, const char *name,
			      void *probe);
void argus_tracepoint_unregister(struct tracepoint **slot, void *probe);

static inline bool argus_cfg_any_action(void)
{
	unsigned int i;

	for (i = 0; i < ARGUS_ACTION_WORDS; i++) {
		if (READ_ONCE(argus_cfg.action_mask[i]))
			return true;
	}
	return false;
}

#endif /* _ARGUS_INTERNAL_H */
