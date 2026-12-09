/* SPDX-License-Identifier: GPL-2.0-only */
#include <linux/hash.h>
#include <linux/ktime.h>
#include <linux/math64.h>
#include <linux/random.h>
#include <linux/string.h>

#include "argus_internal.h"

struct argus_rate_entry {
	u32 uid;
	u64 last_ns;
	s64 tokens_milli;
	bool used;
};

static DEFINE_SPINLOCK(argus_rate_lock);
static struct argus_rate_entry argus_rate_entries[ARGUS_RATE_BUCKETS];

static u32 argus_hash_start(u32 id)
{
	return hash_32(id, ilog2(ARGUS_ID_HASH_SLOTS));
}

static bool argus_uid_hash_contains(u32 uid)
{
	u32 start = argus_hash_start(uid);
	u32 i;

	for (i = 0; i < ARGUS_ID_HASH_SLOTS; i++) {
		u32 slot = (start + i) & (ARGUS_ID_HASH_SLOTS - 1);

		if (!test_bit(slot, argus_cfg.uids.hash_used))
			return false;
		if (argus_cfg.uids.hash[slot] == uid)
			return true;
	}
	return false;
}

static bool argus_pid_hash_contains(u32 pid)
{
	u32 start = argus_hash_start(pid);
	u32 i;

	for (i = 0; i < ARGUS_ID_HASH_SLOTS; i++) {
		u32 slot = (start + i) & (ARGUS_ID_HASH_SLOTS - 1);

		if (!test_bit(slot, argus_cfg.pids.hash_used))
			return false;
		if (argus_cfg.pids.hash[slot] == pid)
			return true;
	}
	return false;
}

bool argus_uid_match(u32 uid)
{
	if (!argus_cfg.uids.count)
		return true;
	if (uid < ARGUS_UID_BITMAP_BITS &&
	    test_bit(uid, argus_cfg.uids.bitmap))
		return true;
	return argus_uid_hash_contains(uid);
}

bool argus_pid_match(u32 tgid)
{
	if (!argus_cfg.pids.count)
		return true;
	if (tgid < ARGUS_PID_BITMAP_BITS &&
	    test_bit(tgid, argus_cfg.pids.bitmap))
		return true;
	return argus_pid_hash_contains(tgid);
}

static bool argus_uid_present(u32 uid)
{
	if (!argus_cfg.uids.count)
		return false;
	if (uid < ARGUS_UID_BITMAP_BITS &&
	    test_bit(uid, argus_cfg.uids.bitmap))
		return true;
	return argus_uid_hash_contains(uid);
}

static bool argus_pid_present(u32 tgid)
{
	if (!argus_cfg.pids.count)
		return false;
	if (tgid < ARGUS_PID_BITMAP_BITS &&
	    test_bit(tgid, argus_cfg.pids.bitmap))
		return true;
	return argus_pid_hash_contains(tgid);
}

bool argus_event_enabled(u16 type)
{
	if (!type || type > 32)
		return false;
	return READ_ONCE(argus_cfg.event_mask) & ARGUS_EVENT_BIT(type);
}

bool argus_action_enabled(u16 action)
{
	u32 index = ARGUS_ACTION_INDEX(action);

	if (index >= ARGUS_ACTION_BITS)
		return false;
	return READ_ONCE(argus_cfg.action_mask[ARGUS_ACTION_WORD(action)]) &
	       ARGUS_ACTION_MASK(action);
}

bool argus_syscall_enabled(long nr, bool compat)
{
	const u64 *mask;
	u32 word;

	if (nr < 0 || nr >= ARGUS_SYSCALL_BITS)
		return false;

	mask = compat ? argus_cfg.compat_mask : argus_cfg.syscall_mask;
	word = nr / 64;
	return READ_ONCE(mask[word]) & (1ull << (nr % 64));
}

bool argus_event_precheck(u16 type, u16 action, u32 uid, u32 tgid)
{
	if (!argus_event_enabled(type) || !argus_action_enabled(action))
		return false;
	if (argus_cfg.uids.count && !argus_uid_match(uid))
		return false;
	if (argus_cfg.pids.count && !argus_pid_match(tgid))
		return false;
	return true;
}

bool argus_sample_pass(bool *sampled)
{
	u32 sample = READ_ONCE(argus_cfg.sample);

	*sampled = false;
	if (sample <= 1)
		return true;
	if (get_random_u32_below(sample))
		return false;
	*sampled = true;
	return true;
}

bool argus_rate_allow(u32 uid)
{
	struct argus_rate_entry *entry = NULL;
	u32 limit = READ_ONCE(argus_cfg.rate_limit);
	u64 now;
	u32 i;
	bool allowed = true;

	if (!limit)
		return true;

	now = ktime_get_ns();
	spin_lock(&argus_rate_lock);

	for (i = 0; i < ARGUS_RATE_BUCKETS; i++) {
		if (argus_rate_entries[i].used &&
		    argus_rate_entries[i].uid == uid) {
			entry = &argus_rate_entries[i];
			break;
		}
		if (!argus_rate_entries[i].used && !entry)
			entry = &argus_rate_entries[i];
	}

	if (!entry) {
		/*
		 * The table is intentionally tiny.  Once all buckets are in use
		 * we fail open rather than silently rate-limiting the wrong UID.
		 */
		spin_unlock(&argus_rate_lock);
		return true;
	}

	if (!entry->used || entry->uid != uid) {
		entry->uid = uid;
		entry->used = true;
		entry->last_ns = now;
		entry->tokens_milli = (s64)limit * 1000;
	}

	if (now > entry->last_ns) {
		u64 elapsed = now - entry->last_ns;
		u64 elapsed_ms = div_u64(elapsed, NSEC_PER_MSEC);
		s64 refill;
		s64 cap = (s64)limit * 1000;

		elapsed_ms = min_t(u64, elapsed_ms, 1000000ull);
		refill = (s64)(elapsed_ms * limit);
		entry->tokens_milli =
			min_t(s64, cap, entry->tokens_milli + refill);
		entry->last_ns = now;
	}

	if (entry->tokens_milli >= 1000) {
		entry->tokens_milli -= 1000;
	} else {
		allowed = false;
		argus_stat_inc(ARGUS_STAT_RATE_LIMITED);
	}

	spin_unlock(&argus_rate_lock);
	return allowed;
}

bool argus_path_allowed(const char *path)
{
	u32 i;

	if (!READ_ONCE(argus_cfg.path_count))
		return true;
	if (!path || !path[0])
		return false;

	for (i = 0; i < READ_ONCE(argus_cfg.path_count); i++) {
		size_t len = strlen(argus_cfg.paths[i]);

		if (len && !strncmp(path, argus_cfg.paths[i], len))
			return true;
	}
	return false;
}

static void argus_uid_hash_rebuild(void)
{
	u32 i;

	bitmap_zero(argus_cfg.uids.bitmap, ARGUS_UID_BITMAP_BITS);
	bitmap_zero(argus_cfg.uids.hash_used, ARGUS_ID_HASH_SLOTS);
	memset(argus_cfg.uids.hash, 0, sizeof(argus_cfg.uids.hash));

	for (i = 0; i < argus_cfg.uids.count; i++) {
		u32 uid = argus_cfg.uids.ids[i];

		if (uid < ARGUS_UID_BITMAP_BITS) {
			set_bit(uid, argus_cfg.uids.bitmap);
		} else {
			u32 slot = argus_hash_start(uid);

			while (test_bit(slot, argus_cfg.uids.hash_used))
				slot = (slot + 1) & (ARGUS_ID_HASH_SLOTS - 1);
			__set_bit(slot, argus_cfg.uids.hash_used);
			argus_cfg.uids.hash[slot] = uid;
		}
	}
}

static void argus_pid_hash_rebuild(void)
{
	u32 i;

	bitmap_zero(argus_cfg.pids.bitmap, ARGUS_PID_BITMAP_BITS);
	bitmap_zero(argus_cfg.pids.hash_used, ARGUS_ID_HASH_SLOTS);
	memset(argus_cfg.pids.hash, 0, sizeof(argus_cfg.pids.hash));

	for (i = 0; i < argus_cfg.pids.count; i++) {
		u32 pid = argus_cfg.pids.ids[i];

		if (pid < ARGUS_PID_BITMAP_BITS) {
			set_bit(pid, argus_cfg.pids.bitmap);
		} else {
			u32 slot = argus_hash_start(pid);

			while (test_bit(slot, argus_cfg.pids.hash_used))
				slot = (slot + 1) & (ARGUS_ID_HASH_SLOTS - 1);
			__set_bit(slot, argus_cfg.pids.hash_used);
			argus_cfg.pids.hash[slot] = pid;
		}
	}
}

int argus_uid_add(u32 uid)
{
	u32 i;

	if (argus_cfg.uids.count >= ARGUS_MAX_UIDS)
		return -ENOSPC;
	if (argus_uid_present(uid))
		return 0;
	if (uid >= ARGUS_UID_BITMAP_BITS) {
		u32 used = 0;

		for (i = 0; i < ARGUS_ID_HASH_SLOTS; i++)
			used += test_bit(i, argus_cfg.uids.hash_used);
		if (used >= ARGUS_ID_HASH_SLOTS)
			return -ENOSPC;
	}
	argus_cfg.uids.ids[argus_cfg.uids.count++] = uid;
	argus_uid_hash_rebuild();
	return 0;
}

int argus_uid_del(u32 uid)
{
	u32 i;

	for (i = 0; i < argus_cfg.uids.count; i++) {
		if (argus_cfg.uids.ids[i] != uid)
			continue;
		memmove(&argus_cfg.uids.ids[i], &argus_cfg.uids.ids[i + 1],
			(argus_cfg.uids.count - i - 1) *
				sizeof(argus_cfg.uids.ids[0]));
		argus_cfg.uids.count--;
		argus_uid_hash_rebuild();
		return 0;
	}
	return -ENOENT;
}

void argus_uid_clear(void)
{
	argus_cfg.uids.count = 0;
	argus_uid_hash_rebuild();
}

int argus_pid_add(u32 pid)
{
	u32 i;

	if (argus_cfg.pids.count >= ARGUS_MAX_PIDS)
		return -ENOSPC;
	if (argus_pid_present(pid))
		return 0;
	if (pid >= ARGUS_PID_BITMAP_BITS) {
		u32 used = 0;

		for (i = 0; i < ARGUS_ID_HASH_SLOTS; i++)
			used += test_bit(i, argus_cfg.pids.hash_used);
		if (used >= ARGUS_ID_HASH_SLOTS)
			return -ENOSPC;
	}
	argus_cfg.pids.ids[argus_cfg.pids.count++] = pid;
	argus_pid_hash_rebuild();
	return 0;
}

int argus_pid_del(u32 pid)
{
	u32 i;

	for (i = 0; i < argus_cfg.pids.count; i++) {
		if (argus_cfg.pids.ids[i] != pid)
			continue;
		memmove(&argus_cfg.pids.ids[i], &argus_cfg.pids.ids[i + 1],
			(argus_cfg.pids.count - i - 1) *
				sizeof(argus_cfg.pids.ids[0]));
		argus_cfg.pids.count--;
		argus_pid_hash_rebuild();
		return 0;
	}
	return -ENOENT;
}

void argus_pid_clear(void)
{
	argus_cfg.pids.count = 0;
	argus_pid_hash_rebuild();
}
