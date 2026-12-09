/* SPDX-License-Identifier: GPL-2.0-only */
#include <linux/ktime.h>
#include <linux/slab.h>

#include "argus_internal.h"

static bool argus_ring_memory_ok(u32 slots, u32 slot_size)
{
	u64 bytes = (u64)slots * slot_size;

	return bytes <= (16ull * 1024ull * 1024ull);
}

int argus_ring_init(u32 slots, u32 slot_size)
{
	unsigned int cpu;

	if (slots < ARGUS_MIN_RING_SLOTS || slots > ARGUS_MAX_RING_SLOTS)
		return -EINVAL;
	if (slot_size < ARGUS_MIN_SLOT_SIZE || slot_size > ARGUS_MAX_SLOT_SIZE)
		return -EINVAL;
	if (!is_power_of_2(slot_size))
		return -EINVAL;
	if (!argus_ring_memory_ok(slots, slot_size))
		return -E2BIG;

	argus_ring_slots = slots;
	argus_slot_size = slot_size;
	argus_rings = kcalloc(nr_cpu_ids, sizeof(*argus_rings), GFP_KERNEL);
	if (!argus_rings)
		return -ENOMEM;

	for_each_possible_cpu(cpu) {
		struct argus_cpu_ring *ring = &argus_rings[cpu];

		spin_lock_init(&ring->lock);
		ring->slots = slots;
		ring->slot_size = slot_size;
		ring->data = kvzalloc((size_t)slots * slot_size, GFP_KERNEL);
		ring->lengths = kvcalloc(slots, sizeof(*ring->lengths),
					 GFP_KERNEL);
		if (!ring->data || !ring->lengths)
			goto err;
	}
	return 0;

err:
	argus_ring_destroy();
	return -ENOMEM;
}

void argus_ring_destroy(void)
{
	unsigned int cpu;

	if (!argus_rings)
		return;

	for_each_possible_cpu(cpu) {
		struct argus_cpu_ring *ring = &argus_rings[cpu];

		kvfree(ring->data);
		kvfree(ring->lengths);
		ring->data = NULL;
		ring->lengths = NULL;
	}
	kfree(argus_rings);
	argus_rings = NULL;
}

void argus_ring_clear(void)
{
	unsigned int cpu;

	if (!argus_rings)
		return;

	for_each_possible_cpu(cpu) {
		struct argus_cpu_ring *ring = &argus_rings[cpu];
		unsigned long flags;

		spin_lock_irqsave(&ring->lock, flags);
		ring->head = 0;
		ring->tail = 0;
		ring->count = 0;
		ring->dropped = 0;
		spin_unlock_irqrestore(&ring->lock, flags);
	}
}

bool argus_ring_has_data(void)
{
	unsigned int cpu;

	if (!argus_rings)
		return false;
	for_each_possible_cpu(cpu) {
		if (READ_ONCE(argus_rings[cpu].count))
			return true;
	}
	return false;
}

u32 argus_ring_pressure(void)
{
	struct argus_cpu_ring *ring;
	u32 cpu;
	u32 count;

	if (!argus_rings)
		return 0;

	cpu = smp_processor_id();
	ring = &argus_rings[cpu];
	count = READ_ONCE(ring->count);
	if (!ring->slots)
		return 0;
	return (count * 100u) / ring->slots;
}

int argus_emit(struct argus_hdr *hdr, const void *payload, u32 payload_len,
	       const void *tail, u32 tail_len, bool critical)
{
	struct argus_cpu_ring *ring;
	struct argus_cpu_stats *stats;
	unsigned long irqflags;
	u32 total;
	u32 cpu;
	u32 slot;
	u32 reserve;
	bool wake = false;

	if (!atomic_read(&argus_running) || !argus_rings)
		return -ECANCELED;

	if (!argus_event_precheck(hdr->type, hdr->action, hdr->uid, hdr->tgid)) {
		argus_stat_inc(ARGUS_STAT_FILTERED);
		return -ECANCELED;
	}

	if (!critical && !argus_rate_allow(hdr->uid))
		return -EAGAIN;

	if (!critical && argus_ring_pressure() >= 90u) {
		argus_stat_inc(ARGUS_STAT_DROPPED);
		return -ENOSPC;
	}

	total = ALIGN(ARGUS_HDR_LEN + payload_len + tail_len, 4);
	if (total > ARGUS_MAX_RECORD)
		goto drop;

	cpu = smp_processor_id();
	ring = &argus_rings[cpu];
	if (total > ring->slot_size)
		goto drop;

	hdr->magic = ARGUS_ABI_MAGIC;
	hdr->abi_version = ARGUS_ABI_VERSION;
	hdr->hdr_len = ARGUS_HDR_LEN;
	hdr->seq = atomic64_inc_return(&argus_seq);
	hdr->ts_ns = ktime_get_ns();
	hdr->cpu = cpu;
	hdr->tail_len = tail_len;
	hdr->tail_kind = tail_len ? ARGUS_TAIL_TLV : ARGUS_TAIL_NONE;
	hdr->tail_flags = 0;

	spin_lock_irqsave(&ring->lock, irqflags);
	reserve = min_t(u32, ARGUS_RING_RESERVE, ring->slots / 2);
	if (ring->count >= ring->slots ||
	    (!critical && ring->count >= ring->slots - reserve)) {
		ring->dropped++;
		stats = this_cpu_ptr(argus_stats);
		stats->values[ARGUS_STAT_DROPPED]++;
		stats->values[ARGUS_STAT_RING_FULL]++;
		spin_unlock_irqrestore(&ring->lock, irqflags);
		return -ENOSPC;
	}

	slot = ring->head;
	memcpy(ring->data + (size_t)slot * ring->slot_size, hdr,
	       ARGUS_HDR_LEN);
	if (payload_len)
		memcpy(ring->data + (size_t)slot * ring->slot_size +
			       ARGUS_HDR_LEN,
		       payload, payload_len);
	if (tail_len)
		memcpy(ring->data + (size_t)slot * ring->slot_size +
			       ARGUS_HDR_LEN + payload_len,
		       tail, tail_len);
	ring->lengths[slot] = total;
	ring->head = (ring->head + 1) % ring->slots;
	if (!ring->count)
		wake = true;
	ring->count++;

	stats = this_cpu_ptr(argus_stats);
	stats->values[ARGUS_STAT_EMITTED]++;
	spin_unlock_irqrestore(&ring->lock, irqflags);

	if (wake)
		wake_up_interruptible_poll(&argus_read_wait,
					   EPOLLIN | EPOLLRDNORM);
	return 0;

drop:
	argus_stat_inc(ARGUS_STAT_DROPPED);
	argus_stat_inc(ARGUS_STAT_RING_FULL);
	return -ENOSPC;
}

ssize_t argus_ring_read_user(char __user *buf, size_t len)
{
	u8 *bounce;
	size_t cap = min_t(size_t, len, ARGUS_READ_BOUNCE_MAX);
	size_t copied = 0;
	unsigned int start_cpu;
	unsigned int step;
	int ret;

	if (len < ARGUS_HDR_LEN || !argus_rings)
		return -EINVAL;

	bounce = kvmalloc(cap, GFP_KERNEL);
	if (!bounce)
		return -ENOMEM;

	start_cpu = smp_processor_id();
	for (step = 0; step < nr_cpu_ids && copied < cap; step++) {
		unsigned int cpu = (start_cpu + step) % nr_cpu_ids;
		struct argus_cpu_ring *ring = &argus_rings[cpu];
		unsigned long flags;

		spin_lock_irqsave(&ring->lock, flags);
		while (ring->count && copied < cap) {
			u32 slot = ring->tail;
			u32 record_len = ring->lengths[slot];

			if (record_len > cap - copied) {
				if (!copied) {
					spin_unlock_irqrestore(&ring->lock,
							       flags);
					kvfree(bounce);
					return -EINVAL;
				}
				break;
			}

			memcpy(bounce + copied,
			       ring->data + (size_t)slot * ring->slot_size,
			       record_len);
			copied += record_len;
			ring->tail = (ring->tail + 1) % ring->slots;
			ring->count--;
		}
		spin_unlock_irqrestore(&ring->lock, flags);
	}

	if (!copied) {
		kvfree(bounce);
		return -EAGAIN;
	}

	ret = copy_to_user(buf, bounce, copied);
	kvfree(bounce);
	if (ret)
		return -EFAULT;
	return copied;
}

__poll_t argus_ring_poll(struct file *file, poll_table *wait)
{
	__poll_t mask = 0;

	poll_wait(file, &argus_read_wait, wait);
	if (argus_ring_has_data())
		mask |= EPOLLIN | EPOLLRDNORM;
	if (!atomic_read(&argus_running))
		mask |= EPOLLHUP;
	return mask;
}
