/* SPDX-License-Identifier: GPL-2.0-only */
#include <linux/preempt.h>

#include "argus_internal.h"

void argus_stat_inc(enum argus_stat_id id)
{
	struct argus_cpu_stats *stats;

	if (WARN_ON_ONCE(id >= ARGUS_STAT_COUNT))
		return;

	preempt_disable();
	stats = this_cpu_ptr(argus_stats);
	stats->values[id]++;
	preempt_enable();
}

void argus_stats_reset(void)
{
	unsigned int cpu;

	for_each_possible_cpu(cpu) {
		struct argus_cpu_stats *stats = per_cpu_ptr(argus_stats, cpu);

		memset(stats, 0, sizeof(*stats));
	}
}

void argus_stats_sum(struct argus_stats_total *total)
{
	unsigned int cpu;
	unsigned int id;

	memset(total, 0, sizeof(*total));

	for_each_possible_cpu(cpu) {
		struct argus_cpu_stats *stats = per_cpu_ptr(argus_stats, cpu);

		for (id = 0; id < ARGUS_STAT_COUNT; id++)
			total->values[id] += stats->values[id];
	}
}
