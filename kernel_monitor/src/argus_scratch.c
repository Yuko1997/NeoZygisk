/* SPDX-License-Identifier: GPL-2.0-only */
#include "argus_internal.h"

struct argus_scratch __percpu *argus_scratch;

int argus_scratch_init(void)
{
	unsigned int cpu;

	argus_scratch = alloc_percpu(struct argus_scratch);
	if (!argus_scratch)
		return -ENOMEM;

	for_each_possible_cpu(cpu)
		spin_lock_init(&per_cpu_ptr(argus_scratch, cpu)->lock);

	return 0;
}

void argus_scratch_exit(void)
{
	free_percpu(argus_scratch);
	argus_scratch = NULL;
}

struct argus_scratch *argus_scratch_begin(unsigned long *flags)
{
	struct argus_scratch *scratch = get_cpu_ptr(argus_scratch);

	spin_lock_irqsave(&scratch->lock, *flags);
	return scratch;
}

void argus_scratch_end(struct argus_scratch *scratch, unsigned long flags)
{
	spin_unlock_irqrestore(&scratch->lock, flags);
	put_cpu_ptr(argus_scratch);
}
