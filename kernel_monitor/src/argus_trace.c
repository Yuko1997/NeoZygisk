/* SPDX-License-Identifier: GPL-2.0-only */
#include <linux/string.h>
#include <linux/tracepoint.h>

#include "argus_internal.h"

struct argus_tp_lookup {
	const char *name;
	struct tracepoint *tp;
};

static void argus_tp_find(struct tracepoint *tp, void *priv)
{
	struct argus_tp_lookup *lookup = priv;

	if (!lookup->tp && tp->name && !strcmp(tp->name, lookup->name))
		lookup->tp = tp;
}

struct tracepoint *argus_find_tracepoint(const char *name)
{
	struct argus_tp_lookup lookup = {
		.name = name,
	};

	for_each_kernel_tracepoint(argus_tp_find, &lookup);
	return lookup.tp;
}

int argus_tracepoint_register(struct tracepoint **slot, const char *name,
			      void *probe)
{
	struct tracepoint *tp;
	int ret;

	tp = argus_find_tracepoint(name);
	if (!tp)
		return -ENOENT;

	ret = tracepoint_probe_register(tp, probe, NULL);
	if (ret)
		return ret;

	*slot = tp;
	return 0;
}

void argus_tracepoint_unregister(struct tracepoint **slot, void *probe)
{
	if (!slot || !*slot)
		return;
	(void)tracepoint_probe_unregister(*slot, probe, NULL);
	*slot = NULL;
}
