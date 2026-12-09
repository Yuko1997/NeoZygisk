// SPDX-License-Identifier: GPL-2.0-only
#include <stddef.h>
#include <stdio.h>

#include <argusdroid.h>

_Static_assert(sizeof(struct argus_hdr) == 96, "argus_hdr size");
_Static_assert(offsetof(struct argus_hdr, seq) == 16, "argus_hdr.seq offset");
_Static_assert(offsetof(struct argus_hdr, uid) == 48, "argus_hdr.uid offset");
_Static_assert(offsetof(struct argus_hdr, tail_len) == 72,
	       "argus_hdr.tail_len offset");
_Static_assert(offsetof(struct argus_hdr, comm) == 80, "argus_hdr.comm offset");
_Static_assert(sizeof(struct argus_tlv) == 4, "argus_tlv size");
_Static_assert(sizeof(struct argus_proc_info) == 8, "argus_proc_info size");
_Static_assert(sizeof(struct argus_syscall_info) == 56,
	       "argus_syscall_info size");
_Static_assert(ARGUS_ACTION_WORD(ARGUS_ACT_SYSCALL_RAW) == 48,
	       "SYSCALL_RAW action word");

int main(void)
{
	printf("abi=%u magic=0x%08x hdr_len=%u max_record=%u actions=%u\n",
	       ARGUS_ABI_VERSION, ARGUS_ABI_MAGIC, ARGUS_HDR_LEN,
	       ARGUS_MAX_RECORD, ARGUS_ACTION_BITS);
	printf("argus_hdr=%zu syscall_info=%zu tlv=%zu\n",
	       sizeof(struct argus_hdr), sizeof(struct argus_syscall_info),
	       sizeof(struct argus_tlv));
	return 0;
}
