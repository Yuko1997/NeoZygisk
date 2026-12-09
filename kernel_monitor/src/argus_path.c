/* SPDX-License-Identifier: GPL-2.0-only */
#include <linux/string.h>

#include "argus_internal.h"

/*
 * copy_from_user_nofault() is not exported by the target GKI kernel.
 * __arch_copy_from_user() is exported and, with pagefaults disabled,
 * provides the same non-sleeping, fault-tolerant copy semantics.
 */
unsigned long argus_copy_from_user_nofault(void *dst,
					    const void __user *src,
					    unsigned long n)
{
	unsigned long left;

	pagefault_disable();
	left = __arch_copy_from_user(dst, src, n);
	pagefault_enable();

	return left;
}

void argus_tlv_reset(struct argus_tlv_cursor *cur, u8 *buf, u32 cap)
{
	cur->buf = buf;
	cur->cap = cap;
	cur->len = 0;
	cur->truncated = false;
}

bool argus_tlv_add(struct argus_tlv_cursor *cur, u16 type, const void *data,
		   u32 len)
{
	struct argus_tlv *tlv;
	u32 total = ALIGN(sizeof(*tlv) + len, 4);

	if (total > U16_MAX || cur->len + total > cur->cap) {
		cur->truncated = true;
		return false;
	}

	tlv = (struct argus_tlv *)(cur->buf + cur->len);
	tlv->type = type;
	tlv->len = total;
	if (len)
		memcpy(tlv + 1, data, len);
	if (total > sizeof(*tlv) + len)
		memset((u8 *)tlv + sizeof(*tlv) + len, 0,
		       total - sizeof(*tlv) - len);
	cur->len += total;
	return true;
}

bool argus_tlv_add_string(struct argus_tlv_cursor *cur, u16 type,
			  const char *str)
{
	size_t len;

	if (!str)
		return false;
	len = strnlen(str, ARGUS_PATH_MAX - 1);
	return argus_tlv_add(cur, type, str, len + 1);
}

int argus_copy_user_path(const void __user *uptr, char *dst, size_t dst_len,
			 u32 *flags)
{
	const void __user *unsafe = uptr;
	size_t copied = 0;
	size_t limit;

	if (!dst || !dst_len)
		return -EINVAL;

	dst[0] = '\0';
	if (!uptr) {
		*flags |= ARGUS_EVF_FAULT;
		argus_stat_inc(ARGUS_STAT_PATH_FAIL);
		return -EFAULT;
	}

	unsafe = (const void __user *)untagged_addr((unsigned long)uptr);
	limit = dst_len;

	while (copied < limit) {
		size_t chunk = min_t(size_t, 32, limit - copied);
		unsigned long not_copied;
		size_t available;
		char *nul;

		not_copied = argus_copy_from_user_nofault(dst + copied,
							  unsafe + copied,
							  chunk);
		available = chunk - not_copied;
		nul = memchr(dst + copied, '\0', available);
		if (nul) {
			copied += (size_t)(nul - (dst + copied));
			dst[copied] = '\0';
			return (int)copied;
		}
		copied += available;
		if (not_copied) {
			*flags |= ARGUS_EVF_FAULT;
			argus_stat_inc(ARGUS_STAT_PATH_FAIL);
			dst[copied] = '\0';
			return copied ? (int)copied : -EFAULT;
		}
	}

	dst[dst_len - 1] = '\0';
	*flags |= ARGUS_EVF_TRUNCATED;
	return (int)dst_len - 1;
}

int argus_copy_user_sockaddr(const void __user *uptr, u32 addrlen, u8 *dst,
			     size_t dst_len, u32 *out_len, u32 *flags)
{
	const void __user *unsafe;
	u32 copy_len;

	*out_len = 0;
	if (!uptr || !addrlen)
		return 0;
	if (!dst || !dst_len)
		return -EINVAL;

	copy_len = min_t(u32, addrlen, dst_len);
	if (copy_len < addrlen)
		*flags |= ARGUS_EVF_TRUNCATED;

	unsafe = (const void __user *)untagged_addr((unsigned long)uptr);
	if (argus_copy_from_user_nofault(dst, unsafe, copy_len)) {
		*flags |= ARGUS_EVF_FAULT;
		return -EFAULT;
	}

	*out_len = copy_len;
	return 0;
}
