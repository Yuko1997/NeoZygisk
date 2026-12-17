// SPDX-License-Identifier: GPL-2.0

#include <linux/anon_inodes.h>
#include <linux/compiler.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/namei.h>
#include <linux/net.h>
#include <linux/path.h>
#include <linux/sched.h>
#include <linux/srcu.h>
#include <linux/stop_machine.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#include "neozygisk_kernel.h"

typedef int (*nz_anon_inode_getfd_fn)(const char *,
                                      const struct file_operations *, void *,
                                      int);
typedef long (*nz_copy_from_kernel_nofault_fn)(void *, const void *, size_t);
typedef long (*nz_copy_from_user_nofault_fn)(void *, const void __user *,
                                             size_t);
typedef long (*nz_copy_to_user_nofault_fn)(void __user *, const void *, size_t);
typedef long (*nz_strncpy_from_user_nofault_fn)(char *, const void __user *,
                                                long);
typedef char *(*nz_dentry_path_raw_fn)(struct dentry *, char *, int);
typedef const struct cred *(*nz_get_task_cred_fn)(struct task_struct *);
typedef void (*nz_put_cred_fn)(struct cred *);
typedef int (*nz_kern_path_fn)(const char *, unsigned int, struct path *);
typedef void (*nz_path_put_fn)(const struct path *);
typedef struct socket *(*nz_sock_from_file_fn)(struct file *);
typedef int (*nz_stop_machine_fn)(int (*)(void *), void *,
                                  const struct cpumask *);
typedef void (*nz_mmdrop_fn)(struct mm_struct *);

static unsigned long nz_anon_inode_getfd_addr;
static unsigned long nz_tracepoint_srcu_addr;
static unsigned long nz_copy_from_kernel_nofault_addr;
static unsigned long nz_copy_from_user_nofault_addr;
static unsigned long nz_copy_to_user_nofault_addr;
static unsigned long nz_strncpy_from_user_nofault_addr;
static unsigned long nz_dentry_path_raw_addr;
static unsigned long nz_get_task_cred_addr;
static unsigned long nz_put_cred_addr;
static unsigned long nz_kern_path_addr;
static unsigned long nz_path_put_addr;
static unsigned long nz_sock_from_file_addr;
static unsigned long nz_stop_machine_addr;
static unsigned long nz_mmdrop_addr;
static DEFINE_MUTEX(nz_compat_lock);

static int nz_compat_require(unsigned long *addr, const char *symbol) {
    unsigned long resolved;

    if (READ_ONCE(*addr)) return 0;

    mutex_lock(&nz_compat_lock);
    if (!*addr) *addr = nz_kallsyms_lookup(symbol);
    resolved = *addr;
    mutex_unlock(&nz_compat_lock);

    if (!resolved) {
        nz_pr_err("neozygisk_compat: cannot resolve %s\n", symbol);
        return -ENOENT;
    }
    return 0;
}

static void nz_compat_optional(unsigned long *addr, const char *symbol) {
    if (READ_ONCE(*addr)) return;

    mutex_lock(&nz_compat_lock);
    if (!*addr) *addr = nz_kallsyms_lookup(symbol);
    mutex_unlock(&nz_compat_lock);
}

int nz_compat_lifecycle_init(void) {
    int ret;

    ret = nz_compat_require(&nz_anon_inode_getfd_addr, "anon_inode_getfd");
    if (ret) return ret;
    return nz_compat_require(&nz_tracepoint_srcu_addr, "tracepoint_srcu");
}

void nz_compat_tracepoint_synchronize_unregister(void) {
    unsigned long srcu_addr = READ_ONCE(nz_tracepoint_srcu_addr);

    if (srcu_addr) synchronize_srcu((struct srcu_struct *) srcu_addr);
    synchronize_rcu();
}

int nz_compat_path_init(void) {
    int ret;

    ret = nz_compat_require(&nz_kern_path_addr, "kern_path");
    if (ret) return ret;
    ret = nz_compat_require(&nz_path_put_addr, "path_put");
    if (ret) return ret;
    ret = nz_compat_require(&nz_copy_from_user_nofault_addr,
                            "copy_from_user_nofault");
    if (ret) return ret;
    nz_compat_optional(&nz_strncpy_from_user_nofault_addr,
                       "strncpy_from_user_nofault");
    return nz_compat_require(&nz_copy_to_user_nofault_addr,
                             "copy_to_user_nofault");
}

int nz_compat_mnt_init(void) {
    int ret;

    ret = nz_compat_path_init();
    if (ret) return ret;
    ret = nz_compat_require(&nz_copy_from_kernel_nofault_addr,
                            "copy_from_kernel_nofault");
    if (ret) return ret;
    ret = nz_compat_require(&nz_dentry_path_raw_addr, "dentry_path_raw");
    if (ret) return ret;
    return nz_compat_require(&nz_stop_machine_addr, "stop_machine");
}

int nz_compat_vma_init(void) {
    int ret = nz_compat_require(&nz_mmdrop_addr, "__mmdrop");
    if (ret) return ret;
    ret = nz_compat_require(&nz_copy_from_user_nofault_addr,
                            "copy_from_user_nofault");
    if (ret) return ret;
    return nz_compat_require(&nz_copy_to_user_nofault_addr,
                             "copy_to_user_nofault");
}

int nz_compat_fd_init(void) {
    int ret;

    ret = nz_compat_path_init();
    if (ret) return ret;
    ret = nz_compat_require(&nz_get_task_cred_addr, "get_task_cred");
    if (ret) return ret;
    ret = nz_compat_require(&nz_put_cred_addr, "__put_cred");
    if (ret) return ret;
    return nz_compat_require(&nz_sock_from_file_addr, "sock_from_file");
}

static int __nocfi nz_call_anon_inode_getfd(unsigned long fn_addr,
                                            const char *name,
                                            const struct file_operations *fops,
                                            void *priv, int flags) {
    return ((nz_anon_inode_getfd_fn) fn_addr)(name, fops, priv, flags);
}

int nz_compat_anon_inode_getfd(const char *name,
                               const struct file_operations *fops, void *priv,
                               int flags) {
    unsigned long fn_addr = READ_ONCE(nz_anon_inode_getfd_addr);

    if (!fn_addr) return -ENOENT;
    return nz_call_anon_inode_getfd(fn_addr, name, fops, priv, flags);
}

static long __nocfi nz_call_copy_from_kernel_nofault(unsigned long fn_addr,
                                                     void *dst, const void *src,
                                                     size_t size) {
    return ((nz_copy_from_kernel_nofault_fn) fn_addr)(dst, src, size);
}

int nz_compat_copy_from_kernel_nofault(void *dst, const void *src,
                                       size_t size) {
    unsigned long fn_addr = READ_ONCE(nz_copy_from_kernel_nofault_addr);

    if (!fn_addr) return -ENOENT;
    return (int) nz_call_copy_from_kernel_nofault(fn_addr, dst, src, size);
}

static long __nocfi nz_call_copy_from_user_nofault(unsigned long fn_addr,
                                                   void *dst,
                                                   const void __user *src,
                                                   size_t size) {
    return ((nz_copy_from_user_nofault_fn) fn_addr)(dst, src, size);
}

int nz_compat_copy_from_user_nofault(void *dst, const void __user *src,
                                     size_t size) {
    unsigned long fn_addr = READ_ONCE(nz_copy_from_user_nofault_addr);

    if (!fn_addr) return -ENOENT;
    return (int) nz_call_copy_from_user_nofault(fn_addr, dst, src, size);
}

static long __nocfi nz_call_strncpy_from_user_nofault(unsigned long fn_addr,
                                                      char *dst,
                                                      const void __user *src,
                                                      long count) {
    return ((nz_strncpy_from_user_nofault_fn) fn_addr)(dst, src, count);
}

long nz_compat_strncpy_from_user_nofault(char *dst, const void __user *src,
                                         long count) {
    unsigned long fn_addr = READ_ONCE(nz_strncpy_from_user_nofault_addr);
    long i;

    if (!dst || !src || count <= 0) return -EINVAL;
    if (fn_addr)
        return nz_call_strncpy_from_user_nofault(fn_addr, dst, src, count);

    /* Fallback: read byte-by-byte until NUL so short strings near a page boundary never fault. */
    for (i = 0; i < count; i++) {
        char c = 0;
        int ret = nz_compat_copy_from_user_nofault(&c, (const char __user *) src + i, 1);

        if (ret) return ret;
        dst[i] = c;
        if (c == '\0') return i;
    }
    dst[count - 1] = '\0';
    return count;
}

static long __nocfi nz_call_copy_to_user_nofault(unsigned long fn_addr,
                                                 void __user *dst,
                                                 const void *src, size_t size) {
    return ((nz_copy_to_user_nofault_fn) fn_addr)(dst, src, size);
}

int nz_compat_copy_to_user_nofault(void __user *dst, const void *src,
                                   size_t size) {
    unsigned long fn_addr = READ_ONCE(nz_copy_to_user_nofault_addr);

    if (!dst || !src || !size || !fn_addr) return -ENOENT;
    return (int) nz_call_copy_to_user_nofault(fn_addr, dst, src, size);
}

int nz_compat_clear_user_nofault(void __user *dst, size_t size) {
    static const u8 zeros[64];
    unsigned long fn_addr = READ_ONCE(nz_copy_to_user_nofault_addr);
    size_t off = 0;

    if (!dst || !size || !fn_addr) return -ENOENT;
    while (off < size) {
        size_t chunk = min_t(size_t, sizeof(zeros), size - off);
        long ret = nz_call_copy_to_user_nofault(fn_addr,
                                                (u8 __user *) dst + off,
                                                zeros, chunk);

        if (ret) return (int) ret;
        off += chunk;
    }
    return 0;
}

static char *__nocfi nz_call_dentry_path_raw(unsigned long fn_addr,
                                             struct dentry *dentry, char *buf,
                                             int buflen) {
    return ((nz_dentry_path_raw_fn) fn_addr)(dentry, buf, buflen);
}

char *nz_compat_dentry_path_raw(struct dentry *dentry, char *buf, int buflen) {
    unsigned long fn_addr = READ_ONCE(nz_dentry_path_raw_addr);

    if (!fn_addr) return ERR_PTR(-ENOENT);
    return nz_call_dentry_path_raw(fn_addr, dentry, buf, buflen);
}

static const struct cred *__nocfi nz_call_get_task_cred(unsigned long fn_addr,
                                                        struct task_struct *task) {
    return ((nz_get_task_cred_fn) fn_addr)(task);
}

const struct cred *nz_compat_get_task_cred(struct task_struct *task) {
    unsigned long fn_addr = READ_ONCE(nz_get_task_cred_addr);

    if (!fn_addr) return NULL;
    return nz_call_get_task_cred(fn_addr, task);
}

static void __nocfi nz_call_put_cred(unsigned long fn_addr, struct cred *cred) {
    ((nz_put_cred_fn) fn_addr)(cred);
}

void nz_compat_put_cred(const struct cred *cred) {
    unsigned long fn_addr = READ_ONCE(nz_put_cred_addr);
    bool release;

    if (!cred || WARN_ON_ONCE(!fn_addr)) return;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 2, 0)
    release = atomic_dec_and_test(&((struct cred *) cred)->usage);
#else
    release = atomic_long_dec_and_test(&((struct cred *) cred)->usage);
#endif
    if (release) nz_call_put_cred(fn_addr, (struct cred *) cred);
}

static int __nocfi nz_call_kern_path(unsigned long fn_addr, const char *name,
                                     unsigned int flags, struct path *path) {
    return ((nz_kern_path_fn) fn_addr)(name, flags, path);
}

int nz_compat_kern_path(const char *name, unsigned int flags,
                        struct path *path) {
    unsigned long fn_addr = READ_ONCE(nz_kern_path_addr);

    if (!fn_addr) return -ENOENT;
    return nz_call_kern_path(fn_addr, name, flags, path);
}

static void __nocfi nz_call_path_put(unsigned long fn_addr,
                                     const struct path *path) {
    ((nz_path_put_fn) fn_addr)(path);
}

void nz_compat_path_put(const struct path *path) {
    unsigned long fn_addr = READ_ONCE(nz_path_put_addr);

    if (path && fn_addr) nz_call_path_put(fn_addr, path);
}

static struct socket *__nocfi nz_call_sock_from_file(unsigned long fn_addr,
                                                     struct file *file) {
    return ((nz_sock_from_file_fn) fn_addr)(file);
}

struct socket *nz_compat_sock_from_file(struct file *file) {
    unsigned long fn_addr = READ_ONCE(nz_sock_from_file_addr);

    if (!fn_addr) return NULL;
    return nz_call_sock_from_file(fn_addr, file);
}

static int __nocfi nz_call_stop_machine(unsigned long fn_addr,
                                        int (*fn)(void *), void *data,
                                        const struct cpumask *cpus) {
    return ((nz_stop_machine_fn) fn_addr)(fn, data, cpus);
}

int nz_compat_stop_machine(int (*fn)(void *), void *data,
                           const struct cpumask *cpus) {
    unsigned long fn_addr = READ_ONCE(nz_stop_machine_addr);

    if (!fn_addr) return -ENOENT;
    return nz_call_stop_machine(fn_addr, fn, data, cpus);
}

static void __nocfi nz_call_mmdrop(unsigned long fn_addr, struct mm_struct *mm) {
    ((nz_mmdrop_fn) fn_addr)(mm);
}

void nz_compat_mmdrop(struct mm_struct *mm) {
    unsigned long fn_addr = READ_ONCE(nz_mmdrop_addr);

    if (!mm || WARN_ON_ONCE(!fn_addr)) return;
    if (atomic_dec_and_test(&mm->mm_count)) nz_call_mmdrop(fn_addr, mm);
}
