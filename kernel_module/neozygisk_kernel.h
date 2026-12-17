/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _NEOZYGISK_KERNEL_H
#define _NEOZYGISK_KERNEL_H

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/stdarg.h>

extern bool nz_lifecycle_enabled;
extern bool nz_path_hide_enabled;
extern bool nz_mnt_guard_enabled;
extern bool nz_vma_hide_enabled;
extern bool nz_fd_hide_enabled;
extern bool nz_inject_enabled;
extern bool nz_hide_module_enabled;
extern bool nz_module_hidden;

struct cred;
struct dentry;
struct file;
struct file_operations;
struct mm_struct;
struct path;
struct socket;

struct nz_strbuf {
    char *buf;
    size_t size;
    size_t len;
};

static inline __printf(2, 3) void nz_sb_printf(struct nz_strbuf *sb,
                                               const char *fmt, ...) {
    va_list args;
    int written;

    if (!sb || !sb->buf || sb->len + 1 >= sb->size) return;
    va_start(args, fmt);
    written = vscnprintf(sb->buf + sb->len, sb->size - sb->len, fmt, args);
    va_end(args);
    if (written > 0) sb->len += (size_t) written;
}

/*
 * hide_module=1 keeps the resident module out of procfs, sysfs and kallsyms.
 * It must also keep the module name out of dmesg.  When built with
 * NZ_STEALTH=1, log format strings are compiled out completely via no_printk()
 * so they do not even reside in .rodata.
 */
#ifdef NZ_STEALTH
#define nz_pr_info(fmt, ...) no_printk(fmt, ##__VA_ARGS__)
#define nz_pr_warn(fmt, ...) no_printk(fmt, ##__VA_ARGS__)
#define nz_pr_err(fmt, ...)  no_printk(fmt, ##__VA_ARGS__)
#else
#define nz_pr_info(fmt, ...)                    \
    do {                                        \
        if (READ_ONCE(nz_hide_module_enabled))  \
            pr_debug(fmt, ##__VA_ARGS__);       \
        else                                    \
            pr_info(fmt, ##__VA_ARGS__);        \
    } while (0)

#define nz_pr_warn(fmt, ...)                    \
    do {                                        \
        if (READ_ONCE(nz_hide_module_enabled))  \
            pr_debug(fmt, ##__VA_ARGS__);       \
        else                                    \
            pr_warn(fmt, ##__VA_ARGS__);        \
    } while (0)

#define nz_pr_err(fmt, ...)                     \
    do {                                        \
        if (READ_ONCE(nz_hide_module_enabled))  \
            pr_debug(fmt, ##__VA_ARGS__);       \
        else                                    \
            pr_err(fmt, ##__VA_ARGS__);         \
    } while (0)
#endif

int nz_ctl_init(void);
void nz_ctl_exit(void);
u32 nz_feature_caps(void);

int nz_compat_lifecycle_init(void);
void nz_compat_tracepoint_synchronize_unregister(void);
int nz_compat_path_init(void);
int nz_compat_mnt_init(void);
int nz_compat_vma_init(void);
int nz_compat_fd_init(void);
int nz_compat_anon_inode_getfd(const char *name,
                               const struct file_operations *fops, void *priv,
                               int flags);
int nz_compat_copy_from_kernel_nofault(void *dst, const void *src, size_t size);
int nz_compat_copy_from_user_nofault(void *dst, const void __user *src,
                                     size_t size);
int nz_compat_copy_to_user_nofault(void __user *dst, const void *src,
                                   size_t size);
long nz_compat_strncpy_from_user_nofault(char *dst, const void __user *src,
                                         long count);
int nz_compat_clear_user_nofault(void __user *dst, size_t size);
char *nz_compat_dentry_path_raw(struct dentry *dentry, char *buf, int buflen);
const struct cred *nz_compat_get_task_cred(struct task_struct *task);
void nz_compat_put_cred(const struct cred *cred);
int nz_compat_kern_path(const char *name, unsigned int flags,
                        struct path *path);
void nz_compat_path_put(const struct path *path);
struct socket *nz_compat_sock_from_file(struct file *file);
int nz_compat_stop_machine(int (*fn)(void *), void *data,
                           const struct cpumask *cpus);
void nz_compat_mmdrop(struct mm_struct *mm);

int nz_lifecycle_init(void);
void nz_lifecycle_exit(void);
int nz_lifecycle_open_fd(void);
int nz_lifecycle_format_status(struct nz_strbuf *sb);
int nz_lifecycle_handle_cmd(char *cmd);

int nz_path_hide_init(void);
void nz_path_hide_exit(void);
int nz_path_hide_format_status(struct nz_strbuf *sb);
int nz_path_hide_handle_cmd(char *cmd);

int nz_mnt_guard_init(void);
void nz_mnt_guard_exit(void);
int nz_mnt_guard_format_status(struct nz_strbuf *sb);
int nz_mnt_guard_handle_cmd(char *cmd);

int nz_vma_hide_init(void);
void nz_vma_hide_exit(void);
void nz_vma_hide_on_exit(struct task_struct *task);
int nz_vma_hide_format_status(struct nz_strbuf *sb);
int nz_vma_hide_handle_cmd(char *cmd);

int nz_fd_hide_init(void);
void nz_fd_hide_exit(void);
void nz_fd_hide_on_exit(struct task_struct *task);
bool nz_fd_hide_is_probe_active(void);
int nz_fd_hide_format_status(struct nz_strbuf *sb);
int nz_fd_hide_handle_cmd(char *cmd);

struct nz_inject_req;
struct nz_p2_read_req;
int nz_inject_init(void);
void nz_inject_exit(void);
int nz_inject_handle_cmd(char *cmd);
int nz_inject_format_status(struct nz_strbuf *sb);
int nz_inject_arm(struct nz_inject_req *req);
int nz_inject_p2_read(const struct nz_p2_read_req *req);

int nz_module_hide_prepare(void);
void nz_module_hide_exit(void);
unsigned long nz_kallsyms_lookup(const char *name);

static inline bool nz_module_get(void) {
    if (READ_ONCE(nz_module_hidden)) {
        __module_get(THIS_MODULE);
        return true;
    }

    return try_module_get(THIS_MODULE);
}

static inline void nz_module_put(void) {
    module_put(THIS_MODULE);
}

#endif /* _NEOZYGISK_KERNEL_H */
