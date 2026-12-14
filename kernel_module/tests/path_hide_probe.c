// SPDX-License-Identifier: GPL-2.0
/*
 * Small stat-family probe for neozygisk_kernel.ko path_hide=1.
 *
 * Build:
 *   aarch64-linux-gnu-gcc -static -O2 -o path_hide_probe path_hide_probe.c
 *
 * Run as root, system (uid 1000), and an application uid to compare visibility.
 */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static void report(const char *name, int ret, int error, unsigned long long ino, long long size) {
    if (ret == 0)
        printf("%s: ok ino=%llu size=%lld\n", name, ino, size);
    else
        printf("%s: errno=%d (%s)\n", name, error, strerror(error));
}

int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "/data/system_de/neozygisk";
    struct stat st;
    struct statx stx;
    int ret;
    int error;

    printf("uid=%d path=%s\n", getuid(), path);

    errno = 0;
    ret = stat(path, &st);
    error = errno;
    report("stat", ret, error, ret == 0 ? st.st_ino : 0, ret == 0 ? (long long) st.st_size : 0);

    errno = 0;
    ret = lstat(path, &st);
    error = errno;
    report("lstat", ret, error, ret == 0 ? st.st_ino : 0, ret == 0 ? (long long) st.st_size : 0);

    errno = 0;
    ret = fstatat(AT_FDCWD, path, &st, 0);
    error = errno;
    report("fstatat", ret, error, ret == 0 ? st.st_ino : 0, ret == 0 ? (long long) st.st_size : 0);

    errno = 0;
    ret = statx(AT_FDCWD, path, 0, STATX_BASIC_STATS, &stx);
    error = errno;
    report("statx", ret, error, ret == 0 ? stx.stx_ino : 0,
           ret == 0 ? (long long) stx.stx_size : 0);

    return 0;
}
