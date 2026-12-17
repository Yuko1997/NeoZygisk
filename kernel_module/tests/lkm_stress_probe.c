#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <linux/stat.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile int g_stop = 0;
static const char *g_target = "/data/system_de/neozygisk";

static int verify_edge_cases(const char *target) {
    long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) {
        perror("sysconf(_SC_PAGESIZE)");
        return 1;
    }

    char *mem = mmap(NULL, (size_t)page_size * 2, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) {
        perror("mmap");
        return 1;
    }
    if (mprotect(mem + page_size, (size_t)page_size, PROT_NONE) != 0) {
        perror("mprotect");
        munmap(mem, (size_t)page_size * 2);
        return 1;
    }

    size_t len = strlen(target) + 1;
    if (len >= (size_t)page_size) {
        fprintf(stderr, "target path too long for page-boundary probe\n");
        munmap(mem, (size_t)page_size * 2);
        return 1;
    }

    /* Place target right before an unmapped PROT_NONE page to catch over-reads. */
    char *edge_str = mem + page_size - len;
    memcpy(edge_str, target, len);

    struct stat st;
    memset(&st, 0xAA, sizeof(st));
    errno = 0;
    int r1 = fstatat(AT_FDCWD, edge_str, &st, 0);
    int e1 = errno;
    int leaked1 = 0;
    for (size_t i = 0; i < sizeof(st); ++i) {
        unsigned char b = ((unsigned char *)&st)[i];
        if (b != 0xAA && b != 0x00) {
            leaked1 = 1;
            break;
        }
    }
    printf("EDGE_FSTATAT: ret=%d errno=%d leaked=%d\n", r1, e1, leaked1);

    struct statx stx;
    memset(&stx, 0xBB, sizeof(stx));
    errno = 0;
    int r2 = (int)syscall(__NR_statx, AT_FDCWD, edge_str, 0, STATX_BASIC_STATS, &stx);
    int e2 = errno;
    int leaked2 = 0;
    for (size_t i = 0; i < sizeof(stx); ++i) {
        unsigned char b = ((unsigned char *)&stx)[i];
        if (b != 0xBB && b != 0x00) {
            leaked2 = 1;
            break;
        }
    }
    printf("EDGE_STATX: ret=%d errno=%d leaked=%d\n", r2, e2, leaked2);

    char norm_buf[512];
    snprintf(norm_buf, sizeof(norm_buf), "/%s/./", target);
    errno = 0;
    int r3 = fstatat(AT_FDCWD, norm_buf, &st, 0);
    int e3 = errno;
    printf("NORM_FSTATAT: ret=%d errno=%d\n", r3, e3);

    munmap(mem, (size_t)page_size * 2);
    return (r1 == -1 && e1 == ENOENT && !leaked1 &&
            r2 == -1 && e2 == ENOENT && !leaked2 &&
            r3 == -1 && e3 == ENOENT)
               ? 0
               : 2;
}

static void *stress_worker(void *arg) {
    int id = *(int *)arg;
    struct stat st;
    struct statx stx;

    while (!g_stop) {
        fstatat(AT_FDCWD, g_target, &st, 0);
        syscall(__NR_statx, AT_FDCWD, g_target, 0, STATX_BASIC_STATS, &stx);
        if (id == 0) {
            pid_t pid = fork();
            if (pid == 0) {
                unshare(CLONE_NEWNS);
                _exit(0);
            } else if (pid > 0) {
                waitpid(pid, NULL, 0);
            }
        }
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--verify-edge") == 0) {
        const char *target = argc >= 3 ? argv[2] : g_target;
        return verify_edge_cases(target);
    }
    if (argc >= 2 && strcmp(argv[1], "--stress") == 0) {
        int secs = argc >= 3 ? atoi(argv[2]) : 4;
        if (secs <= 0) secs = 1;
        if (argc >= 4) g_target = argv[3];

        pthread_t threads[4];
        int ids[4] = {0, 1, 2, 3};
        for (int i = 0; i < 4; ++i) {
            if (pthread_create(&threads[i], NULL, stress_worker, &ids[i]) != 0) {
                perror("pthread_create");
                return 3;
            }
        }
        sleep((unsigned int)secs);
        g_stop = 1;
        for (int i = 0; i < 4; ++i) {
            pthread_join(threads[i], NULL);
        }
        printf("STRESS_DONE secs=%d\n", secs);
        return 0;
    }

    fprintf(stderr, "usage: %s --verify-edge [PATH] | --stress [SECS] [PATH]\n", argv[0]);
    return 1;
}
