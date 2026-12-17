#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

struct path_sample {
    long long duration_ns;
    size_t bytes;
};

struct path_stat {
    const char *path;
    struct path_sample *samples;
};

static long long now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return -1;
    }
    return (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static int read_path(const char *path, size_t *bytes_out) {
    char buffer[65536];
    size_t total = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    for (;;) {
        ssize_t got = read(fd, buffer, sizeof(buffer));
        if (got < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        if (got == 0) {
            break;
        }
        total += (size_t)got;
    }
    close(fd);
    *bytes_out = total;
    return 0;
}

static int drop_to_uid(uid_t uid) {
    if (getuid() != 0) {
        return getuid() == uid ? 0 : -1;
    }
    if (setgroups(0, NULL) != 0) {
        return -1;
    }
    if (setgid(uid) != 0) {
        return -1;
    }
    if (setuid(uid) != 0) {
        return -1;
    }
    return 0;
}

int main(int argc, char **argv) {
    int iterations = 1000;
    int uid = -1;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--iterations") == 0 && i + 1 < argc) {
            iterations = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--uid") == 0 && i + 1 < argc) {
            uid = atoi(argv[++i]);
        } else {
            fprintf(stderr, "usage: %s [--iterations N] [--uid UID]\n", argv[0]);
            return 2;
        }
    }
    if (iterations <= 0) {
        fprintf(stderr, "iterations must be positive\n");
        return 2;
    }
    if (uid >= 0 && drop_to_uid((uid_t)uid) != 0) {
        fprintf(stderr, "cannot drop to uid %d: %s\n", uid, strerror(errno));
        return 3;
    }

    struct path_stat paths[] = {
        { .path = "/proc/self/maps" },
        { .path = "/proc/self/status" },
        { .path = "/proc/self/mountinfo" },
    };
    const size_t path_count = sizeof(paths) / sizeof(paths[0]);
    for (size_t i = 0; i < path_count; ++i) {
        paths[i].samples = calloc((size_t)iterations, sizeof(*paths[i].samples));
        if (!paths[i].samples) {
            fprintf(stderr, "out of memory\n");
            return 4;
        }
    }

    for (size_t i = 0; i < path_count; ++i) {
        for (int warmup = 0; warmup < 50; ++warmup) {
            size_t warmup_bytes = 0;
            if (read_path(paths[i].path, &warmup_bytes) != 0) {
                fprintf(stderr, "warmup failed for %s: %s\n", paths[i].path, strerror(errno));
                return 5;
            }
        }
    }

    for (int iteration = 0; iteration < iterations; ++iteration) {
        for (size_t i = 0; i < path_count; ++i) {
            size_t bytes = 0;
            long long start = now_ns();
            if (start < 0 || read_path(paths[i].path, &bytes) != 0) {
                fprintf(stderr, "read failed for %s: %s\n", paths[i].path, strerror(errno));
                return 6;
            }
            long long end = now_ns();
            if (end < 0) {
                return 6;
            }
            paths[i].samples[iteration].duration_ns = end - start;
            paths[i].samples[iteration].bytes = bytes;
        }
    }

    for (size_t i = 0; i < path_count; ++i) {
        for (int iteration = 0; iteration < iterations; ++iteration) {
            printf("%s,%d,%lld,%zu\n",
                   paths[i].path,
                   iteration + 1,
                   paths[i].samples[iteration].duration_ns,
                   paths[i].samples[iteration].bytes);
        }
        free(paths[i].samples);
    }
    return 0;
}
