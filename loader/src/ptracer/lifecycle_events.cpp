#include "lifecycle_events.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>

#include "logging.hpp"
#include "monitor.hpp"
#include "neozygisk_lifecycle_uapi.h"

namespace {

constexpr const char kEventPath[] = "/proc/neozygisk_lifecycle";

static_assert(sizeof(nz_lifecycle_event) == NZ_LIFECYCLE_EVENT_SIZE,
              "kernel lifecycle event ABI size mismatch");

}  // namespace

KernelLifecycleHandler::~KernelLifecycleHandler() {
    if (fd_ >= 0) close(fd_);
}

bool KernelLifecycleHandler::Init() {
    fd_ = open(kEventPath, O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (fd_ == -1) {
        // Absence is the normal case until the optional module is loaded. Do not turn it
        // into a monitor failure: the poll-based recovery path is still the fallback.
        if (errno == ENOENT || errno == EACCES || errno == ENODEV) {
            LOGI("kernel lifecycle event source is unavailable; keeping polling recovery");
        } else {
            PLOGE("open %s", kEventPath);
        }
        return true;
    }

    LOGI("kernel lifecycle event source connected");
    return true;
}

int KernelLifecycleHandler::GetFd() { return fd_; }

void KernelLifecycleHandler::HandleEvent(EventLoop &, uint32_t) {
    for (;;) {
        nz_lifecycle_event event{};
        const ssize_t read_size = read(fd_, &event, sizeof(event));
        if (read_size == static_cast<ssize_t>(sizeof(event))) {
            if (event.magic != NZ_LIFECYCLE_ABI_MAGIC ||
                event.version != NZ_LIFECYCLE_ABI_VERSION) {
                LOGE("kernel lifecycle: unknown event ABI magic=%u version=%u", event.magic,
                     event.version);
                continue;
            }
            monitor_.on_kernel_lifecycle_event(event);
            continue;
        }
        if (read_size == -1 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
        if (read_size == -1 && errno == EINTR) continue;
        if (read_size == 0) return;
        LOGE("kernel lifecycle: short read (%zd bytes)", read_size);
        return;
    }
}

bool KernelLifecycleHandler::write_command(const char *command) {
    if (fd_ < 0) return false;
    const size_t length = strlen(command);
    const ssize_t written = write(fd_, command, length);
    if (written != static_cast<ssize_t>(length)) {
        LOGW("kernel lifecycle: command '%s' failed: %s", command, strerror(errno));
        return false;
    }
    return true;
}

void KernelLifecycleHandler::TrackPid(pid_t pid) {
    if (fd_ < 0 || pid <= 1) return;

    char command[32];
    snprintf(command, sizeof(command), "track %d\n", pid);
    write_command(command);
}
