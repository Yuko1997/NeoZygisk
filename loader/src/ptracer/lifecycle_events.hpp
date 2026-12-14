#pragma once

#include <sys/types.h>

#include "event_loop.hpp"

class AppMonitor;

/// Optional kernel-side fork/exec event source. When neozygisk_kernel.ko lifecycle=1 is loaded,
/// the monitor obtains an anonymous event fd via prctl, reads it from its epoll loop, and can
/// seize an init child before it execs. When the module is absent the monitor keeps its polling
/// recovery path unchanged.
class KernelLifecycleHandler : public EventHandler {
public:
    explicit KernelLifecycleHandler(AppMonitor &monitor) : monitor_(monitor) {}
    ~KernelLifecycleHandler() override;

    bool Init();
    int GetFd() override;
    void HandleEvent(EventLoop &loop, uint32_t event) override;

    bool available() const { return fd_ >= 0; }

    /// Seeds the kernel's tracked-zygote set for a late load or a zygote it did not see exec.
    void TrackPid(pid_t pid);

private:
    bool write_command(const char *command);

    AppMonitor &monitor_;
    int fd_ = -1;
};
