#pragma once

#include <sys/types.h>

#include <set>
#include <map>
#include <string>
#include <string_view>

#include "main.hpp"
#include "types.hpp"

class AppMonitor;

/// Holds the state of one ABI's zygote and daemon: crash-loop detection, daemon creation
/// and the pre-injection checks.
class ZygoteAbiManager {
public:
    static constexpr int CRASH_LOOP_RETRY_COUNT = 5;
    static constexpr int CRASH_LOOP_WINDOW_SECONDS = 30;

    ZygoteAbiManager(AppMonitor& monitor, bool is_64bit);

    bool handle_daemon_exit_if_match(int pid, int process_status);
    bool handle_injector_exit_if_match(int pid, int process_status);
    const char* check_and_prepare_injection();

    /// Live-attach to this ABI's zygote and to system_server if they are up and not yet
    /// hooked. Explicit rearms wait for the heartbeat; steady-state recovery starts injectors
    /// asynchronously so the monitor event loop remains responsive. The flag reaches the
    /// daemon's module scan, for the rearm that asked for it.
    RearmResult rearm(bool ignore_disable, bool wait_for_injection = true);

    const Status& get_status() const;

    /// Records that a process answered the daemon's heartbeat, the only proof that it
    /// carries working hooks.
    void notify_injected(pid_t pid);

    /// Names the process the monitor is about to inject. The heartbeat arrives from the
    /// library before the target has renamed itself, so its comm cannot identify a zygote;
    /// this set is what separates a zygote from system_server or an app process that also
    /// answered a heartbeat.
    void expect_zygote_injection(pid_t pid);
    void cancel_zygote_injection(pid_t pid);

    /// Drops the state a dead zygote owned. A zygote the monitor has not replaced yet must
    /// not keep an `Injected` status: that status is what lets the monitor leave init alone.
    void notify_zygote_exited(pid_t pid);
    void set_daemon_info(std::string_view info);
    void set_daemon_crashed(std::string_view error);

    const char* const abi_name_;
    const std::string program_path_;

private:
    bool is_in_crash_loop();

    /// Starts this ABI's daemon if no live one is recorded. The started flag reports whether
    /// this call forked one, whose module snapshot is new and needs no refresh.
    bool ensure_daemon_created(bool* started = nullptr);

    /// Runs `tracer trace <pid> <mode_flag>` for one running process and waits for it.
    /// Returns whether the injector reported hooks; the library stays mapped either way.
    enum class AttachResult { Failed, Hooked, Started };
    AttachResult attach_running(pid_t pid, const char* mode_flag, const char* what,
                                bool wait_for_result);

    Status status_;
    StartCounter counter;

    /// The processes whose hooks the current daemon confirmed, which is what tells a hooked
    /// zygote from one that merely has the library mapped. Dropped when a new daemon starts.
    std::set<pid_t> hooked_;

    /// Live process identities known to be zygotes for this ABI, independent of a daemon
    /// session. `Injected` is still published only after the current daemon answers for one.
    std::set<pid_t> zygote_pids_;

    /// Zygotes whose injector has not answered yet. An entry is consumed by the heartbeat
    /// or dropped when the injector fails.
    std::set<pid_t> injecting_;
    std::map<pid_t, pid_t> async_injectors_;

    /// Absolute paths, resolved once from /proc/self/exe. Installing a new module ZIP can
    /// rename the live directory while the previous monitor is still running, so a relative
    /// path could resolve to the previous build until the next reboot.
    std::string tracer_path_;
    std::string daemon_path_;
    AppMonitor& monitor_;
};
