#pragma once

#include <sys/socket.h>
#include <sys/un.h>

#include <map>
#include <set>
#include <string>
#include <vector>

#include "event_loop.hpp"
#include "lifecycle_events.hpp"
#include "main.hpp"
#include "neozygisk_lifecycle_uapi.h"
#include "types.hpp"
#include "zygote_abi.hpp"

// Helper to check ptrace status.
static inline bool stopped_with(int status, int sig, int event) {
    return WIFSTOPPED(status) && (status >> 8 == (sig | (event << 8)));
}

/**
 * @brief Defines the main application class for the NeoZygisk init monitor.
 *
 * This file contains the primary architectural components of the monitor daemon.
 * The core design is a single-threaded, event-driven application encapsulated
 * within the `AppMonitor` class.
 *
 * @section Architecture Overview
 *
 * The monitor's architecture is designed for stability and clarity. It revolves
 * around a central EventLoop that dispatches events to specialized, private
 * handler classes. These handlers translate low-level system events into high-level
 * commands for the main AppMonitor to process.
 *
 *
 *                       +-----------------------------------------+
 *                       |              KERNEL SPACE               |
 *                       +-----------------------------------------+
 *                            ^               ^                ^
 *                            | (ptrace)      | (signals)      | (socket I/O)
 *                            |               |                |
 *  +---------------------------------------------------------------------------------------+
 *  |                       USER SPACE (The Monitor Process)                                |
 *  |                                                                                       |
 *  |  +---------------------------------------------------------------------------------+  |
 *  |  | AppMonitor Class                                                                |  |
 *  |  |                                                                                 |  |
 *  |  |  +--------------------------+        +--------------------------------------+   |  |
 *  |  |  |        EventLoop         | <------|       Registers self with loop       |   |  |
 *  |  |  |--------------------------|        +--------------------------------------+   |  |
 *  |  |  |                          |                            |                      |  |
 *  |  |  | .Loop() method blocks,   |          (private members) |                      |  |
 *  |  |  |   waiting for events...  |       +--------------------+-------------------+  |  |
 *  |  |  |                          |       |                    |          (ptrace) |  |  |
 *  |  |  +-- dispatches events to --+       V                    V                   |  |  |
 *  |  |              |                +---------------+    +----------------+        |  |  |
 *  |  |              +--------->      | SocketHandler |    | SigChldHandler |<-------+  |  |
 *  |  |                               +---------------+    +----------------+           |  |
 *  |  |                                     ^                      ^                    |  |
 *  |  +-------------------------------------|----------------------|--------------------+  |
 *  |                                        | (calls public API)   | (calls public API)    |
 *  |                                        V                      V                       |
 *  |  +---------------------------------------------------------------------------------+  |
 *  |  |       AppMonitor Public Interface (request_stop(), update_status(), etc.)       |  |
 *  |  +---------------------------------------------------------------------------------+  |
 *  |                                        |                                              |
 *  |                                        | delegates ABI-specific logic to...           |
 *  |                                        V                                              |
 *  |                             +------------------------+                                |
 *  |                             |   ZygoteAbiManagers    |                                |
 *  |                             |   (zygote64_, etc.)    |                                |
 *  |                             +------------------------+                                |
 *  |                                                                                       |
 *  +---------------------------------------------------------------------------------------+
 *                ^                           ^                              ^
 *                |                           |                              |
 *          +-----------+               +-----------+                 +--------------+
 *          | User/CLI  |               |   Zygote  |                 | File System  |
 *          | (ctl cmd) |               |(fork/exec)|                 | (module.prop)|
 *          +-----------+               +-----------+                 +--------------+
 *
 * @section Component Roles
 *
 * 1.  **AppMonitor**: The central orchestrator and owner of all other components. It holds the
 *     application's high-level state (like `tracing_state_`) and exposes a clean public API for
 *     state transitions (e.g., `request_stop()`). It delegates ABI-specific tasks.
 *
 * 2.  **EventLoop**: A simple, generic, and passive engine. Its only job is to wait efficiently
 *     on multiple file descriptors (using `epoll`) and to wake up the correct handler when an
 *     event occurs. It is completely unaware of `ptrace`, Zygote, or sockets.
 *
 * 3.  **SocketHandler** (Private Nested Class): An internal implementation detail of AppMonitor. It
 *     owns the UNIX domain socket file descriptor. Its role is to listen for incoming user
 *     commands, parse the raw data, and translate them into clear, high-level calls to the
 *     AppMonitor's public interface (e.g., `monitor_.request_exit()`).
 *
 * 4.  **SigChldHandler** (Private Nested Class): The core of the monitoring logic. It owns the
 *     `signalfd` for `SIGCHLD` and is responsible for the entire `ptrace` lifecycle. It catches
 *     events like new process creation and `execve` calls. Like the SocketHandler, it translates
 *     these low-level system events into high-level calls and delegates ABI-specific logic to
 *     the appropriate manager.
 *
 * 5.  **ZygoteAbiManager**: A helper class that encapsulates all the state (`Status`, counters) and
 *     behavior (daemon creation, crash-loop detection) for a single architecture (64-bit or
 *     32-bit). This prevents code duplication and cleanly separates the logic for managing each
 *     Zygote type.
 */

class AppMonitor {
public:
    static constexpr char SOCKET_NAME[] = "init_monitor";

    AppMonitor();

    // Public Lifecycle Methods
    bool prepare_environment();
    void run();

    // Public Interface for state changes and notifications
    void update_status();
    void request_start();
    void request_stop(std::string reason);
    void request_exit();

    /// Refreshes the module snapshot and attaches to whatever is up and not yet hooked.
    /// The result is what the caller over the control socket is answered with.
    RearmResult request_rearm(bool ignore_disable);
    void notify_init_detached();
    void notify_stop_detach_failed();

    /// Leaves init untraced once every zygote it forks for this boot has been injected.
    /// The monitor keeps watching those processes and re-seizes init when one of them dies,
    /// so a zygote restart is still caught without holding a permanent TracerPid on init.
    void notify_steady_detached();
    void notify_steady_detach_failed();
    void on_lifecycle_tick();
    void note_injection_activity();
    void notify_injection_failed();
    void track_steady_pid(pid_t pid);
    void on_kernel_lifecycle_event(const nz_lifecycle_event &event);
    void track_kernel_lifecycle_pid(pid_t pid);
    bool is_init_attached() const;
    bool is_steady_detach_pending() const;
    bool is_steady_attach_retry() const;
    bool revalidate_steady_detach();
    void set_native_zygote_status(const std::string &status);

    // Public Accessors for owned components
    ZygoteAbiManager &get_abi_manager();
    TracingState get_tracing_state() const;

private:
    class SocketHandler : public EventHandler {
    public:
        explicit SocketHandler(AppMonitor &monitor) : monitor_(monitor) {}
        bool Init();
        int GetFd() override;
        void HandleEvent(EventLoop &loop, uint32_t) override;
        ~SocketHandler() override;

    private:
        /// Sends a rearm verdict back to the sender of the command, when it bound an
        /// address to receive one on.
        void answer(const struct sockaddr_un &peer, socklen_t peerlen, RearmResult result);

        AppMonitor &monitor_;
        std::vector<uint8_t> buf_;
        int sock_fd_ = -1;
    };

    class SigChldHandler : public EventHandler {
    public:
        enum class AdoptResult { Adopted, AlreadyGone, Failed };

        explicit SigChldHandler(AppMonitor &monitor) : monitor_(monitor) {}
        bool Init();
        int GetFd() override;
        void HandleEvent(EventLoop &, uint32_t) override;
        ~SigChldHandler() override;

        /// True while a forked child is still waiting for its exec event. Init must stay
        /// attached until these are resolved: they may be the zygote the monitor started for.
        bool has_pending_candidates() const { return !process_.empty(); }

        /// Drops candidates whose process is already gone. An auto-attached child can exit
        /// before its first stop event is handled, and a pid kept past that point would make
        /// `has_pending_candidates()` true for the rest of the boot.
        void prune_dead_candidates();
        AdoptResult adopt_forked_child(pid_t pid);
        bool native_fallback_active() const { return native_zygote_fallback_; }

    private:
        void handleChildEvent(int pid, int &status);
        void handleParentEvent(int pid, int &status);
        void handleNewProcess(int pid, int status);
        void handleTracedProcess(int pid, int &status);

        // returns true if process was promoted/injected, false if it should be detached
        bool handleExecEvent(int pid, int &status);

        AppMonitor &monitor_;
        int signal_fd_ = -1;
        int status_ = 0;
        std::set<pid_t> process_;
        std::set<pid_t> stub_processes_;
        bool native_zygote_fallback_ = false;
        unsigned int native_zygote_failures_ = 0;

        void handle_native_zygote_failure();
    };

    /// Drives the low-frequency checks the monitor needs after it stops tracing init: when
    /// the boot-time injection has settled, and whether a watched process has gone away.
    class LifecycleHandler : public EventHandler {
    public:
        explicit LifecycleHandler(AppMonitor &monitor) : monitor_(monitor) {}
        bool Init();
        int GetFd() override;
        void HandleEvent(EventLoop &, uint32_t) override;
        void SetInterval(int milliseconds);
        ~LifecycleHandler() override;

    private:
        AppMonitor &monitor_;
        int fd_ = -1;
    };

    void set_tracing_state(TracingState state);
    void write_monitor_status_section(std::string &status_text);
    void write_abi_status_section(std::string &status_text, const Status &daemon_status);
    void sync_module_card(const Status &daemon_status);
    void write_native_status_section(std::string &status_text);
    const char *module_status_emoji(const Status &daemon_status) const;
    bool steady_detach_ready(long long now_ms) const;
    bool check_steady_watch(long long now_ms);
    bool retry_steady_tracking();
    bool has_live_watched_zygote() const;
    bool adopt_init_fork_allowed() const;
    void scan_steady_state(long long now_ms);

    // Owned Components (Declaration order must match initializer list)
    EventLoop event_loop_;
    SocketHandler socket_handler_;
    SigChldHandler ptrace_handler_;
    ZygoteAbiManager zygote_;
    LifecycleHandler lifecycle_handler_;
    KernelLifecycleHandler kernel_lifecycle_handler_;

    // Private State
    TracingState tracing_state_;
    std::string monitor_stop_reason_;
    std::string prop_path_;
    std::string status_path_;
    std::string last_display_;
    std::string last_status_;
    std::string module_prop_path_;
    std::string last_mod_prop_emoji_;
    ino_t last_mod_prop_ino_ = 0;
    long long last_mod_prop_mtime_sec_ = 0;
    long long last_mod_prop_mtime_nsec_ = 0;
    off_t last_mod_prop_size_ = 0;
    // The status readout, in the order it is rendered: the module's own metadata, then
    // the live state, then whatever the daemon reports, then the closing description.
    std::string metadata_section_;
    std::string description_;
    std::string native_zygote_status_;
    struct SteadyProcess {
        unsigned long long start_time = 0;
        int probe_failures = 0;
        long long last_probe_warning_ms = 0;
    };
    bool init_attached_ = true;
    bool steady_detach_pending_ = false;
    bool steady_attach_retry_ = false;
    long long detach_not_before_ms_ = 0;
    long long steady_rearm_at_ms_ = 0;
    long long steady_next_scan_ms_ = 0;
    int steady_rearm_attempts_ = 0;
    std::map<pid_t, SteadyProcess> steady_watch_;
    std::set<pid_t> steady_track_retry_;
};
