#include "zygote_abi.hpp"

#include <libgen.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <csignal>
#include <ctime>
#include <cstring>
#include <iterator>
#include <vector>

#include "daemon.hpp"
#include "logging.hpp"
#include "monitor.hpp"
#include "utils.hpp"

namespace {

// The daemon's length counts the terminator, so the payload carries a trailing NUL. Strip
// it where both senders converge, to keep the status file plain text.
std::string_view without_trailing_nuls(std::string_view text) {
    while (!text.empty() && text.back() == '\0') text.remove_suffix(1);
    return text;
}

constexpr long long kInjectorTimeoutMs = 20 * 1000;

long long monotonic_ms() {
    struct timespec now{};
    clock_gettime(CLOCK_MONOTONIC, &now);
    return static_cast<long long>(now.tv_sec) * 1000 + now.tv_nsec / 1000000;
}

/// A zygote the monitor caught at exec is parked in SIGSTOP until its injector seizes it,
/// and traced by that injector while it works. A second injector would fight the first, and
/// would fail with the library not yet mapped, which reads as a zygote needing a restart.
bool injection_in_flight(pid_t pid) {
    if (get_tracer_pid(pid) > 0) return true;
    char state = get_process_state(pid);
    return state == 'T' || state == 't';
}

}  // namespace

ZygoteAbiManager::ZygoteAbiManager(AppMonitor& monitor, bool is_64bit)
    : abi_name_(is_64bit ? "64" : "32"),
      program_path_(is_64bit ? "/system/bin/app_process64" : "/system/bin/app_process32"),
      monitor_(monitor) {
    const auto& module_dir = get_module_dir();
    tracer_path_ = module_dir + (is_64bit ? "/bin/zygisk-ptrace64" : "/bin/zygisk-ptrace32");
    daemon_path_ = module_dir + (is_64bit ? "/bin/zygiskd64" : "/bin/zygiskd32");
}

const Status& ZygoteAbiManager::get_status() const { return status_; }

void ZygoteAbiManager::notify_injected(pid_t pid) {
    if (pid <= 0) return;
    hooked_.insert(pid);

    // The daemon answers the heartbeat of every process our library reaches, and the
    // heartbeat arrives before the target has finished renaming itself. Only a pid the
    // monitor handed to an injector as a zygote earns the zygote state.
    const bool expected = injecting_.erase(pid) > 0;
    if (!expected && zygote_pids_.count(pid) == 0) return;
    zygote_pids_.insert(pid);
    // The spawn injector sends the notice before its heartbeat. A standalone
    // replacement queues it in rearm() before launching the injector.
    if (expected) daemon_needs_zygote_restart_ = false;
    status_.zygote = ZygoteState::Injected;
    monitor_.track_steady_pid(pid);
    monitor_.note_injection_activity();
}

void ZygoteAbiManager::expect_zygote_injection(pid_t pid) {
    if (pid > 0) injecting_.insert(pid);
}

void ZygoteAbiManager::cancel_zygote_injection(pid_t pid) { injecting_.erase(pid); }

void ZygoteAbiManager::notify_zygote_exited(pid_t pid) {
    const bool was_zygote = zygote_pids_.erase(pid) > 0;
    injecting_.erase(pid);
    hooked_.erase(pid);
    if (was_zygote && zygote_pids_.empty()) daemon_needs_zygote_restart_ = true;
    if (was_zygote && status_.zygote != ZygoteState::NeedsRestart) {
        bool still_injected = false;
        if (status_.daemon_running) {
            for (const pid_t zygote : zygote_pids_) {
                if (hooked_.count(zygote) != 0) {
                    still_injected = true;
                    break;
                }
            }
        }
        status_.zygote = still_injected ? ZygoteState::Injected : ZygoteState::NotInjected;
    }
}

void ZygoteAbiManager::set_daemon_info(std::string_view info) {
    status_.daemon_info = without_trailing_nuls(info);
}

void ZygoteAbiManager::set_daemon_crashed(std::string_view error) {
    status_.daemon_running = false;
    if (status_.zygote != ZygoteState::NeedsRestart) {
        status_.zygote = ZygoteState::NotInjected;
    }
    status_.daemon_error_info = without_trailing_nuls(error);
}

bool ZygoteAbiManager::is_in_crash_loop() {
    struct timespec now{};
    clock_gettime(CLOCK_MONOTONIC, &now);
    if (now.tv_sec - counter.last_start_time.tv_sec < ZygoteAbiManager::CRASH_LOOP_WINDOW_SECONDS) {
        counter.count++;
    } else {
        counter.count = 1;
    }
    counter.last_start_time = now;
    return counter.count >= ZygoteAbiManager::CRASH_LOOP_RETRY_COUNT;
}

bool ZygoteAbiManager::ensure_daemon_created() {
    if (status_.daemon_pid == -1) {
        // Nothing the previous daemon session confirmed carries over: its socket,
        // companions and module memfds went with it. Known zygote identities remain useful,
        // but `Injected` is republished only when the replacement daemon answers a heartbeat.
        hooked_.clear();
        injecting_.clear();
        daemon_needs_zygote_restart_ = false;
        status_.zygote = ZygoteState::NotInjected;
        auto pid = fork();
        if (pid < 0) {
            PLOGE("create daemon (abi=%s)", abi_name_);
            return false;
        }
        if (pid == 0) {
            // Bind the daemon's lifetime to this monitor: a daemon whose monitor is gone
            // is unreachable, since the next one rebinds the socket name from under it, and
            // would hold a retired session's memfds and companion sockets for good. The
            // signal survives execve; re-checking the parent closes the race where the
            // monitor exits before it was armed.
            prctl(PR_SET_PDEATHSIG, SIGKILL);
            if (getppid() == 1) _exit(1);

            execl(daemon_path_.c_str(), daemon_path_.c_str(), "--workdir",
                  zygiskd::GetTmpPath().c_str(), nullptr);
            PLOGE("exec daemon %s", daemon_path_.c_str());
            exit(1);
        }
        status_.supported = true;
        status_.daemon_pid = pid;
        status_.daemon_running = true;
    }
    return status_.daemon_running;
}

const char* ZygoteAbiManager::check_and_prepare_injection() {
    if (is_in_crash_loop()) {
        monitor_.request_stop("zygote crashed");
        return nullptr;
    }
    if (!ensure_daemon_created()) {
        monitor_.request_stop("daemon not running");
        return nullptr;
    }
    return tracer_path_.c_str();
}

bool ZygoteAbiManager::handle_daemon_exit_if_match(int pid, int process_status) {
    if (status_.supported && pid == status_.daemon_pid) {
        auto status_str = parse_status(process_status);
        LOGW("ZygoteAbiManager: daemon%s (pid %d) exited: %s", abi_name_, pid, status_str.c_str());
        status_.daemon_running = false;
        if (status_.zygote != ZygoteState::NeedsRestart) {
            status_.zygote = ZygoteState::NotInjected;
        }
        // Clear the pid so ensure_daemon_created() can start a replacement. Losing the
        // daemon is routine under a temp root: `ksud unload` SIGKILLs every holder of a
        // [ksu_driver] fd, and zygiskd holds one for its whole life.
        status_.daemon_pid = -1;
        if (status_.daemon_error_info.empty()) {
            status_.daemon_error_info = status_str;
        }
        monitor_.update_status();
        return true;
    }
    return false;
}

bool ZygoteAbiManager::handle_injector_exit_if_match(int pid, int process_status) {
    const auto it = async_injectors_.find(pid);
    if (it == async_injectors_.end()) return false;
    const AsyncInjector injector = it->second;
    async_injectors_.erase(it);
    const bool hooked = WIFEXITED(process_status) && WEXITSTATUS(process_status) == TRACE_HOOKED;
    if (!hooked) {
        if (injector.role == InjectorRole::Zygote) {
            cancel_zygote_injection(injector.target);
        } else {
            pending_system_server_ = injector.target;
            pending_system_server_ignore_disable_ = injector.ignore_disable;
        }
        monitor_.notify_injection_failed();
        LOGW("rearm: asynchronous injector for pid %d failed: %s", injector.target,
             parse_status(process_status).c_str());
        return true;
    }

    hooked_.insert(injector.target);
    if (injector.role == InjectorRole::Zygote) {
        injecting_.erase(injector.target);
        zygote_pids_.insert(injector.target);
        status_.zygote = ZygoteState::Injected;
        monitor_.track_steady_pid(injector.target);
        monitor_.note_injection_activity();
        if (monitor_.get_tracing_state() == TRACING && !start_pending_system_server()) {
            monitor_.notify_injection_failed();
        }
    } else if (pending_system_server_ == injector.target) {
        pending_system_server_ = -1;
        pending_system_server_ignore_disable_ = false;
    }
    monitor_.update_status();
    return true;
}

void ZygoteAbiManager::expire_async_injectors(long long now_ms) {
    for (auto &[pid, injector] : async_injectors_) {
        if (now_ms < injector.deadline_ms) continue;
        if (!injector.timed_out) {
            injector.timed_out = true;
            injector.deadline_ms = now_ms + 2000;
            LOGW("rearm: injector %d for pid %d exceeded %lldms; sending SIGTERM", pid,
                 injector.target, kInjectorTimeoutMs);
            if (kill(pid, SIGTERM) == -1 && errno != ESRCH) {
                PLOGE("terminate timed-out injector %d", pid);
            }
        } else {
            LOGE("rearm: timed-out injector %d for pid %d ignored SIGTERM; escalating to SIGKILL",
                 pid, injector.target);
            if (kill(pid, SIGKILL) == -1 && errno != ESRCH) {
                PLOGE("kill timed-out injector %d", pid);
            }
            injector.deadline_ms = now_ms + 2000;
        }
    }
}

void ZygoteAbiManager::cancel_async_injectors() {
    for (auto &[pid, injector] : async_injectors_) {
        if (injector.timed_out) continue;
        injector.timed_out = true;
        LOGI("rearm: stopping injector %d for pid %d", pid, injector.target);
        if (kill(pid, SIGTERM) == -1 && errno != ESRCH) {
            PLOGE("stop injector %d", pid);
        }
    }
}

bool ZygoteAbiManager::start_pending_system_server() {
    if (pending_system_server_ <= 1) return true;
    if (has_async_injector_for(pending_system_server_)) return true;
    if (get_comm(pending_system_server_) != "system_server") {
        LOGI("rearm: pending system_server %d is gone", pending_system_server_);
        pending_system_server_ = -1;
        pending_system_server_ignore_disable_ = false;
        return true;
    }
    if (has_library_mapped(pending_system_server_, "libzygisk.so")) {
        LOGW("rearm: system_server (pid %d) already carries our library; skipping retry",
             pending_system_server_);
        pending_system_server_ = -1;
        pending_system_server_ignore_disable_ = false;
        return true;
    }

    const pid_t target = pending_system_server_;
    const bool ignore_disable = pending_system_server_ignore_disable_;
    const auto attach =
            attach_running(target, "--system_server", "system_server", ignore_disable);
    if (attach == AttachResult::Failed) {
        LOGW("rearm: could not start the deferred system_server injector");
        return false;
    }
    pending_system_server_ = -1;
    pending_system_server_ignore_disable_ = false;
    return true;
}

bool ZygoteAbiManager::has_async_injector_for(pid_t target) const {
    for (const auto &entry : async_injectors_) {
        if (entry.second.target == target) return true;
    }
    return false;
}

ZygoteAbiManager::AttachResult ZygoteAbiManager::attach_running(pid_t pid,
                                                                 const char* mode_flag,
                                                                 const char* what,
                                                                 bool ignore_disable) {
    LOGI("rearm: attaching to running %s (pid %d)", what, pid);
    const bool is_zygote = std::string_view(mode_flag) != "--system_server";
    if (is_zygote) injecting_.insert(pid);
    auto child = fork();
    if (child == -1) {
        PLOGE("fork injector for %s", what);
        if (is_zygote) injecting_.erase(pid);
        return AttachResult::Failed;
    }
    if (child == 0) {
        prctl(PR_SET_PDEATHSIG, SIGTERM);
        if (getppid() == 1) _exit(TRACE_FAILED);
        if (ignore_disable) {
            execl(tracer_path_.c_str(), basename(tracer_path_.c_str()), "trace",
                  std::to_string(pid).c_str(), mode_flag, "--refresh-modules",
                  "--ignore-disable", nullptr);
        } else {
            execl(tracer_path_.c_str(), basename(tracer_path_.c_str()), "trace",
                  std::to_string(pid).c_str(), mode_flag, "--refresh-modules", nullptr);
        }
        PLOGE("exec injector for %s", what);
        // Never signal the target from this path: it is live and carrying the running
        // system, so losing injection for it is recoverable where killing it is not.
        _exit(TRACE_FAILED);
    }

    AsyncInjector injector;
    injector.target = pid;
    injector.role = is_zygote ? InjectorRole::Zygote : InjectorRole::SystemServer;
    injector.ignore_disable = ignore_disable;
    injector.deadline_ms = monotonic_ms() + kInjectorTimeoutMs;
    if (!async_injectors_.emplace(child, injector).second) {
        LOGE("rearm: duplicate injector bookkeeping for child %d", child);
        kill(child, SIGTERM);
        if (is_zygote) injecting_.erase(pid);
        return AttachResult::Failed;
    }
    return AttachResult::Started;
}

RearmResult ZygoteAbiManager::rearm(bool ignore_disable) {
    // Every app process is a forked zygote that never execs, so the whole running system
    // reports this same executable: a zygote needs executable, argv, comm and either init
    // or stub_zygote parentage. system_server is the only forked child that is a target of
    // its own, and an app zygote like webview_zygote inherits the hooks it was forked with.
    //
    // comm cannot identify the zygote: it rewrites its cmdline, which is what pidof
    // matches, but never calls prctl(PR_SET_NAME), so it still reports "main".
    pid_t system_server_pid = -1;
    std::vector<pid_t> zygote_pids;
    for (auto pid : find_processes_by_exe(program_path_)) {
        if (is_zygote_process(pid, program_path_)) {
            zygote_pids.push_back(pid);
        } else if (get_comm(pid) == "system_server") {
            system_server_pid = pid;
        }
    }

    if (zygote_pids.empty()) {
        // A normal boot reaches this on every service stage, long before zygote exists. The
        // monitor is already seized on init and will catch it the usual way, with the daemon
        // it forks then, which is why nothing is started above.
        LOGI("rearm: no running zygote for %s, nothing to attach", program_path_.c_str());
        return RearmResult::NoZygote;
    }

    // An explicit rearm can see the replacement before the lifecycle tick
    // observes the old PID's exit.
    if (!zygote_pids_.empty() &&
        std::none_of(zygote_pids.begin(), zygote_pids.end(),
                     [this](pid_t pid) { return zygote_pids_.count(pid) != 0; })) {
        daemon_needs_zygote_restart_ = true;
    }
    zygote_pids_.clear();
    zygote_pids_.insert(zygote_pids.begin(), zygote_pids.end());

    status_.supported = true;

    if (!ensure_daemon_created()) {
        LOGE("rearm: daemon%s is not running", abi_name_);
        return RearmResult::Failed;
    }

    // A pid is handed out again once the kernel wraps around, so a confirmation is kept
    // only while the process it was given for is still one of the two that can earn one.
    for (auto it = hooked_.begin(); it != hooked_.end();) {
        bool live = *it == system_server_pid ||
                    std::find(zygote_pids.begin(), zygote_pids.end(), *it) != zygote_pids.end();
        it = live ? std::next(it) : hooked_.erase(it);
    }

    // The mapping lasts a zygote's whole life, so it tells a bare zygote from an injected
    // one. What it cannot tell is whether that injection reached the daemon -- and we do not
    // inject over a mapping that is already there, hooks or no hooks.
    bool hooked_any = false, injecting_any = false;
    bool zygote_needs_restart = false;
    for (auto pid : zygote_pids) {
        if (injection_in_flight(pid) || has_async_injector_for(pid)) {
            LOGI("rearm: zygote (pid %d) has an injector of its own on it, leaving it alone", pid);
            injecting_any = true;
        } else if (!has_library_mapped(pid, "libzygisk.so")) {
            if (daemon_needs_zygote_restart_) {
                // The daemon handles this request in accept order, before the
                // injector's refresh and the new system_server's namespace capture.
                if (!zygiskd::TryZygoteRestart()) {
                    PLOGE("rearm: queue zygote restart for daemon%s", abi_name_);
                    return RearmResult::Failed;
                }
                daemon_needs_zygote_restart_ = false;
                LOGI("rearm: notified daemon%s of zygote replacement (pid %d)", abi_name_, pid);
            }
            const auto attach = attach_running(pid, "--standalone", "zygote", ignore_disable);
            if (attach == AttachResult::Started) {
                injecting_any = true;
            } else {
                zygote_needs_restart = true;
            }
        } else if (hooked_.count(pid) > 0) {
            LOGI("rearm: zygote (pid %d) is hooked already, skipping", pid);
            hooked_any = true;
        } else {
            LOGW("rearm: zygote (pid %d) carries our library with no hooks to show for it", pid);
            zygote_needs_restart = true;
        }
    }

    status_.zygote = zygote_needs_restart ? ZygoteState::NeedsRestart
                     : hooked_any         ? ZygoteState::Injected
                                          : ZygoteState::NotInjected;
    LOGI("rearm: zygote%s is %s", abi_name_, name_of(status_.zygote));

    // system_server is only reachable this way, being forked without an exec, where a
    // normal boot specializes it inside an already-hooked zygote. It therefore comes after
    // zygote, never before. Gate it on a zygote this rearm hooked: one hooked earlier has
    // run server_specialize already, and firing it
    // twice re-enters every module's lifecycle, while one needing a restart takes
    // system_server with it. The library cannot answer this, since a normally specialized
    // system_server unmaps it on the way out.
    bool needs_restart = zygote_needs_restart;
    if (pending_system_server_ != -1 && pending_system_server_ != system_server_pid) {
        pending_system_server_ = -1;
        pending_system_server_ignore_disable_ = false;
    }
    if (system_server_pid == -1) {
        LOGI("rearm: no running system_server");
    } else if (injecting_any) {
        pending_system_server_ = system_server_pid;
        pending_system_server_ignore_disable_ = ignore_disable;
        LOGI("rearm: deferring system_server (pid %d) until zygote injection completes",
             system_server_pid);
    } else if (pending_system_server_ == system_server_pid) {
        pending_system_server_ignore_disable_ = ignore_disable;
        if (!start_pending_system_server()) {
            pending_system_server_ = system_server_pid;
            pending_system_server_ignore_disable_ = ignore_disable;
            monitor_.notify_injection_failed();
        }
    } else if (hooked_any) {
        pending_system_server_ = system_server_pid;
        pending_system_server_ignore_disable_ = ignore_disable;
        if (!start_pending_system_server()) {
            pending_system_server_ = system_server_pid;
            pending_system_server_ignore_disable_ = ignore_disable;
            monitor_.notify_injection_failed();
        }
    } else {
        LOGI("rearm: no zygote was armed here, leaving system_server (pid %d) alone",
             system_server_pid);
    }

    monitor_.update_status();

    if (needs_restart) return RearmResult::NeedsRestart;
    if (injecting_any) return RearmResult::Injecting;
    return hooked_any ? RearmResult::AlreadyHooked : RearmResult::Injecting;
}
