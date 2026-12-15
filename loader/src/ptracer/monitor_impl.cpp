#include <dirent.h>
#include <fcntl.h>
#include <linux/eventpoll.h>
#include <signal.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <string_view>

#include "daemon.hpp"
#include "files.hpp"
#include "logging.hpp"
#include "monitor.hpp"
#include "steady_state.hpp"
#include "utils.hpp"
#include "zygote_next_cleanup.hpp"

namespace {

constexpr const char *kBootIdPath = "/proc/sys/kernel/random/boot_id";
constexpr const char *kNativeRestartMarker =
        WORK_DIRECTORY "/neozygisk-zygote-next-restarted.boot";

long long monotonic_ms() {
    struct timespec now{};
    clock_gettime(CLOCK_MONOTONIC, &now);
    return static_cast<long long>(now.tv_sec) * 1000 + now.tv_nsec / 1000000;
}

std::string read_small_text_file(const char *path) {
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd == -1) return {};
    char buffer[128] = {};
    const ssize_t bytes = read(fd, buffer, sizeof(buffer) - 1);
    close(fd);
    if (bytes <= 0) return {};
    std::string result(buffer, static_cast<size_t>(bytes));
    while (!result.empty() &&
           (result.back() == '\n' || result.back() == '\r' || result.back() == ' ')) {
        result.pop_back();
    }
    return result;
}

bool init_child_has_non_zygote_exec_label(pid_t pid) {
    const std::string path = "/proc/" + std::to_string(pid) + "/attr/exec";
    const std::string label = read_small_text_file(path.c_str());
    return !label.empty() && label.find("zygote") == std::string::npos;
}

enum class ProcessProbeResult {
    Found,
    Gone,
    Error,
};

ProcessProbeResult classify_probe_failure(pid_t pid) {
    if (kill(pid, 0) == -1 && errno == ESRCH) return ProcessProbeResult::Gone;
    return ProcessProbeResult::Error;
}

ProcessProbeResult read_process_start_time(pid_t pid, unsigned long long *start_time) {
    const std::string path = "/proc/" + std::to_string(pid) + "/stat";
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd == -1) return classify_probe_failure(pid);

    char buffer[1024] = {};
    const ssize_t bytes = read(fd, buffer, sizeof(buffer) - 1);
    close(fd);
    if (bytes <= 0) return classify_probe_failure(pid);

    char *cursor = strrchr(buffer, ')');
    if (cursor == nullptr || cursor[1] == '\0' || cursor[2] == '\0' || cursor[3] == '\0') {
        return ProcessProbeResult::Error;
    }
    cursor += 4;  // Skip ')', the state character, and both separators.

    // Fields 4..21 are numeric; field 22 is the process start time.
    for (int field = 4; field <= 22; field++) {
        while (*cursor == ' ') cursor++;
        char *end = nullptr;
        const unsigned long long value = strtoull(cursor, &end, 10);
        if (end == cursor) return ProcessProbeResult::Error;
        if (field == 22) {
            *start_time = value;
            return ProcessProbeResult::Found;
        }
        cursor = end;
    }
    return ProcessProbeResult::Error;
}

bool is_native_zygote_process(pid_t pid);

bool native_cleanup_handled_for_boot() {
    const std::string boot_id = read_small_text_file(kBootIdPath);
    if (boot_id.empty()) {
        LOGE("cannot read the boot ID while checking zygote_next cleanup state");
        return false;
    }
    const std::string marker = read_small_text_file(kNativeRestartMarker);
    const auto first = marker.find('\n');
    if (first == std::string::npos) return false;
    const auto second = marker.find('\n', first + 1);
    if (second == std::string::npos) return false;

    const std::string marker_boot_id = marker.substr(0, first);
    const std::string pid_text = marker.substr(first + 1, second - first - 1);
    const std::string start_text = marker.substr(second + 1);
    if (marker_boot_id != boot_id || pid_text.empty() || start_text.empty()) return false;

    const long pid_value = strtol(pid_text.c_str(), nullptr, 10);
    const unsigned long long start_value = strtoull(start_text.c_str(), nullptr, 10);
    if (pid_value <= 1 || start_value == 0) return false;

    const pid_t marker_pid = static_cast<pid_t>(pid_value);
    if (!is_native_zygote_process(marker_pid)) return false;
    unsigned long long current_start = 0;
    if (read_process_start_time(marker_pid, &current_start) != ProcessProbeResult::Found) {
        return false;
    }
    return current_start == start_value;
}

bool mark_native_cleanup_handled_for_boot(pid_t pid) {
    const std::string boot_id = read_small_text_file(kBootIdPath);
    if (boot_id.empty()) {
        LOGE("cannot read the boot ID after a clean zygote_next session");
        return false;
    }
    unsigned long long start_time = 0;
    if (read_process_start_time(pid, &start_time) != ProcessProbeResult::Found) {
        LOGE("cannot read the start time of native zygote PID %d", pid);
        return false;
    }
    const int fd = open(kNativeRestartMarker, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd == -1) {
        PLOGE("write zygote_next cleanup marker");
        return false;
    }
    const std::string marker =
            boot_id + "\n" + std::to_string(pid) + "\n" + std::to_string(start_time) + "\n";
    const ssize_t written = write(fd, marker.data(), marker.size());
    close(fd);
    if (written != static_cast<ssize_t>(marker.size())) {
        LOGE("could not persist the zygote_next cleanup marker");
        return false;
    }
    return true;
}

bool is_native_zygote_process(pid_t pid) {
    const std::string path = "/proc/" + std::to_string(pid) + "/exe";
    char target[256] = {};
    const ssize_t length = readlink(path.c_str(), target, sizeof(target) - 1);
    if (length <= 0) return false;
    return std::string_view(target, static_cast<size_t>(length))
            .starts_with("/system/bin/zygote_next");
}

struct SteadyProcessScan {
    std::vector<pid_t> zygotes;
    bool native_zygote = false;
};

/// One /proc pass for both native and app zygotes. The steady-state scan runs
/// on every long-lived device, so it must not enumerate /proc twice per tick.
SteadyProcessScan scan_steady_processes() {
    SteadyProcessScan result;
    DIR *proc = opendir("/proc");
    if (proc == nullptr) {
        PLOGE("open /proc while scanning steady-state processes");
        return result;
    }

    while (dirent *entry = readdir(proc)) {
        char *end = nullptr;
        errno = 0;
        const long value = strtol(entry->d_name, &end, 10);
        if (value <= 1 || end == entry->d_name || *end != '\0' || errno != 0) continue;

        const pid_t pid = static_cast<pid_t>(value);
        const std::string path = "/proc/" + std::to_string(pid) + "/exe";
        char target[256] = {};
        const ssize_t length = readlink(path.c_str(), target, sizeof(target) - 1);
        if (length <= 0) continue;
        const std::string_view executable(target, static_cast<size_t>(length));
        if (executable.starts_with("/system/bin/zygote_next")) {
            result.native_zygote = true;
        } else if (executable == kZygoteProgram && is_zygote_process(pid, kZygoteProgram)) {
            result.zygotes.push_back(pid);
        }
    }
    closedir(proc);
    return result;
}

int restart_preexisting_native_zygote() {
    DIR *proc = opendir("/proc");
    if (proc == nullptr) {
        PLOGE("open /proc while checking zygote_next");
        return 0;
    }

    int restarted = 0;
    while (dirent *entry = readdir(proc)) {
        char *end = nullptr;
        const long value = strtol(entry->d_name, &end, 10);
        if (value <= 1 || end == entry->d_name || *end != '\0') continue;
        const pid_t pid = static_cast<pid_t>(value);
        if (!is_native_zygote_process(pid)) continue;
        LOGW("restarting pre-existing zygote_next PID %d so it can be intercepted", pid);
        if (kill(pid, SIGKILL) == 0) restarted++;
    }
    closedir(proc);
    return restarted;
}

std::string_view strip_status_prefix(std::string_view raw_desc) {
    // Strip the live status prefix written by earlier versions and the emoji written
    // by this version so repeated restarts or rewrites do not stack prefixes.
    if (raw_desc.starts_with("[ ")) {
        size_t close = raw_desc.find(" ] ");
        if (close != std::string_view::npos &&
            raw_desc.substr(2, close - 2).find("monitor:") != std::string_view::npos) {
            raw_desc = raw_desc.substr(close + 3);
        }
    }
    for (std::string_view prefix : {"😋 ", "⚠️ ", "❌ ", "❓ "}) {
        if (raw_desc.starts_with(prefix)) {
            raw_desc.remove_prefix(prefix.size());
            break;
        }
    }
    return raw_desc;
}

bool fsync_parent_dir(const std::string &file_path) {
    const size_t slash = file_path.find_last_of('/');
    const std::string dir_path = (slash == std::string::npos) ? "." : file_path.substr(0, slash);
    const int dir_fd = open(dir_path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir_fd < 0) {
        PLOGE("open dir %s", dir_path.c_str());
        return false;
    }
    const bool ok = fsync(dir_fd) == 0;
    if (!ok) PLOGE("fsync dir %s", dir_path.c_str());
    close(dir_fd);
    return ok;
}

}  // namespace

// --- AppMonitor Method Implementations ---

AppMonitor::AppMonitor()
    : event_loop_(),
      socket_handler_(*this),
      ptrace_handler_(*this),
#if defined(__LP64__)
      zygote_(*this, true),
#else
      zygote_(*this, false),
#endif
      lifecycle_handler_(*this),
      kernel_lifecycle_handler_(*this),
      tracing_state_(TRACING) {
}

ZygoteAbiManager &AppMonitor::get_abi_manager() { return zygote_; }

TracingState AppMonitor::get_tracing_state() const { return tracing_state_; }

void AppMonitor::set_tracing_state(TracingState state) { tracing_state_ = state; }

void AppMonitor::write_monitor_status_section(std::string &status_text) {
    status_text += "\tmonitor: \t";
    switch (tracing_state_) {
    case TRACING:
        if (init_attached_) {
            status_text += "😋 tracing";
        } else if (steady_attach_retry_) {
            status_text += "⚠️ tracing (init detached; reattach pending)";
        } else {
            status_text += "😋 tracing (init detached)";
        }
        break;
    case STOPPING:
        [[fallthrough]];
    case STOPPED:
        status_text += "❌ stopped";
        break;
    case EXITING:
        status_text += "❌ exited";
        break;
    }
    if (tracing_state_ != TRACING && !monitor_stop_reason_.empty()) {
        status_text += " (";
        status_text += monitor_stop_reason_;
        status_text += ")";
    }
}

void AppMonitor::write_abi_status_section(std::string &status_text, std::string &daemon_detail,
                                          const Status &daemon_status,
                                          bool include_daemon_detail) {
    auto abi_name = this->zygote_.abi_name_;
    if (!daemon_status.supported) return;

    // "monitor: ", "zygote64:" and "daemon64:" are all nine columns wide, so a single
    // following tab lands every state in the same column.
    status_text += "\n\tzygote";
    status_text += abi_name;
    status_text += ":";
    if (tracing_state_ != TRACING) {
        status_text += "\t❓ unknown";
    } else {
        switch (daemon_status.zygote) {
        case ZygoteState::Injected:
            status_text += "\t😋 injected";
            break;
        case ZygoteState::NeedsRestart:
            // Our library is in there, but nothing answered its heartbeat, and a second
            // injection cannot reach a process that already carries it.
            status_text += "\t⚠️ needs restart";
            break;
        default:
            status_text += "\t❌ not injected";
            break;
        }
    }

    status_text += "\n\tdaemon";
    status_text += abi_name;
    status_text += ":";
    if (daemon_status.daemon_running) {
        status_text += "\t😋 running";
        // What the daemon reports about itself -- the root implementation and the
        // modules it loaded -- is a block of its own, not a continuation of this line.
        if (include_daemon_detail) daemon_detail = daemon_status.daemon_info;
    } else {
        status_text += "\t❌ crashed";
        if (include_daemon_detail && !daemon_status.daemon_error_info.empty()) {
            status_text += " (";
            status_text += daemon_status.daemon_error_info;
            status_text += ")";
        }
    }
}

void AppMonitor::update_status() {
    auto prop_file = xopen_file(prop_path_.c_str(), "w");
    if (!prop_file) {
        PLOGE("open module.prop");
        return;
    }

    // The live state of the monitor and of each ABI, as one aligned block.
    std::string status_text;
    write_monitor_status_section(status_text);

    const auto daemon_status = zygote_.get_status();
    std::string daemon_detail;
    write_abi_status_section(status_text, daemon_detail, daemon_status, true);
    write_native_status_section(status_text);

    // Blocks separated by one blank line, so the layout follows what the information is
    // rather than module.prop's key order. An absent block drops out entirely.
    std::stringstream ss;
    for (const auto &block : {metadata_section_, status_text, daemon_detail, description_}) {
        auto trimmed = std::string_view(block);
        while (!trimmed.empty() && trimmed.back() == '\n') trimmed.remove_suffix(1);
        if (trimmed.empty()) continue;
        if (ss.tellp() > 0) ss << "\n\n";
        ss << trimmed;
    }
    ss << "\n";

    std::string final_output = ss.str();
    fwrite(final_output.c_str(), 1, final_output.length(), prop_file.get());

    // The WebUI consumes only this file, so module-controlled text from the
    // daemon info blob can never be interpreted as an authoritative status key.
    const std::string status_temp_path = status_path_ + ".tmp";
    auto status_file = xopen_file(status_temp_path.c_str(), "w");
    if (!status_file) {
        PLOGE("open status");
        return;
    }
    std::string authoritative_status;
    write_monitor_status_section(authoritative_status);
    std::string ignored_detail;
    write_abi_status_section(authoritative_status, ignored_detail, daemon_status, false);
    write_native_status_section(authoritative_status);
    authoritative_status += "\n";
    if (fwrite(authoritative_status.c_str(), 1, authoritative_status.length(), status_file.get()) !=
        authoritative_status.length()) {
        PLOGE("write status");
        status_file.reset();
        unlink(status_temp_path.c_str());
        return;
    }
    if (fflush(status_file.get()) != 0) {
        PLOGE("flush status");
        status_file.reset();
        unlink(status_temp_path.c_str());
        return;
    }
    status_file.reset();
    if (std::rename(status_temp_path.c_str(), status_path_.c_str()) == -1) {
        PLOGE("rename status");
        unlink(status_temp_path.c_str());
    }

    // Keep /data/adb/modules/<id>/module.prop description in sync with one overall
    // status emoji for the module card. Re-read the live file on change so an
    // online module update is never clobbered by a stale boot-time snapshot.
    if (!module_prop_path_.empty()) {
        const char *target_emoji = module_status_emoji(daemon_status);
        struct stat orig_st{};
        if (lstat(module_prop_path_.c_str(), &orig_st) == -1) {
            PLOGE("lstat %s", module_prop_path_.c_str());
        } else if (!S_ISREG(orig_st.st_mode)) {
            LOGE("refusing to update non-regular module.prop: %s", module_prop_path_.c_str());
        } else if (last_mod_prop_emoji_ != target_emoji ||
                   last_mod_prop_ino_ != orig_st.st_ino ||
                   last_mod_prop_mtime_sec_ != orig_st.st_mtim.tv_sec ||
                   last_mod_prop_mtime_nsec_ != orig_st.st_mtim.tv_nsec ||
                   last_mod_prop_size_ != orig_st.st_size) {
            auto orig_file = xopen_file(module_prop_path_.c_str(), "r");
            if (!orig_file) {
                PLOGE("open %s", module_prop_path_.c_str());
            } else {
                const int orig_fd = fileno(orig_file.get());
                struct stat fd_st{};
                char secontext[256];
                ssize_t secontext_len = -1;
                bool meta_ok = orig_fd >= 0 && fstat(orig_fd, &fd_st) == 0;
                if (!meta_ok) {
                    PLOGE("fstat %s", module_prop_path_.c_str());
                } else {
                    secontext_len = fgetxattr(orig_fd, "security.selinux", secontext, sizeof(secontext));
                    if (secontext_len == -1 && errno != ENODATA && errno != ENOTSUP) {
                        PLOGE("fgetxattr security.selinux %s", module_prop_path_.c_str());
                        meta_ok = false;
                    }
                }

                std::string fresh_head;
                std::string fresh_desc;
                std::string current_raw;
                if (meta_ok) {
                    file_readline(false, orig_file.get(), [&](std::string_view line) -> bool {
                        current_raw.append(line);
                        if (current_raw.empty() || current_raw.back() != '\n') {
                            current_raw.push_back('\n');
                        }
                        if (line.starts_with("description=")) {
                            fresh_desc.append(strip_status_prefix(line.substr(sizeof("description"))));
                        } else {
                            fresh_head.append(line);
                            if (fresh_head.empty() || fresh_head.back() != '\n') {
                                fresh_head.push_back('\n');
                            }
                        }
                        return true;
                    });
                }
                orig_file.reset();

                if (meta_ok && !fresh_head.empty()) {
                    std::string mod_prop_content = std::move(fresh_head);
                    mod_prop_content += "description=";
                    mod_prop_content += target_emoji;
                    mod_prop_content += " ";
                    mod_prop_content += fresh_desc;
                    if (mod_prop_content.back() != '\n') mod_prop_content.push_back('\n');

                    if (mod_prop_content == current_raw) {
                        last_mod_prop_emoji_ = target_emoji;
                        last_mod_prop_ino_ = fd_st.st_ino;
                        last_mod_prop_mtime_sec_ = fd_st.st_mtim.tv_sec;
                        last_mod_prop_mtime_nsec_ = fd_st.st_mtim.tv_nsec;
                        last_mod_prop_size_ = fd_st.st_size;
                    } else {
                        const std::string mod_temp_path = module_prop_path_ + ".tmp";
                        auto mod_file = xopen_file(mod_temp_path.c_str(), "w");
                        if (!mod_file) {
                            PLOGE("open %s", mod_temp_path.c_str());
                        } else {
                            const int fd = fileno(mod_file.get());
                            bool ok =
                                fd >= 0 &&
                                fwrite(mod_prop_content.c_str(), 1, mod_prop_content.size(),
                                       mod_file.get()) == mod_prop_content.size() &&
                                fflush(mod_file.get()) == 0;
                            if (!ok) {
                                PLOGE("write %s", mod_temp_path.c_str());
                            }
                            if (ok && fchown(fd, fd_st.st_uid, fd_st.st_gid) == -1) {
                                PLOGE("fchown %s", mod_temp_path.c_str());
                                ok = false;
                            }
                            if (ok && fchmod(fd, fd_st.st_mode & 07777) == -1) {
                                PLOGE("fchmod %s", mod_temp_path.c_str());
                                ok = false;
                            }
                            if (ok && secontext_len > 0 &&
                                fsetxattr(fd, "security.selinux", secontext,
                                          static_cast<size_t>(secontext_len), 0) == -1) {
                                PLOGE("fsetxattr security.selinux %s", mod_temp_path.c_str());
                                ok = false;
                            }
                            if (ok && fsync(fd) == -1) {
                                PLOGE("fsync %s", mod_temp_path.c_str());
                                ok = false;
                            }
                            mod_file.reset();
                            if (!ok) {
                                unlink(mod_temp_path.c_str());
                            } else if (std::rename(mod_temp_path.c_str(),
                                                   module_prop_path_.c_str()) == -1) {
                                PLOGE("rename module.prop");
                                unlink(mod_temp_path.c_str());
                            } else {
                                fsync_parent_dir(module_prop_path_);
                                struct stat new_st{};
                                if (lstat(module_prop_path_.c_str(), &new_st) == 0) {
                                    last_mod_prop_emoji_ = target_emoji;
                                    last_mod_prop_ino_ = new_st.st_ino;
                                    last_mod_prop_mtime_sec_ = new_st.st_mtim.tv_sec;
                                    last_mod_prop_mtime_nsec_ = new_st.st_mtim.tv_nsec;
                                    last_mod_prop_size_ = new_st.st_size;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

void AppMonitor::write_native_status_section(std::string &status_text) {
    if (native_zygote_status_.empty()) return;
    status_text += "\n\tzygote_next:";
    if (native_zygote_status_ == "clean") {
        status_text += "\t😋 cleaned";
    } else {
        status_text += "\t❌ ";
        status_text += native_zygote_status_;
    }
}

const char *AppMonitor::module_status_emoji(const Status &daemon_status) const {
    if (tracing_state_ != TRACING) return "❌";
    if (!daemon_status.supported) return "❓";
    if (daemon_status.zygote == ZygoteState::NotInjected) return "❌";
    if (daemon_status.zygote == ZygoteState::NeedsRestart || !daemon_status.daemon_running ||
        steady_attach_retry_ ||
        (!native_zygote_status_.empty() && native_zygote_status_ != "clean")) {
        return "⚠️";
    }
    return "😋";
}

bool AppMonitor::prepare_environment() {
    prop_path_ = zygiskd::GetTmpPath() + "/module.prop";
    status_path_ = zygiskd::GetTmpPath() + "/status";
    close(open(prop_path_.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644));
    close(open(status_path_.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644));
    // From the module directory, never the working directory: the late-load entry point is
    // a root shell, whose working directory is wherever the user happened to be.
    auto module_prop = get_module_dir() + "/module.prop";
    module_prop_path_ = module_prop;
    last_mod_prop_emoji_.clear();
    last_mod_prop_ino_ = 0;
    last_mod_prop_mtime_sec_ = 0;
    last_mod_prop_mtime_nsec_ = 0;
    last_mod_prop_size_ = 0;
    description_.clear();
    metadata_section_.clear();
    auto orig_prop = xopen_file(module_prop.c_str(), "r");
    if (orig_prop == nullptr) {
        PLOGE("open %s", module_prop.c_str());
        return false;
    }
    // Two things worth showing: the metadata, as one block whatever order the file lists
    // it in, and the description, which closes the readout.
    file_readline(false, orig_prop.get(), [&](std::string_view line) -> bool {
        if (line.starts_with("description=")) {
            description_ += strip_status_prefix(line.substr(sizeof("description")));
        } else {
            // A release feed URL is of no use in a status readout.
            if (line.starts_with("updateJson=")) return true;
            metadata_section_ += "\t";
            metadata_section_ += line;
        }
        return true;
    });
    update_status();
    return true;
}

void AppMonitor::run() {
    event_loop_.Init();
    // A handler with no usable fd would leave the monitor blind: `ctl` would appear to
    // succeed while nothing ever heard it. The ptrace handler goes first because it is the
    // one that can lose -- seizing init fails for whoever comes second -- while taking the
    // socket unlinks whatever holds the name, which must not happen before that is settled.
    if (!ptrace_handler_.Init()) {
        LOGE("failed to initialise the ptrace handler, exiting...");
        return;
    }
    event_loop_.RegisterHandler(ptrace_handler_, EPOLLIN | EPOLLET);
    if (!socket_handler_.Init()) {
        LOGE("failed to initialise the control socket handler, exiting...");
        return;
    }
    event_loop_.RegisterHandler(socket_handler_, EPOLLIN | EPOLLET);
    if (!lifecycle_handler_.Init()) {
        LOGE("failed to initialise the lifecycle handler, exiting...");
        return;
    }
    event_loop_.RegisterHandler(lifecycle_handler_, EPOLLIN | EPOLLET);
    if (!kernel_lifecycle_handler_.Init()) {
        LOGW("could not prepare the kernel lifecycle event source");
    } else if (kernel_lifecycle_handler_.available()) {
        event_loop_.RegisterHandler(kernel_lifecycle_handler_, EPOLLIN | EPOLLET);
    }
    event_loop_.Loop();
}

void AppMonitor::request_start() {
    if (tracing_state_ == STOPPING) {
        tracing_state_ = TRACING;
        steady_attach_retry_ = false;
        note_injection_activity();
    } else if (tracing_state_ == STOPPED || (tracing_state_ == TRACING && !init_attached_)) {
        if (ptrace(PTRACE_SEIZE, 1, 0, PTRACE_O_TRACEFORK) == -1) {
            PLOGE("seize init");
            steady_attach_retry_ = true;
        } else {
            init_attached_ = true;
            steady_attach_retry_ = false;
            steady_detach_pending_ = false;
            note_injection_activity();
            LOGI("start tracing init");
        }
        tracing_state_ = TRACING;
    }
    update_status();
}

void AppMonitor::request_stop(std::string reason) {
    if (tracing_state_ != TRACING) return;

    LOGI("stop tracing requested");
    zygote_.cancel_async_injectors();
    monitor_stop_reason_ = std::move(reason);
    steady_detach_pending_ = false;
    steady_rearm_at_ms_ = 0;
    steady_rearm_attempts_ = 0;
    if (!init_attached_) {
        tracing_state_ = STOPPED;
        lifecycle_handler_.SetInterval(1000);
        update_status();
        return;
    }

    tracing_state_ = STOPPING;
    ptrace(PTRACE_INTERRUPT, 1, 0, 0);
    update_status();
}

void AppMonitor::request_exit() {
    LOGI("prepare for exit ...");
    zygote_.cancel_async_injectors();
    tracing_state_ = EXITING;
    monitor_stop_reason_ = "user requested";
    update_status();
    event_loop_.Stop();
}

void AppMonitor::set_native_zygote_status(const std::string &status) {
    native_zygote_status_ = status;
    update_status();
}

RearmResult AppMonitor::request_rearm(bool ignore_disable) {
    LOGI("rearm requested");

    // A rearm asks for injection, so lift a stop the monitor put itself into after a
    // crash loop or a daemon that died with the previous root session.
    if (tracing_state_ != TRACING || !init_attached_) {
        request_start();
    }

    const auto result = zygote_.rearm(ignore_disable);
    if (result == RearmResult::Failed) {
        if (steady_rearm_attempts_++ < 20) {
            steady_rearm_at_ms_ = monotonic_ms() + 1000;
        } else {
            LOGW("rearm failed repeatedly; keeping init attached");
        }
        update_status();
        return result;
    }

    steady_rearm_attempts_ = 0;
    if (result == RearmResult::Injected || result == RearmResult::AlreadyHooked ||
        result == RearmResult::Injecting) {
        note_injection_activity();
    }
    update_status();
    return result;
}

void AppMonitor::notify_init_detached() {
    init_attached_ = false;
    tracing_state_ = STOPPED;
    lifecycle_handler_.SetInterval(1000);
    LOGI("stop tracing init");
}

void AppMonitor::notify_stop_detach_failed() {
    tracing_state_ = TRACING;
    monitor_stop_reason_.clear();
    detach_not_before_ms_ = monotonic_ms() + 1000;
    LOGW("failed to stop tracing init; monitor remains armed");
    update_status();
}

bool AppMonitor::is_init_attached() const { return init_attached_; }

bool AppMonitor::is_steady_detach_pending() const { return steady_detach_pending_; }

bool AppMonitor::is_steady_attach_retry() const { return steady_attach_retry_; }

bool AppMonitor::revalidate_steady_detach() {
    if (!steady_detach_pending_) return false;
    // Do not let the pending flag satisfy its own precondition while checking whether the
    // recovery that produced it is still current.
    steady_detach_pending_ = false;
    if (steady_detach_ready(monotonic_ms())) return true;
    LOGW("steady state: detach no longer safe; keeping init attached");
    update_status();
    return false;
}

void AppMonitor::note_injection_activity() {
    // A zygote can fork zygote_next or a second ABI's zygote right after it starts. Keep
    // init attached for a moment so those forks still receive their exec events.
    constexpr long long kSettleMs = 3000;
    detach_not_before_ms_ = monotonic_ms() + kSettleMs;
}

void AppMonitor::notify_injection_failed() {
    if (tracing_state_ != TRACING) return;
    if (steady_rearm_attempts_++ < 20) {
        steady_rearm_at_ms_ = monotonic_ms() + 1000;
    } else {
        LOGW("steady state: injection failed repeatedly; keeping init attached");
    }
    update_status();
}

void AppMonitor::track_kernel_lifecycle_pid(pid_t pid) {
    kernel_lifecycle_handler_.TrackPid(pid);
}

void AppMonitor::on_kernel_lifecycle_event(const nz_lifecycle_event &event) {
    if (tracing_state_ != TRACING) return;

    switch (event.type) {
    case NZ_LIFECYCLE_EVENT_FORK:
        // The kernel reports init and stub-zygote forks. While init is still attached,
        // PTRACE_O_TRACEFORK owns this race and the event is redundant.
        //
        // A stub zygote is itself traced after promotion, so its fork of the real zygote
        // reaches us through PTRACE_O_TRACEFORK. Only init's own children need the early
        // seize path; adopting the stub's child here would race that attachment.
        if (event.pid <= 1 || event.ppid != 1 || init_attached_) return;
        // init forks every runtime service, not just zygotes. Seizing an unrelated
        // service (for example ColorOS' root wifisar helper) races its startup and can
        // make init miss its exit status. Only use the early-seize path while a watched
        // zygote is gone or a zygote rearm is already in flight.
        if (!adopt_init_fork_allowed()) {
            LOGV("kernel lifecycle: ignoring init fork %d outside zygote recovery", event.pid);
            return;
        }
        switch (ptrace_handler_.adopt_forked_child(event.pid)) {
        case SigChldHandler::AdoptResult::Adopted:
            LOGV("kernel lifecycle: adopted forked child %d (%.*s) before exec", event.pid,
                 NZ_LIFECYCLE_COMM_LEN, event.comm);
            return;
        case SigChldHandler::AdoptResult::AlreadyGone:
            // The child exec'd or exited before we could seize it. Let the existing
            // steady-state scan attach to the running zygote or restart zygote_next.
            steady_next_scan_ms_ = 0;
            return;
        case SigChldHandler::AdoptResult::Failed:
            LOGW("kernel lifecycle: could not adopt %d; scheduling recovery", event.pid);
            request_start();
            steady_rearm_at_ms_ = monotonic_ms() + 1000;
            steady_next_scan_ms_ = 0;
            steady_rearm_attempts_ = 0;
            note_injection_activity();
            update_status();
            return;
        }
        return;
    case NZ_LIFECYCLE_EVENT_EXEC:
    case NZ_LIFECYCLE_EVENT_EXIT:
        // A zygote exec or exit may have raced the periodic scan. The next lifecycle tick
        // is at most 250ms away and will rearm or restart it through the existing paths.
        steady_next_scan_ms_ = 0;
        return;
    default:
        return;
    }
}

void AppMonitor::track_steady_pid(pid_t pid) {
    if (pid <= 1) return;
    unsigned long long start_time = 0;
    if (read_process_start_time(pid, &start_time) != ProcessProbeResult::Found) {
        if (steady_track_retry_.insert(pid).second) {
            LOGW("steady state: cannot read start time for process %d; will retry", pid);
        }
        return;
    }
    steady_track_retry_.erase(pid);
    auto &process = steady_watch_[pid];
    process = SteadyProcess{};
    process.start_time = start_time;
}

void AppMonitor::notify_steady_detached() {
    steady_detach_pending_ = false;
    init_attached_ = false;
    steady_attach_retry_ = false;
    steady_next_scan_ms_ = monotonic_ms() + 5000;
    lifecycle_handler_.SetInterval(250);
    LOGI("steady state: init is no longer traced");
    update_status();
}

void AppMonitor::notify_steady_detach_failed() {
    // init is still stopped in the ptrace event. The caller resumes it and schedules another
    // interrupt after a short delay; until a successful DETACH, the public state stays traced.
    steady_detach_pending_ = false;
    detach_not_before_ms_ = monotonic_ms() + 1000;
    LOGW("steady state: failed to detach init, retrying");
    update_status();
}

void AppMonitor::on_lifecycle_tick() {
    if (tracing_state_ != TRACING) return;
    const long long now = monotonic_ms();

    ptrace_handler_.prune_dead_candidates();
    zygote_.expire_async_injectors(now);

    if (steady_attach_retry_ && !init_attached_) {
        if (ptrace(PTRACE_SEIZE, 1, 0, PTRACE_O_TRACEFORK) == 0) {
            init_attached_ = true;
            steady_attach_retry_ = false;
            note_injection_activity();
            LOGI("steady state: init is traced again");
            update_status();
        }
    }

    bool lost = retry_steady_tracking();
    if (check_steady_watch(now)) lost = true;
    if (lost) {
        // Take init back before the replacement can run un-injected. If the fork already
        // happened, the rearm below attaches to the process that is already up. A loss while
        // init is still attached must schedule the same recovery.
        if (!init_attached_) request_start();
        steady_rearm_at_ms_ = now + 1000;
        steady_rearm_attempts_ = 0;
        steady_next_scan_ms_ = now + 1000;
        note_injection_activity();
        update_status();
    }

    if (steady_rearm_at_ms_ != 0 && now >= steady_rearm_at_ms_) {
        steady_rearm_at_ms_ = 0;
        const auto result = zygote_.rearm(false);
        update_status();
        if (result == RearmResult::Failed || result == RearmResult::NoZygote) {
            if (steady_rearm_attempts_++ < 20) {
                steady_rearm_at_ms_ = now + 1000;
            } else {
                LOGW("steady state: recovery still incomplete after repeated retries");
            }
        } else if (result == RearmResult::NeedsRestart) {
            LOGW("steady state: a zygote carries the library without hooks");
            request_stop("zygote needs restart");
            return;
        } else {
            steady_rearm_attempts_ = 0;
        }
    }

    if (now >= steady_next_scan_ms_ && steady_rearm_at_ms_ == 0 &&
        !zygote_.has_async_injectors()) {
        const long long interval = init_attached_ ? 1000 : 10000;
        steady_next_scan_ms_ = now + interval;
        scan_steady_state(now);
    }

    if (init_attached_) {
        if (!steady_detach_pending_ && steady_detach_ready(now)) {
            steady_detach_pending_ = true;
            if (ptrace(PTRACE_INTERRUPT, 1, 0, 0) == -1) {
                PLOGE("interrupt init before steady detach");
                steady_detach_pending_ = false;
            }
        }
        return;
    }
}

bool AppMonitor::steady_detach_ready(long long now_ms) const {
    const auto &status = zygote_.get_status();
    zygisk::steady::DetachInputs inputs;
    inputs.init_attached = init_attached_;
    inputs.detach_pending = steady_detach_pending_;
    inputs.attach_retry = steady_attach_retry_;
    inputs.rearm_scheduled = steady_rearm_at_ms_ != 0;
    inputs.track_retry_pending = !steady_track_retry_.empty();
    inputs.supported = status.supported;
    inputs.zygote_injected = status.zygote == ZygoteState::Injected;
    inputs.daemon_running = status.daemon_running;
    inputs.pending_candidates = ptrace_handler_.has_pending_candidates();
    inputs.async_injector_pending = zygote_.has_async_injectors();
    inputs.now_ms = now_ms;
    inputs.not_before_ms = detach_not_before_ms_;
    return zygisk::steady::can_detach(inputs);
}

bool AppMonitor::check_steady_watch(long long now_ms) {
    bool lost = false;
    for (auto it = steady_watch_.begin(); it != steady_watch_.end();) {
        unsigned long long start_time = 0;
        const auto probe = read_process_start_time(it->first, &start_time);
        if (probe == ProcessProbeResult::Found && start_time == it->second.start_time) {
            it->second.probe_failures = 0;
            ++it;
            continue;
        }
        if (probe == ProcessProbeResult::Error) {
            it->second.probe_failures++;
            if (now_ms - it->second.last_probe_warning_ms >= 10000) {
                LOGW("steady state: could not inspect watched process %d; keeping it", it->first);
                it->second.last_probe_warning_ms = now_ms;
            }
            ++it;
            continue;
        }
        const pid_t pid = it->first;
        it = steady_watch_.erase(it);
        steady_track_retry_.erase(pid);
        LOGI("steady state: watched process %d exited", pid);
        zygote_.notify_zygote_exited(pid);
        lost = true;
    }
    return lost;
}

bool AppMonitor::has_live_watched_zygote() const {
    for (const auto &[pid, process] : steady_watch_) {
        unsigned long long start_time = 0;
        const auto probe = read_process_start_time(pid, &start_time);
        if (probe == ProcessProbeResult::Found && start_time == process.start_time) return true;
        // Keep the conservative behavior used by check_steady_watch(): an unreadable
        // process is treated as alive until the next tick can decide.
        if (probe == ProcessProbeResult::Error) return true;
    }
    return false;
}

bool AppMonitor::adopt_init_fork_allowed() const {
    const auto zygote_state = zygote_.get_status().zygote;
    zygisk::steady::AdoptForkInputs inputs;
    inputs.init_attached = init_attached_;
    inputs.live_watched_zygote = has_live_watched_zygote();
    inputs.watched_zygote_seen = !steady_watch_.empty();
    inputs.zygote_injected = zygote_state == ZygoteState::Injected;
    inputs.zygote_needs_restart = zygote_state == ZygoteState::NeedsRestart;
    inputs.rearm_scheduled = steady_rearm_at_ms_ != 0;
    return zygisk::steady::should_adopt_init_fork(inputs);
}

bool AppMonitor::retry_steady_tracking() {
    bool lost = false;
    for (auto it = steady_track_retry_.begin(); it != steady_track_retry_.end();) {
        unsigned long long start_time = 0;
        const auto probe = read_process_start_time(*it, &start_time);
        if (probe == ProcessProbeResult::Found) {
            auto &process = steady_watch_[*it];
            process = SteadyProcess{};
            process.start_time = start_time;
            it = steady_track_retry_.erase(it);
            continue;
        }
        if (probe == ProcessProbeResult::Gone) {
            const pid_t pid = *it;
            it = steady_track_retry_.erase(it);
            LOGW("steady state: process %d exited before its watch entry was ready", pid);
            zygote_.notify_zygote_exited(pid);
            lost = true;
            continue;
        }
        ++it;
    }
    return lost;
}

void AppMonitor::scan_steady_state(long long now_ms) {
    if (steady_rearm_at_ms_ != 0 || zygote_.has_async_injectors()) return;
    const auto scan = scan_steady_processes();
    for (const pid_t pid : scan.zygotes) {
        kernel_lifecycle_handler_.TrackPid(pid);
    }
    // A zygote_next that starts while init is not traced cannot produce the exec event its
    // one-shot cleanup needs. Restart it once; init is traced again and catches the new one.
    const bool cleanup_handled = native_cleanup_handled_for_boot();
    const bool fallback_active = ptrace_handler_.native_fallback_active();
    const bool native_present = !cleanup_handled && !fallback_active && scan.native_zygote;
    if (zygisk::steady::should_restart_native(cleanup_handled, native_present, fallback_active)) {
        request_start();
        if (is_init_attached() && restart_preexisting_native_zygote() > 0) {
            LOGI("steady state: restarting zygote_next so it can be intercepted");
            steady_rearm_at_ms_ = now_ms + 2000;
            steady_rearm_attempts_ = 0;
            note_injection_activity();
            return;
        }
    }

    // Fallback for a fork that raced the re-seize. Attaching to the running zygote is what
    // rearm already does for a system that was armed late.
    bool watched_zygote_present = false;
    for (const pid_t pid : scan.zygotes) {
        if (steady_watch_.count(pid) != 0) {
            watched_zygote_present = true;
            break;
        }
    }
    if (watched_zygote_present) {
        // A zygote can briefly leave behind a same-identity child while the original is
        // still healthy. Treating that transient as a replacement caused a retry loop that
        // could not inject an unrelated mount namespace. Wait for the watched instance to
        // exit before adopting another zygote.
        return;
    }

    for (const pid_t pid : scan.zygotes) {
        if (steady_watch_.count(pid) != 0) continue;
        if (!has_library_mapped(pid, "libzygisk.so")) {
            if (steady_rearm_attempts_ >= 20) return;
            LOGI("steady state: zygote %d is not injected; rearming", pid);
            request_start();
            steady_rearm_at_ms_ = now_ms;
            return;
        }
        track_steady_pid(pid);
    }
}

// --- LifecycleHandler Method Implementations ---

int AppMonitor::LifecycleHandler::GetFd() { return fd_; }

bool AppMonitor::LifecycleHandler::Init() {
    fd_ = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    if (fd_ == -1) {
        PLOGE("create the lifecycle timer");
        return false;
    }
    SetInterval(1000);
    return true;
}

void AppMonitor::LifecycleHandler::SetInterval(int milliseconds) {
    if (fd_ < 0) return;
    struct itimerspec spec{};
    spec.it_interval.tv_sec = milliseconds / 1000;
    spec.it_interval.tv_nsec = (milliseconds % 1000) * 1000000L;
    spec.it_value = spec.it_interval;
    if (timerfd_settime(fd_, 0, &spec, nullptr) == -1) {
        PLOGE("set the lifecycle timer to %dms", milliseconds);
    }
}

void AppMonitor::LifecycleHandler::HandleEvent(EventLoop &, uint32_t) {
    uint64_t expirations = 0;
    if (read(fd_, &expirations, sizeof(expirations)) == sizeof(expirations)) {
        monitor_.on_lifecycle_tick();
    }
}

AppMonitor::LifecycleHandler::~LifecycleHandler() {
    if (fd_ >= 0) close(fd_);
}

// --- SocketHandler Method Implementations ---

int AppMonitor::SocketHandler::GetFd() { return sock_fd_; }

AppMonitor::SocketHandler::~SocketHandler() {
    if (sock_fd_ >= 0) close(sock_fd_);
}

void AppMonitor::SocketHandler::answer(const struct sockaddr_un &peer, socklen_t peerlen,
                                       RearmResult result) {
    // An unbound sender has no address to answer at, which is the normal case: only a
    // caller that bound a name wants a reply.
    if (peerlen <= static_cast<socklen_t>(sizeof(sa_family_t))) return;

    auto byte = static_cast<uint8_t>(result);
    if (sendto(sock_fd_, &byte, sizeof(byte), 0, (const struct sockaddr *) &peer, peerlen) == -1) {
        PLOGE("answer the rearm with %s", name_of(result));
    }
}

bool AppMonitor::SocketHandler::Init() {
    sock_fd_ = socket(PF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (sock_fd_ == -1) {
        PLOGE("socket create");
        return false;
    }
    struct sockaddr_un addr{
        .sun_family = AF_UNIX,
        .sun_path = {0},
    };
    sprintf(addr.sun_path, "%s/%s", zygiskd::GetTmpPath().c_str(), AppMonitor::SOCKET_NAME);
    socklen_t socklen = sizeof(sa_family_t) + strlen(addr.sun_path);
    // A filesystem socket outlives whoever bound it, and the work directory outlives a
    // root session, so this name can still be held by a monitor that is gone. A live owner
    // is kept out by the caller, so an unbound name here is ours to claim.
    if (unlink(addr.sun_path) == -1 && errno != ENOENT) {
        PLOGE("unlink stale control socket %s", addr.sun_path);
    }
    if (bind(sock_fd_, (struct sockaddr *) &addr, socklen) == -1) {
        PLOGE("bind socket");
        return false;
    }
    return true;
}

void AppMonitor::SocketHandler::HandleEvent([[maybe_unused]] EventLoop &loop, uint32_t) {
    for (;;) {
        buf_.resize(sizeof(CtlMessage));
        CtlMessage &msg_header = *reinterpret_cast<CtlMessage *>(buf_.data());
        ssize_t nread = recv(sock_fd_, &msg_header, sizeof(CtlMessage), MSG_PEEK | MSG_TRUNC);
        if (nread == -1) {
            if (errno == EAGAIN) break;
            if (errno == EINTR) continue;
            PLOGE("SocketHandler: recv(peek)");
            break;
        }
        ssize_t real_size;
        constexpr size_t kMaxCtlPayload = 64 * 1024;
        // Only these carry a payload; every other command is the bare enum value.
        if (msg_header.cmd == Command::REARM || msg_header.cmd == Command::ZYGOTE_INJECTED ||
            msg_header.cmd == Command::DAEMON_SET_INFO ||
            msg_header.cmd == Command::DAEMON_SET_ERROR_INFO) {
            if (static_cast<size_t>(nread) < sizeof(CtlMessage) || msg_header.length < 0 ||
                static_cast<size_t>(msg_header.length) > kMaxCtlPayload ||
                sizeof(CtlMessage) + static_cast<size_t>(msg_header.length) !=
                        static_cast<size_t>(nread)) {
                LOGE("SocketHandler: invalid header/length for command %s (%d), length=%d, nread=%zd",
                     name_of(msg_header.cmd), msg_header.cmd, msg_header.length, nread);
                recv(sock_fd_, buf_.data(), buf_.size(), 0);
                continue;
            }
            real_size = static_cast<ssize_t>(sizeof(CtlMessage) +
                                             static_cast<size_t>(msg_header.length));
        } else {
            if (static_cast<size_t>(nread) != sizeof(Command)) {
                LOGE("SocketHandler: invalid size for command %s (%d), size %zd",
                     name_of(msg_header.cmd), msg_header.cmd, nread);
                recv(sock_fd_, buf_.data(), buf_.size(), 0);
                continue;
            }
            real_size = sizeof(Command);
        }
        buf_.resize(real_size);
        CtlMessage &full_msg = *reinterpret_cast<CtlMessage *>(buf_.data());
        // Read the sender's address along with the message: a `ctl rearm` waits for the
        // verdict, and only an address can carry it back.
        struct sockaddr_un peer{};
        socklen_t peerlen = sizeof(peer);
        nread = recvfrom(sock_fd_, &full_msg, real_size, 0, (struct sockaddr *) &peer, &peerlen);
        if (nread == -1) {
            PLOGE("recv(read)");
            continue;
        }
        if (nread != real_size) {
            LOGE("SocketHandler: expected %zd bytes, but received %zd", real_size, nread);
            continue;
        }

        switch (full_msg.cmd) {
        case START:
            monitor_.request_start();
            break;
        case STOP:
            monitor_.request_stop("user requested");
            break;
        case EXIT:
            monitor_.request_exit();
            break;
        case REARM: {
            // The flag rides the request rather than the daemon's environment, so it holds
            // for the rearm that asked for it and for nothing else.
            bool ignore_disable = full_msg.length == 1 && full_msg.data[0] != 0;
            answer(peer, peerlen, monitor_.request_rearm(ignore_disable));
            break;
        }
        case ZYGOTE_INJECTED: {
            // The daemon names the process whose heartbeat it answered, since that is the
            // only hooked process it can vouch for.
            pid_t injected = -1;
            if (full_msg.length == sizeof(injected)) {
                memcpy(&injected, full_msg.data, sizeof(injected));
            } else {
                LOGW("SocketHandler: zygote_injected carries %d bytes, expected %zu",
                     full_msg.length, sizeof(injected));
            }
            monitor_.get_abi_manager().notify_injected(injected);
            monitor_.update_status();
            break;
        }
        case DAEMON_SET_INFO:
            monitor_.get_abi_manager().set_daemon_info({full_msg.data, (size_t) full_msg.length});
            monitor_.update_status();
            break;
        case DAEMON_SET_ERROR_INFO:
            monitor_.get_abi_manager().set_daemon_crashed(
                {full_msg.data, (size_t) full_msg.length});
            monitor_.update_status();
            break;
        default:
            LOGW("SocketHandler: ignoring unknown command %d", full_msg.cmd);
            break;
        }
    }
}

// --- SigChldHandler Method Implementations ---

int AppMonitor::SigChldHandler::GetFd() { return signal_fd_; }
AppMonitor::SigChldHandler::~SigChldHandler() {
    if (signal_fd_ >= 0) close(signal_fd_);
}

bool AppMonitor::SigChldHandler::Init() {
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGCHLD);
    if (sigprocmask(SIG_BLOCK, &mask, nullptr) == -1) {
        PLOGE("set sigprocmask");
        return false;
    }
    signal_fd_ = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    if (signal_fd_ == -1) {
        PLOGE("create signalfd");
        return false;
    }
    // Only one process may trace init, so this is also what settles a race between two
    // monitors starting at once: the one that loses cannot do its job and says so.
    if (ptrace(PTRACE_SEIZE, 1, 0, PTRACE_O_TRACEFORK) == -1) {
        PLOGE("seize init");
        return false;
    }
    if (!native_cleanup_handled_for_boot() && restart_preexisting_native_zygote() > 0) {
        monitor_.set_native_zygote_status("restarting pre-existing instance");
    }
    return true;
}

/**
 * @brief The central dispatcher for process state changes and signal handling.
 *
 * This method is the primary entry point for the monitoring logic.
 * It is invoked by the `EventLoop` when the underlying `signalfd` becomes readable,
 * indicating that the kernel has delivered one or more `SIGCHLD` signals.
 *
 * Its responsibility is to consume the signal notification, reap all pending process
 * events using `waitpid`, and dispatch them according to the new hierarchical architecture.
 *
 * @section Architecture: Hierarchical Monitoring
 *
 * To support complex boot chains (e.g., `init -> stub -> zygote`), this handler implements
 * a recursive monitoring strategy rather than a flat list. It categorizes processes into
 * four distinct roles and processes them in strict priority order:
 *
 * 1.  Process Factories (Init & Stubs)
 *     - Criteria: PID is `1` (init) OR present in `stub_processes_`.
 *     - Role: These are parent nodes in the process tree.
 *     - Action: Delegated to `handleParentEvent()`. We monitor these processes
 *       primarily for `PTRACE_EVENT_FORK` to discover new children (potential Zygotes)
 *       or, in the case of stubs, for their termination.
 *
 * 2.  Helper Daemons
 *     - Criteria: PID matches a known `zygiskd` instance.
 *     - Role: Self-monitoring mechanism.
 *     - Action: Checks if the daemon has crashed or exited unexpectedly and
 *       updates the global status accordingly.
 *
 * 3.  Transitioning Candidates
 *     - Criteria: PID is present in the `process_` set.
 *     - Role: These are newly forked children whose identity is not yet established.
 *       They are being traced while waiting for an `execve` syscall.
 *     - Action: Delegated to `handleTracedProcess()`. This determines if the
 *       process has become a Zygote (triggering injection), an intermediate Stub
 *       (triggering promotion to a Process Factory), or an irrelevant process
 *       (triggering detachment).
 *
 * 4.  New Discoveries
 *     - Criteria: PID is unknown.
 *     - Role: Unexpected or previously unobserved children of a monitored parent.
 *     - Action: Delegated to `handleNewProcess()`. The monitor attaches via
 *       `ptrace` with `PTRACE_O_TRACEEXEC` and adds the PID to the candidate set
 *       (`process_`) to await its biological identity.
 */
void AppMonitor::SigChldHandler::HandleEvent(EventLoop &, uint32_t) {
    for (;;) {
        struct signalfd_siginfo fdsi;
        ssize_t s = read(signal_fd_, &fdsi, sizeof(fdsi));
        if (s == -1) {
            if (errno == EAGAIN) break;
            PLOGE("read signalfd");
            continue;
        }
        if (s != sizeof(fdsi) || fdsi.ssi_signo != SIGCHLD) {
            continue;
        }

        int pid;
        while ((pid = waitpid(-1, &status_, __WALL | WNOHANG)) > 0) {
            handleChildEvent(pid, status_);
        }
        if (pid == -1 && errno != ECHILD && monitor_.get_tracing_state() != STOPPED) {
            PLOGE("waitpid");
        }
    }
}

/**
 * @brief The primary dispatcher for child process state changes.
 *
 * This function routes signals caught by waitpid() to the appropriate specialized
 * handler based on the process's current role in our monitoring hierarchy.
 */
void AppMonitor::SigChldHandler::handleChildEvent(int pid, int &status) {
    LOGV("ptrace event pid=%d status=%s", pid, parse_status(status).c_str());
    // Role 1: Process Factories (Init and Stub Zygotes)
    // These processes are monitored for PTRACE_EVENT_FORK to discover new children.
    if (pid == 1 || stub_processes_.count(pid)) {
        handleParentEvent(pid, status);
        return;
    }

    // Role 2: Helper Daemons
    if (monitor_.get_abi_manager().handle_injector_exit_if_match(pid, status)) {
        return;
    }

    // Check if this is one of our own zygiskd daemon instances exiting.
    if (monitor_.get_abi_manager().handle_daemon_exit_if_match(pid, status)) {
        return;
    }

    // Role 3 & 4: Transitioning Candidates and New Discoveries
    // If the process is known to be in the pre-exec stage, evaluate its state.
    // Otherwise, treat it as a newly discovered process.
    if (process_.count(pid)) {
        handleTracedProcess(pid, status);
    } else {
        handleNewProcess(pid, status);
    }
}

/**
 * @brief Handles events for parent processes (Init and Stub Zygotes).
 *
 * This handler manages the discovery of new processes via fork() and acts as a
 * shield to protect fragile parent processes (like stub_zygote) from kernel
 * signals generated by our ptrace manipulation of their children.
 */
void AppMonitor::SigChldHandler::handleParentEvent(int pid, int &status) {
    // Case 1: The parent successfully forked a new child.
    if (stopped_with(status, SIGTRAP, PTRACE_EVENT_FORK)) {
        long child_pid;
        if (ptrace(PTRACE_GETEVENTMSG, pid, 0, &child_pid) != -1) {
            LOGV("parent %d forked %ld", pid, child_pid);
        } else {
            PLOGE("geteventmsg on parent %d", pid);
        }
    }
    // Case 2: Init has paused in response to our PTRACE_INTERRUPT stop request.
    else if (pid == 1 && stopped_with(status, SIGTRAP, PTRACE_EVENT_STOP) &&
             monitor_.is_steady_detach_pending()) {
        if (!monitor_.revalidate_steady_detach()) {
            if (ptrace(PTRACE_CONT, 1, 0, 0) == -1) {
                PLOGE("resume init after cancelled steady detach");
            }
            return;
        }
        LOGI("init process safely paused, entering steady state");
        if (ptrace(PTRACE_DETACH, 1, 0, 0) == -1) {
            PLOGE("detach init failed");
            if (ptrace(PTRACE_CONT, 1, 0, 0) == -1) PLOGE("resume init after detach failure");
            monitor_.notify_steady_detach_failed();
            return;
        }
        monitor_.notify_steady_detached();
        return;
    } else if (pid == 1 && stopped_with(status, SIGTRAP, PTRACE_EVENT_STOP) &&
               monitor_.get_tracing_state() == STOPPING) {
        LOGI("init process safely paused, detaching");
        if (ptrace(PTRACE_DETACH, 1, 0, 0) == -1) {
            PLOGE("detach init failed");
            if (ptrace(PTRACE_CONT, 1, 0, 0) == -1) PLOGE("resume init after detach failure");
            monitor_.notify_stop_detach_failed();
            return;
        }
        monitor_.notify_init_detached();
        return;
    }
    // Case 3: An intermediate stub process died naturally or crashed.
    else if (pid != 1 && (WIFEXITED(status) || WIFSIGNALED(status))) {
        LOGI("stub process %d exited (status: %d)", pid, status);
        stub_processes_.erase(pid);
        return;
    }

    // Case 4: The parent was stopped by a standard POSIX signal.
    // We must act as a proxy: deciding whether to suppress the signal or inject it back.
    if (WIFSTOPPED(status)) {
        // WPTEVENT == 0 guarantees this is a standard signal, not a ptrace internal event.
        if (WPTEVENT(status) == 0) {
            int sig = WSTOPSIG(status);

            // Suppress job-control signals.
            // Injecting these back would physically freeze the parent process,
            // causing the entire boot chain to hang.
            if (sig == SIGSTOP || sig == SIGTSTP || sig == SIGTTIN || sig == SIGTTOU) {
                LOGW("suppressing stop signal %s (%d) sent to parent %d", sigabbrev_np(sig), sig,
                     pid);
            }
            // Protect stub_zygote from SIGCHLD.
            // When we freeze/resume its child for injection, the kernel sends SIGCHLD to the stub.
            // By remaining attached and dropping the signal here, the stub remains safely ignorant.
            else if (pid != 1 && sig == SIGCHLD) {
                LOGV("shielding stub process %d from SIGCHLD to prevent native crash", pid);
            }
            // Pass all other signals (like SIGTERM, SIGUSR1) back to the process unaltered.
            else {
                LOGW("passing signal %s (%d) through to parent %d", sigabbrev_np(sig), sig, pid);
                ptrace(PTRACE_CONT, pid, 0, sig);
                return;
            }
        }

        // Resume the process for suppressed signals or any other benign ptrace stops.
        ptrace(PTRACE_CONT, pid, 0, 0);
    }
}

/**
 * @brief Registers and prepares a newly discovered process for execve tracking.
 */
void AppMonitor::SigChldHandler::handleNewProcess(int pid, int status) {
    // The kernel can report a forked child that has already exited before we handle its
    // auto-attach stop. Such a pid has no exec event left to deliver, and keeping it in
    // `process_` would block steady-state detach for the rest of the boot.
    if (WIFEXITED(status) || WIFSIGNALED(status)) {
        LOGW("new process %d exited before its attach stop: %s", pid,
             parse_status(status).c_str());
        return;
    }
    LOGV("new process %d discovered and attached", pid);
    process_.emplace(pid);

    // Instruct the kernel to stop this process and notify us when it calls execve().
    if (ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACEEXEC) == -1) {
        const int error = errno;
        PLOGE("set PTRACE_O_TRACEEXEC on new process %d", pid);
        process_.erase(pid);
        if (error != ESRCH) {
            if (ptrace(PTRACE_DETACH, pid, 0, 0) == -1 && errno != ESRCH) {
                PLOGE("detach new process %d after PTRACE_SETOPTIONS failed", pid);
                if (ptrace(PTRACE_CONT, pid, 0, 0) == -1 && errno != ESRCH) {
                    PLOGE("resume new process %d after detach failed", pid);
                }
            }
        }
        return;
    }

    // Always resume the process.
    ptrace(PTRACE_CONT, pid, 0, 0);
}

void AppMonitor::SigChldHandler::prune_dead_candidates() {
    for (auto it = process_.begin(); it != process_.end();) {
        if (kill(*it, 0) == -1 && errno == ESRCH) {
            LOGW("dropping candidate %d: the process is already gone", *it);
            it = process_.erase(it);
        } else {
            ++it;
        }
    }
}

AppMonitor::SigChldHandler::AdoptResult
AppMonitor::SigChldHandler::adopt_forked_child(pid_t pid) {
    if (pid <= 1) return AdoptResult::AlreadyGone;
    // With init attached, PTRACE_O_TRACEFORK will auto-attach the child and the normal
    // discovery path will handle it. Seizing it here would race that path for the same pid.
    if (monitor_.is_init_attached()) return AdoptResult::Adopted;
    if (process_.count(pid) != 0 || stub_processes_.count(pid) != 0) {
        return AdoptResult::Adopted;
    }

    // Only a child that still points at its parent's image is safely pre-exec. If it has
    // already exec'd, PTRACE_O_TRACEEXEC cannot replay that event, so leave it to the
    // steady-state scan/rearm path instead of parking a candidate that will never resolve.
    const std::string program = get_program(pid);
    if (!program.empty() && program != "/system/bin/init" && program != "/init" &&
        program.find("stub_zygote") == std::string::npos) {
        return AdoptResult::AlreadyGone;
    }
    // Android init installs the service's exec label before execve(). Use it to keep
    // ordinary init services out of the zygote recovery path. Kernels that do not expose
    // a readable label keep the old best-effort behavior.
    if (init_child_has_non_zygote_exec_label(pid)) return AdoptResult::AlreadyGone;

    if (ptrace(PTRACE_SEIZE, pid, 0, PTRACE_O_TRACEFORK | PTRACE_O_TRACEEXEC) == -1) {
        const int error = errno;
        if (error == ESRCH) return AdoptResult::AlreadyGone;
        LOGW("kernel lifecycle: seize %d failed: %s", pid, strerror(error));
        return AdoptResult::Failed;
    }

    // Re-check program after PTRACE_SEIZE: if the child raced through execve() between
    // get_program() above and PTRACE_SEIZE, PTRACE_EVENT_EXEC will never fire and leaving
    // it in process_ would block steady-state detach indefinitely.
    const std::string post_program = get_program(pid);
    if (!post_program.empty() && post_program != "/system/bin/init" && post_program != "/init" &&
        post_program.find("stub_zygote") == std::string::npos) {
        ptrace(PTRACE_DETACH, pid, 0, 0);
        return AdoptResult::AlreadyGone;
    }

    process_.insert(pid);
    LOGV("kernel lifecycle: seized %d while init is detached", pid);
    return AdoptResult::Adopted;
}

/**
 * @brief Evaluates the state of processes waiting to execute a program.
 *
 * This handler manages the critical race condition window between a process
 * being forked and it calling execve().
 */
void AppMonitor::SigChldHandler::handleTracedProcess(int pid, int &status) {
    bool keep_attached = false;
    // handleExecEvent() overwrites the status while it waits for the target to
    // stop, so the exec event has to be remembered here.
    const bool was_exec = stopped_with(status, SIGTRAP, PTRACE_EVENT_EXEC);

    // The process has called execve(). We must now identify it.
    if (was_exec) {
        keep_attached = handleExecEvent(pid, status);
    }
    // The kernel auto-attaches the forked child and pauses it with PTRACE_EVENT_STOP.
    else if (stopped_with(status, SIGTRAP, PTRACE_EVENT_STOP)) {
        LOGV("process %d acknowledged auto-attach trap, configuring execve tracking", pid);

        // Safely apply the execve trap now that the process is guaranteed stopped and reaped.
        if (ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACEEXEC) == -1) {
            const int error = errno;
            PLOGE("set PTRACE_O_TRACEEXEC on process %d", pid);
            process_.erase(pid);
            if (error != ESRCH) {
                if (ptrace(PTRACE_DETACH, pid, 0, 0) == -1 && errno != ESRCH) {
                    PLOGE("detach process %d after PTRACE_SETOPTIONS failed", pid);
                    if (ptrace(PTRACE_CONT, pid, 0, 0) == -1 && errno != ESRCH) {
                        PLOGE("resume process %d after detach failed", pid);
                    }
                }
            }
            return;
        }

        ptrace(PTRACE_CONT, pid, 0, 0);
        keep_attached = true;
    }
    // Unexpected state during the pre-exec phase: forward normal signals and keep
    // tracking fork events so we don't drop pre-exec stops or detach early.
    else if (WIFSTOPPED(status)) {
        const int sig = WSTOPSIG(status);
        const int event = WPTEVENT(status);
        if (event == PTRACE_EVENT_FORK) {
            ptrace(PTRACE_CONT, pid, 0, 0);
            keep_attached = true;
        } else if (sig == SIGSTOP) {
            // Preserve pre-exec tracing if target receives an external SIGSTOP.
            ptrace(PTRACE_CONT, pid, 0, 0);
            keep_attached = true;
        } else if (event == 0 && sig != SIGTRAP) {
            ptrace(PTRACE_CONT, pid, 0, sig);
            keep_attached = true;
        } else {
            LOGW("traced process %d stopped with unexpected status: %s", pid,
                 parse_status(status).c_str());
        }
    } else {
        LOGW("traced process %d stopped with unexpected status: %s", pid,
             parse_status(status).c_str());
    }

    // Determine lifecycle routing based on the handlers above.
    if (keep_attached) {
        // If handleExecEvent promoted it to a stub or initiated injection,
        // it no longer belongs in the pre-exec candidate pool.
        if (was_exec) {
            process_.erase(pid);
        }
        return;
    }

    // If the process is irrelevant (e.g., a random system daemon), clean up and detach.
    process_.erase(pid);
    if (WIFSTOPPED(status)) {
        LOGV("detaching irrelevant process %d", pid);
        ptrace(PTRACE_DETACH, pid, 0, 0);
    }
}

/**
 * @brief Identifies the biological identity of a process post-execve.
 *
 * @return true if the process was promoted (Stub) or handed off (Zygote).
 *         false if the process is irrelevant and should be detached.
 */
bool AppMonitor::SigChldHandler::handleExecEvent(int pid, int &status) {
    auto program = get_program(pid);
    LOGV("process %d executed program: %s", pid, program.c_str());

    bool handled = false;

    do {
        // --- Intermediate Stub Identification ---
        // If this program is a stub_zygote, we must promote it to a Process Factory.
        // It will remain attached forever so we can shield it from SIGCHLD.
        if (program.find("stub_zygote") != std::string::npos) {
            LOGI("detected stub zygote at %d, promoting to parent monitor", pid);
            stub_processes_.insert(pid);
            monitor_.track_kernel_lifecycle_pid(pid);

            // Upgrade tracing options to catch when it forks the real zygote.
            ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACEFORK | PTRACE_O_TRACEEXEC);
            ptrace(PTRACE_CONT, pid, 0, 0);

            handled = true;
            break;
        }

        // --- Zygote Target Validation ---
        if (monitor_.get_tracing_state() != TRACING) {
            LOGW("ignoring potential target %d, tracing state is %s", pid,
                 name_of(monitor_.get_tracing_state()));
            break;
        }

        // Android 17's native zygote has no Java/ART hooks, so it needs a dedicated cleanup path.
        const bool is_native_zygote = program == "/system/bin/zygote_next";
        const bool is_app_zygote = program == monitor_.get_abi_manager().program_path_;
        if (!is_app_zygote && !is_native_zygote) {
            break;  // Irrelevant program, exit block and return false.
        }
        monitor_.track_kernel_lifecycle_pid(pid);

        // Android 17's native zygote cannot be injected into. Its mount
        // namespace is repaired in place, while the target is stopped.
        if (is_native_zygote) {
            if (native_zygote_fallback_) {
                LOGW("native zygote %d starts in recovery fallback mode", pid);
                if (ptrace(PTRACE_DETACH, pid, 0, 0) == -1) {
                    PLOGE("release native zygote fallback target %d", pid);
                    kill(pid, SIGKILL);
                }
                monitor_.set_native_zygote_status("cleanup disabled; fallback active");
                handled = true;
                break;
            }

            LOGI("native zygote %d intercepted at exec; starting one-shot mount cleanup", pid);

            // The monitor already owns this automatically attached tracee and
            // has consumed the exec event. Keep the target in that ptrace stop
            // for the whole session; detach/re-seize would create a window in
            // which zygote_next could fork the native isolated service.
            constexpr unsigned long kNativeOptions =
                    PTRACE_O_EXITKILL | PTRACE_O_TRACESYSGOOD;
            if (ptrace(PTRACE_SETOPTIONS, pid, 0, kNativeOptions) == -1) {
                PLOGE("set native zygote ptrace options on %d", pid);
                kill(pid, SIGKILL);
                handle_native_zygote_failure();
            } else {
                const auto result = run_native_zygote_cleanup_session(pid);
                if (result == native_zygote_cleanup_result::CLEAN) {
                    native_zygote_failures_ = 0;
                    monitor_.set_native_zygote_status("clean");
                    monitor_.note_injection_activity();
                    if (!mark_native_cleanup_handled_for_boot(pid)) {
                        LOGW("native zygote: clean session completed, but the boot marker was not written");
                    }
                } else if (result ==
                           native_zygote_cleanup_result::FALLBACK_TO_ORIGINAL_NAMESPACE) {
                    native_zygote_failures_ = 0;
                    LOGW("native zygote: cleanup failed for PID %d; original namespace restored",
                         pid);
                    monitor_.set_native_zygote_status("cleanup failed; namespace restored");
                } else {
                    LOGE("native zygote: cleanup failed for PID %d; target terminated", pid);
                    handle_native_zygote_failure();
                }
            }
            handled = true;
            break;
        }

        const char *tracer = monitor_.get_abi_manager().check_and_prepare_injection();
        if (tracer == nullptr) {
            LOGE("failed to prepare injector for target %d", pid);
            break;
        }

        // --- Zygote Handover Sequence ---
        LOGV("intercepted target zygote %d, halting for injector hand-off", pid);

        // Force the process into a standard SIGSTOP state.
        if (kill(pid, SIGSTOP) == -1) {
            PLOGE("kill(SIGSTOP) target %d", pid);
            break;
        }
        if (ptrace(PTRACE_CONT, pid, 0, 0) == -1) {
            PLOGE("ptrace(PTRACE_CONT) target %d before SIGSTOP handover", pid);
            break;
        }
        bool got_sigstop = false;
        struct timespec handover_start {};
        clock_gettime(CLOCK_MONOTONIC, &handover_start);
        for (int attempt = 0; attempt < 8; ++attempt) {
            pid_t waited = -1;
            while (true) {
                waited = waitpid(pid, &status, __WALL | WNOHANG);
                if (waited != 0) break;
                struct timespec now {};
                clock_gettime(CLOCK_MONOTONIC, &now);
                const long long elapsed_ms = (now.tv_sec - handover_start.tv_sec) * 1000LL +
                                             (now.tv_nsec - handover_start.tv_nsec) / 1000000LL;
                if (elapsed_ms >= 1500) {
                    LOGW("waitpid target %d for SIGSTOP handover timed out", pid);
                    errno = ETIMEDOUT;
                    waited = -1;
                    break;
                }
                usleep(1000);
            }
            if (waited == -1) {
                if (errno == EINTR) continue;
                PLOGE("waitpid target %d for SIGSTOP handover", pid);
                status = 0;
                break;
            }
            if (stopped_with(status, SIGSTOP, 0) ||
                stopped_with(status, SIGSTOP, PTRACE_EVENT_STOP)) {
                got_sigstop = true;
                break;
            }
            if (!WIFSTOPPED(status)) {
                LOGE("target %d exited before SIGSTOP handover: %s", pid,
                     parse_status(status).c_str());
                status = 0;
                break;
            }
            const int sig = WSTOPSIG(status);
            const int fwd_sig = (WPTEVENT(status) == 0 && sig != SIGTRAP) ? sig : 0;
            if (ptrace(PTRACE_CONT, pid, 0, fwd_sig) == -1) {
                PLOGE("ptrace(PTRACE_CONT) target %d waiting for SIGSTOP", pid);
                status = 0;
                break;
            }
        }

        if (got_sigstop) {
            LOGV("target %d halted, detaching monitor to allow injector seize", pid);

            // Detach, but leave the process frozen (SIGSTOP) for the injector daemon.
            if (ptrace(PTRACE_DETACH, pid, 0, SIGSTOP) == -1) {
                PLOGE("detach target %d", pid);
                if (errno != ESRCH) {
                    ptrace(PTRACE_DETACH, pid, 0, SIGCONT);
                    kill(pid, SIGCONT);
                }
                status = 0;
                break;
            }

            // Fork and execute the external injector daemon.
            monitor_.get_abi_manager().expect_zygote_injection(pid);
            const pid_t p = fork_dont_care();
            if (p == 0) {
                execl(tracer, basename(tracer), "trace", std::to_string(pid).c_str(), "--spawn",
                      nullptr);
                PLOGE("execute injector daemon");
                // The target is parked in SIGSTOP waiting for an injector that will not
                // arrive, so release it. Killing it feeds a zygote restart loop, which
                // RescueParty answers by rebooting into the "wipe data" prompt.
                kill(pid, SIGCONT);
                _exit(1);
            } else if (p == -1) {
                PLOGE("fork injector daemon");
                monitor_.get_abi_manager().cancel_zygote_injection(pid);
                kill(pid, SIGCONT);
            }

            handled = true;
        } else {
            LOGE("target %d failed to enter SIGSTOP, status: %s", pid,
                 parse_status(status).c_str());
            if (WIFSTOPPED(status)) {
                ptrace(PTRACE_DETACH, pid, 0, SIGCONT);
                kill(pid, SIGCONT);
                status = 0;
            }
        }

    } while (false);

    // Ensure state transitions (like zygote_injected flags) are flushed to disk.
    monitor_.update_status();
    return handled;
}

void AppMonitor::SigChldHandler::handle_native_zygote_failure() {
    native_zygote_failures_ += 1;
    if (native_zygote_failures_ >= 2) {
        native_zygote_fallback_ = true;
        monitor_.set_native_zygote_status("cleanup failed twice; fallback armed");
    } else {
        monitor_.set_native_zygote_status("cleanup failed; retrying after restart");
    }
}
