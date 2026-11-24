#include "utils.hpp"

#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <libgen.h>
#include <limits.h>
#include <linux/ptrace.h>
#include <link.h>
#include <sched.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <algorithm>
#include <cinttypes>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ios>
#include <iterator>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include "daemon.hpp"
#include "logging.hpp"

/**
 * @brief Scans and parses the /proc/[pid]/maps file for a given process.
 * @param pid The process ID to scan, as a string ("self" is also valid).
 * @return A vector of MapInfo structs, each representing a memory mapping.
 */
std::vector<MapInfo> MapInfo::Scan(const std::string &pid) {
    std::vector<MapInfo> info;
    std::string file_name = "/proc/" + pid + "/maps";
    auto maps = std::unique_ptr<FILE, decltype(&fclose)>{fopen(file_name.c_str(), "r"), &fclose};

    if (!maps) {
        PLOGE("fopen %s", file_name.c_str());
        return info;
    }

    char *line = nullptr;
    size_t len = 0;
    while (getline(&line, &len, maps.get()) > 0) {
        // Line format: start-end perms offset dev:minor inode pathname
        uintptr_t start, end, off;
        ino_t inode;
        unsigned int dev_major, dev_minor;
        std::array<char, 5> perm{};  // rwxp\0
        int path_off;

        if (sscanf(line, "%" PRIxPTR "-%" PRIxPTR " %4s %" PRIxPTR " %x:%x %lu %n", &start, &end,
                   perm.data(), &off, &dev_major, &dev_minor, &inode, &path_off) != 7) {
            continue;
        }

        // Find the start of the pathname, skipping spaces.
        while (path_off > 0 && isspace(line[path_off])) {
            path_off++;
        }

        // Trim trailing newline from path.
        if (auto nl = strchr(line + path_off, '\n'); nl != nullptr) {
            *nl = '\0';
        }

        auto &ref = info.emplace_back(MapInfo{start, end, 0, perm[3] == 'p', off,
                                              static_cast<dev_t>(makedev(dev_major, dev_minor)),
                                              inode, line + path_off});
        if (perm[0] == 'r') ref.perms |= PROT_READ;
        if (perm[1] == 'w') ref.perms |= PROT_WRITE;
        if (perm[2] == 'x') ref.perms |= PROT_EXEC;
    }
    free(line);
    return info;
}

namespace {

constexpr const char *kBootIdPath = "/proc/sys/kernel/random/boot_id";
constexpr const char *kPendingRebootName = "pending-reboot";

std::string pending_reboot_path() { return zygiskd::GetTmpPath() + "/" + kPendingRebootName; }

std::string read_text_file(const char *path, size_t limit = 512) {
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd == -1) return {};
    std::string result(limit, '\0');
    ssize_t bytes;
    do {
        bytes = read(fd, result.data(), result.size());
    } while (bytes == -1 && errno == EINTR);
    close(fd);
    if (bytes <= 0) return {};
    result.resize(static_cast<size_t>(bytes));
    while (!result.empty() &&
           (result.back() == '\n' || result.back() == '\r' || result.back() == ' ')) {
        result.pop_back();
    }
    return result;
}

std::string current_boot_id() { return read_text_file(kBootIdPath, 128); }

}  // namespace

pending_reboot_status read_pending_reboot() {
    const std::string path = pending_reboot_path();
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd == -1) {
        if (errno == ENOENT) return {};
        return {pending_reboot_state::REBOOT_REQUIRED, "hot install marker is unreadable"};
    }

    char buffer[512] = {};
    ssize_t bytes;
    do {
        bytes = read(fd, buffer, sizeof(buffer) - 1);
    } while (bytes == -1 && errno == EINTR);
    close(fd);
    if (bytes < 0) {
        return {pending_reboot_state::REBOOT_REQUIRED, "hot install marker is unreadable"};
    }
    const std::string content(buffer, static_cast<size_t>(bytes));
    std::vector<std::string> lines;
    size_t start = 0;
    while (start <= content.size()) {
        const size_t end = content.find('\n', start);
        const std::string line =
                content.substr(start, end == std::string::npos ? std::string::npos : end - start);
        lines.push_back(line);
        if (end == std::string::npos) break;
        start = end + 1;
    }
    if (lines.size() < 3 || lines[0] != "v1") {
        return {pending_reboot_state::REBOOT_REQUIRED, "hot install marker is invalid"};
    }

    const std::string boot_id = current_boot_id();
    if (boot_id.empty()) {
        return {pending_reboot_state::REBOOT_REQUIRED, "the current boot ID is unreadable"};
    }
    if (lines[1] != boot_id) return {pending_reboot_state::STALE, {}};

    std::string reason = lines.size() > 3 ? lines[3] : "";
    if (lines[2] == "restart-pending") {
        return {pending_reboot_state::RESTART_PENDING,
                reason.empty() ? "waiting for zygote restart" : reason};
    }
    if (lines[2] == "reboot-required") {
        return {pending_reboot_state::REBOOT_REQUIRED,
                reason.empty() ? "zygote restart failed" : reason};
    }
    return {pending_reboot_state::REBOOT_REQUIRED, "hot install marker has an unknown state"};
}

bool write_pending_reboot(pending_reboot_state state, const char *reason) {
    if (state != pending_reboot_state::RESTART_PENDING &&
        state != pending_reboot_state::REBOOT_REQUIRED) {
        LOGE("refusing to write a resolved hot install state");
        return false;
    }
    const std::string boot_id = current_boot_id();
    if (boot_id.empty()) {
        LOGE("cannot read the boot ID for the hot install marker");
        return false;
    }

    std::string why = reason != nullptr ? reason : "";
    for (char &ch : why) {
        if (ch == '\n' || ch == '\r') ch = ' ';
    }
    const std::string marker = "v1\n" + boot_id + "\n" +
                               (state == pending_reboot_state::REBOOT_REQUIRED
                                        ? "reboot-required\n"
                                        : "restart-pending\n") +
                               why + "\n";
    const std::string path = pending_reboot_path();
    const std::string temp = path + ".tmp." + std::to_string(getpid());
    const int fd = open(temp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd == -1) {
        PLOGE("write hot install marker");
        return false;
    }
    const ssize_t bytes = write(fd, marker.data(), marker.size());
    const bool synced = fsync(fd) == 0;
    close(fd);
    if (bytes != static_cast<ssize_t>(marker.size()) || !synced ||
        rename(temp.c_str(), path.c_str()) == -1) {
        unlink(temp.c_str());
        LOGE("could not write the complete hot install marker");
        return false;
    }
    return true;
}

void clear_pending_reboot() { unlink(pending_reboot_path().c_str()); }

/**
 * @brief Writes data to another process's memory using process_vm_writev.
 * @return The number of bytes written, or -1 on error.
 */
ssize_t write_proc(int pid, uintptr_t remote_addr, const void *buf, size_t len) {
    // The iovec struct's iov_base is a non-const void*, so we must cast away constness.
    // This is safe as process_vm_writev treats the local iovec as a source.
    struct iovec local{.iov_base = const_cast<void *>(buf), .iov_len = len};
    struct iovec remote{.iov_base = (void *) remote_addr, .iov_len = len};

    ssize_t bytes_written = process_vm_writev(pid, &local, 1, &remote, 1, 0);

    if (bytes_written == -1) {
        PLOGE("process_vm_writev to addr 0x%" PRIxPTR, remote_addr);
    } else if (static_cast<size_t>(bytes_written) != len) {
        LOGW("not fully written to 0x%" PRIxPTR ": wrote %zd, expected %zu", remote_addr,
             bytes_written, len);
    }
    return bytes_written;
}

/**
 * @brief Reads data from another process's memory using process_vm_readv.
 * @return The number of bytes read, or -1 on error.
 */
ssize_t read_proc(int pid, uintptr_t remote_addr, void *buf, size_t len) {
    struct iovec local{.iov_base = buf, .iov_len = len};
    struct iovec remote{.iov_base = (void *) remote_addr, .iov_len = len};

    ssize_t bytes_read = process_vm_readv(pid, &local, 1, &remote, 1, 0);

    if (bytes_read == -1) {
        PLOGE("process_vm_readv from addr 0x%" PRIxPTR, remote_addr);
    } else if (static_cast<size_t>(bytes_read) != len) {
        LOGW("not fully read from 0x%" PRIxPTR ": read %zd, expected %zu", remote_addr, bytes_read,
             len);
    }
    return bytes_read;
}

// --- Register Manipulation (Architecture Specific) ---

bool get_regs(int pid, struct user_regs_struct &regs) {
#if defined(__x86_64__) || defined(__i386__)
    if (ptrace(PTRACE_GETREGS, pid, 0, &regs) == -1) {
        PLOGE("ptrace(PTRACE_GETREGS)");
        return false;
    }
#elif defined(__aarch64__) || defined(__arm__)
    struct iovec iov = {.iov_base = &regs, .iov_len = sizeof(regs)};
    if (ptrace(PTRACE_GETREGSET, pid, NT_PRSTATUS, &iov) == -1) {
        PLOGE("ptrace(PTRACE_GETREGSET)");
#if defined(__arm__)
        if (ptrace(PTRACE_GETREGS, pid, 0, &regs) == -1) {
            PLOGE("fallback to PTRACE_GETREGS");
            return false;
        }
#else
        return false;
#endif
    }
#endif
    return true;
}

bool set_regs(int pid, struct user_regs_struct &regs) {
#if defined(__x86_64__) || defined(__i386__)
    if (ptrace(PTRACE_SETREGS, pid, 0, &regs) == -1) {
        PLOGE("ptrace(PTRACE_SETREGS)");
        return false;
    }
#elif defined(__aarch64__) || defined(__arm__)
    struct iovec iov = {.iov_base = &regs, .iov_len = sizeof(regs)};
    if (ptrace(PTRACE_SETREGSET, pid, NT_PRSTATUS, &iov) == -1) {
        PLOGE("ptrace(PTRACE_SETREGSET)");
#if defined(__arm__)
        if (ptrace(PTRACE_SETREGS, pid, 0, &regs) == -1) {
            PLOGE("fallback to PTRACE_SETREGS");
            return false;
        }
#else
        return false;
#endif
    }
#endif
    return true;
}

/**
 * @brief Finds the memory region containing an address and formats its details.
 * @param info A vector of memory maps for the process. Should be const.
 * @param addr The address to look for.
 * @return A formatted string like "/path/to/lib.so r-x", or "<unknown>".
 */
std::string get_addr_mem_region(const std::vector<MapInfo> &info, uintptr_t addr) {
    for (const auto &map : info) {
        if (map.start <= addr && map.end > addr) {
            std::ostringstream ss;
            ss << map.path << " ";
            ss << ((map.perms & PROT_READ) ? 'r' : '-');
            ss << ((map.perms & PROT_WRITE) ? 'w' : '-');
            ss << ((map.perms & PROT_EXEC) ? 'x' : '-');
            return ss.str();
        }
    }
    return "<unknown>";
}

/**
 * @brief Finds a suitable address within a module to use as a return address for remote calls.
 *        This heuristic looks for the first non-executable segment of the library.
 *        Using such an address ensures that when our remote call "returns", it traps
 *        with a SIGSEGV instead of executing unknown code, allowing us to regain control.
 */
void *find_module_return_addr(const std::vector<MapInfo> &info, std::string_view suffix) {
    for (const auto &map : info) {
        if ((map.perms & PROT_EXEC) == 0 && map.path.ends_with(suffix)) {
            return (void *) map.start;
        }
    }
    return nullptr;
}

/**
 * @brief Finds the base address of a loaded module (the first mapping with zero offset).
 */
void *find_module_base(const std::vector<MapInfo> &info, std::string_view suffix) {
    for (const auto &map : info) {
        if (map.offset == 0 && map.path.ends_with(suffix)) {
            return (void *) map.start;
        }
    }
    return nullptr;
}

/**
 * @brief Calculates the address of a function in a remote process.
 *
 * This works by finding the function's address in our own process (`dlopen`/`dlsym`),
 * then finding the base address of its containing library in both our process and the
 * remote process. The remote address is then calculated using the offset from the base.
 * remote_sym = remote_base + (local_sym - local_base)
 */
void *find_func_addr(const std::vector<MapInfo> &local_info,
                     const std::vector<MapInfo> &remote_info, std::string_view module,
                     std::string_view func) {
    auto lib = dlopen(module.data(), RTLD_NOW);
    if (lib == nullptr) {
        LOGE("failed to open lib %s: %s", module.data(), dlerror());
        return nullptr;
    }
    auto local_sym = reinterpret_cast<uintptr_t>(dlsym(lib, func.data()));
    dlclose(lib);  // Close the library handle immediately to avoid resource leaks.
    if (local_sym == 0) {
        LOGE("failed to find sym %s in %s: %s", func.data(), module.data(), dlerror());
        return nullptr;
    }

    auto local_base = (uintptr_t) find_module_base(local_info, module);
    if (local_base == 0) {
        LOGE("failed to find local base for module %s", module.data());
        return nullptr;
    }

    auto remote_base = (uintptr_t) find_module_base(remote_info, module);
    if (remote_base == 0) {
        LOGE("failed to find remote base for module %s", module.data());
        return nullptr;
    }

    uintptr_t remote_addr = remote_base + (local_sym - local_base);
    LOGV("found remote %s!%s at 0x%" PRIxPTR " (local base 0x%" PRIxPTR ", remote base 0x%" PRIxPTR
         ")",
         module.data(), func.data(), remote_addr, local_base, remote_base);

    return (void *) remote_addr;
}

// --- Remote Call Implementation ---

// Most ABIs require the stack to be 16-byte aligned.
constexpr uintptr_t STACK_ALIGN_MASK = ~0xf;

void align_stack(struct user_regs_struct &regs, long preserve) {
    regs.REG_SP = (regs.REG_SP - preserve) & STACK_ALIGN_MASK;
}

/**
 * @brief Pushes a string onto the remote process's stack.
 * @return The address of the string in the remote process, or 0 on failure.
 */
uintptr_t push_string(int pid, struct user_regs_struct &regs, const char *str) {
    size_t len = strlen(str) + 1;
    regs.REG_SP -= len;
    align_stack(regs);  // Re-align after subtracting length.

    uintptr_t remote_addr = regs.REG_SP;
    if (write_proc(pid, remote_addr, str, len) != static_cast<ssize_t>(len)) {
        LOGE("failed to write string '%s' to remote process", str);
        return 0;  // Return 0 on failure.
    }
    LOGV("pushed string \"%s\" to 0x%" PRIxPTR, str, remote_addr);
    return remote_addr;
}

namespace {

#ifndef PTRACE_EVENT_SYSCALL
// Bionic does not expose the syscall trace event, but the kernel reports it.
#define PTRACE_EVENT_SYSCALL 1
#endif

/// Checks whether a wait status describes a syscall stop.
///
/// The x86 kernels report a syscall stop as SIGTRAP|0x80 without a ptrace
/// event, the other architectures use the PTRACE_EVENT_SYSCALL event.
bool is_syscall_stop(int status) {
    if (!WIFSTOPPED(status)) return false;
    // The signal field of a wait status is eight bits wide, the 0x80 bit marks
    // a syscall stop on x86. WSTOPSIG() masks that bit away, so the raw field
    // has to be used here.
    if (((status >> 8) & 0xff) == (SIGTRAP | 0x80)) return true;
#if defined(__aarch64__) || defined(__arm__)
    return (status >> 16) == PTRACE_EVENT_SYSCALL;
#else
    return false;
#endif
}

#if defined(__aarch64__)
constexpr uint8_t kSyscallInstruction[] = {0x01, 0x00, 0x00, 0xd4};  // svc #0
constexpr uintptr_t kSyscallInstructionAlignment = 4;
#elif defined(__arm__)
constexpr uint8_t kSyscallInstruction[] = {0x00, 0x00, 0x00, 0xef};  // svc #0
constexpr uintptr_t kSyscallInstructionAlignment = 4;
#elif defined(__x86_64__)
constexpr uint8_t kSyscallInstruction[] = {0x0f, 0x05};  // syscall
constexpr uintptr_t kSyscallInstructionAlignment = 1;
#elif defined(__i386__)
constexpr uint8_t kSyscallInstruction[] = {0xcd, 0x80};  // int 0x80
constexpr uintptr_t kSyscallInstructionAlignment = 1;
#else
#error "Unsupported architecture for syscall injection"
#endif

uintptr_t scan_syscall_gadget(int pid, const MapInfo &map) {
    constexpr size_t kChunkSize = 64 * 1024;
    constexpr size_t kMaxScanSize = 2 * 1024 * 1024;
    const size_t pattern_size = sizeof(kSyscallInstruction);
    const uintptr_t scan_end = std::min(map.end, map.start + kMaxScanSize);
    const uintptr_t scan_start =
            (map.start + kSyscallInstructionAlignment - 1) & ~(kSyscallInstructionAlignment - 1);

    std::vector<uint8_t> buffer(kChunkSize + pattern_size - 1);
    for (uintptr_t addr = scan_start; addr < scan_end; addr += kChunkSize) {
        const size_t read_size =
                std::min(kChunkSize + pattern_size - 1, static_cast<size_t>(scan_end - addr));
        const ssize_t bytes = read_proc(pid, addr, buffer.data(), read_size);
        if (bytes <= 0) continue;

        const auto begin = buffer.begin();
        const auto end = begin + bytes;
        auto search = begin;
        while (search != end) {
            const auto match = std::search(search, end, std::begin(kSyscallInstruction),
                                           std::end(kSyscallInstruction));
            if (match == end) break;
            const uintptr_t found = addr + static_cast<uintptr_t>(std::distance(begin, match));
            if (found % kSyscallInstructionAlignment == 0) return found;
            search = std::next(match);
        }
    }
    return 0;
}

}  // namespace

/// Finds a usable syscall instruction in the target.
///
/// An exact syscall opcode in an executable mapping is enough: execution stops
/// in the kernel at the syscall entry before the instruction after it can run.
/// Prefer the vDSO, then search other executable mappings without depending on
/// the ELF class or on the header being mapped in the same segment.
uintptr_t find_syscall_gadget(int pid, const std::vector<MapInfo> &info) {
    for (const auto &map : info) {
        if ((map.perms & PROT_EXEC) == 0) continue;
        if (map.end <= map.start) continue;
        if (map.path.find("[vdso]") == std::string::npos) continue;
        const uintptr_t found = scan_syscall_gadget(pid, map);
        if (found != 0) {
            LOGV("find_syscall_gadget: pid=%d vdso=0x%" PRIxPTR, pid, found);
            return found;
        }
    }

    for (const auto &map : info) {
        if ((map.perms & PROT_EXEC) == 0) continue;
        if (map.end <= map.start) continue;
        if (map.path.find("[vdso]") != std::string::npos) continue;
        const uintptr_t found = scan_syscall_gadget(pid, map);
        if (found != 0) {
            LOGV("find_syscall_gadget: pid=%d map=%s addr=0x%" PRIxPTR, pid,
                 map.path.c_str(), found);
            return found;
        }
    }
    return 0;
}

bool remote_syscall(int pid, struct user_regs_struct &regs, long syscall_nr,
                    const std::vector<long> &args, uintptr_t syscall_addr, uintptr_t *result) {
    if (syscall_addr == 0 || result == nullptr) return false;

#if defined(__x86_64__)
    if (args.size() > 0) regs.rdi = args[0];
    if (args.size() > 1) regs.rsi = args[1];
    if (args.size() > 2) regs.rdx = args[2];
    if (args.size() > 3) regs.r10 = args[3];
    if (args.size() > 4) regs.r8 = args[4];
    if (args.size() > 5) regs.r9 = args[5];
    regs.REG_SYSNR = syscall_nr;
    regs.REG_RET = syscall_nr;
    regs.REG_IP = syscall_addr;
#elif defined(__i386__)
    if (args.size() > 0) regs.ebx = args[0];
    if (args.size() > 1) regs.ecx = args[1];
    if (args.size() > 2) regs.edx = args[2];
    if (args.size() > 3) regs.esi = args[3];
    if (args.size() > 4) regs.edi = args[4];
    regs.REG_RET = syscall_nr;
    regs.REG_IP = syscall_addr;
#elif defined(__aarch64__)
    for (size_t i = 0; i < args.size() && i < 8; i++) regs.regs[i] = args[i];
    regs.REG_SYSNR = syscall_nr;
    regs.REG_IP = syscall_addr;
    // The gadget is jumped to directly, so the branch target identification of
    // a previous indirect branch has to be cleared.
    regs.pstate &= ~(3ULL << 10);
#elif defined(__arm__)
    for (size_t i = 0; i < args.size() && i < 7; i++) regs.uregs[i] = args[i];
    regs.REG_SYSNR = syscall_nr;
    regs.REG_IP = syscall_addr;
    constexpr auto CPSR_T_MASK = 1lu << 5;
    regs.uregs[16] &= ~CPSR_T_MASK;
#endif

    // Writing the register file of a tracee can be refused while the kernel still
    // considers the tracee to be in the state it was seized in. The write is
    // retried a few times before the remote syscall is given up on.
    for (int attempt = 0; attempt < 5; attempt++) {
        if (set_regs(pid, regs)) break;
        if (attempt == 4) {
            LOGE("remote_syscall: the register file of PID %d could not be written", pid);
            return false;
        }
        usleep(2000);
    }

    bool entered_injected_syscall = false;
    int status = 0;
    int signal_to_deliver = 0;
    for (int step = 0; step < 64; step++) {
        if (ptrace(PTRACE_SYSCALL, pid, 0, signal_to_deliver) == -1) {
            LOGE("remote_syscall: PTRACE_SYSCALL failed with %d: %s", errno, strerror(errno));
            return false;
        }
        signal_to_deliver = 0;

        // The wait is bounded: the caller is the monitor, which must not block
        // on a target that does not report the expected stop.
        bool stopped = false;
        for (int attempt = 0; attempt < 2000; attempt++) {
            const pid_t waited = waitpid(pid, &status, __WALL | WNOHANG);
            if (waited == pid) {
                stopped = true;
                break;
            }
            if (waited == -1) {
                if (errno == EINTR) continue;
                PLOGE("remote_syscall: waitpid");
                return false;
            }
            usleep(1000);
        }
        if (!stopped) {
            LOGE("remote_syscall: PID %d did not report a stop", pid);
            return false;
        }
        if (!WIFSTOPPED(status)) {
            LOGE("remote_syscall: the tracee died during the remote syscall");
            return false;
        }
        LOGV("remote_syscall: stop status=0x%x signal=0x%x event=%d", status, (status >> 8) & 0xff,
             status >> 16);
        if (!is_syscall_stop(status)) {
            const int signal = WSTOPSIG(status);
            if (WPTEVENT(status) != 0 || signal == SIGTRAP || signal == SIGSTOP) {
                LOGE("remote_syscall: unexpected ptrace stop before syscall completion");
                return false;
            }

            // Resume exactly once per wait result. Re-inject ordinary signals;
            // this also lets handlers run without a second PTRACE_SYSCALL on an
            // already-running tracee.
            signal_to_deliver = signal;
            continue;
        }

        struct ptrace_syscall_info info {};
        const long info_size =
                syscall(__NR_ptrace, PTRACE_GET_SYSCALL_INFO, pid, sizeof(info), &info);
        if (info_size <= 0) {
            LOGE("remote_syscall: PTRACE_GET_SYSCALL_INFO failed: %s", strerror(errno));
            return false;
        }
        LOGV("remote_syscall: info op=%u arch=%u ip=0x%" PRIx64 " nr=%" PRIu64
             " rval=%" PRId64,
             info.op, info.arch, static_cast<uint64_t>(info.instruction_pointer),
             info.op == PTRACE_SYSCALL_INFO_ENTRY ? static_cast<uint64_t>(info.entry.nr) : 0,
             info.op == PTRACE_SYSCALL_INFO_EXIT ? static_cast<int64_t>(info.exit.rval) : 0);

        if (info.op == PTRACE_SYSCALL_INFO_ENTRY) {
            if (static_cast<long>(info.entry.nr) == syscall_nr) {
                entered_injected_syscall = true;
            }
            continue;
        }

        if (info.op == PTRACE_SYSCALL_INFO_EXIT && entered_injected_syscall) {
            *result = static_cast<uintptr_t>(info.exit.rval);
            return true;
        }
    }
    LOGE("remote_syscall: the injected syscall did not reach its exit stop");
    return false;
}

/**
 * @brief Executes a function in the remote process.
 *
 * This function is highly architecture-specific. It works by:
 * 1.  Setting up the remote process's registers according to the platform's C calling convention
 * (ABI).
 * 2.  Pushing arguments onto the remote stack if necessary.
 * 3.  Setting the return address register/stack to a specific `return_addr` (usually a
 * non-executable address).
 * 4.  Setting the instruction pointer to the `func_addr`.
 * 5.  Continuing the process, which executes the function.
 * 6.  Waiting for the process to trap (usually via SIGSEGV at our fake return address).
 * 7.  Reading the function's return value from the appropriate register.
 *
 * @return The return value of the remote function, or 0 on failure. A function returning
 * zero is indistinguishable from a failure by value alone, so a caller that needs to tell
 * them apart passes `ok`.
 */
uintptr_t remote_call(int pid, struct user_regs_struct &regs, uintptr_t func_addr,
                      uintptr_t return_addr, std::vector<long> &args, bool *ok) {
    if (ok) *ok = false;
    align_stack(regs);
    LOGV("calling remote function 0x%" PRIxPTR " with %zu args, return to 0x%" PRIxPTR, func_addr,
         args.size(), return_addr);

#if defined(__x86_64__)
    // ABI: rdi, rsi, rdx, rcx, r8, r9, then stack
    if (args.size() > 0) regs.rdi = args[0];
    if (args.size() > 1) regs.rsi = args[1];
    if (args.size() > 2) regs.rdx = args[2];
    if (args.size() > 3) regs.rcx = args[3];
    if (args.size() > 4) regs.r8 = args[4];
    if (args.size() > 5) regs.r9 = args[5];
    if (args.size() > 6) {
        size_t stack_args_size = (args.size() - 6) * sizeof(long);
        regs.REG_SP -= stack_args_size;
        if (write_proc(pid, regs.REG_SP, args.data() + 6, stack_args_size) !=
            (ssize_t) stack_args_size) {
            LOGE("failed to push stack arguments for x86_64 call");
            return 0;
        }
    }
    // Push return address
    regs.REG_SP -= sizeof(long);
    if (write_proc(pid, regs.REG_SP, &return_addr, sizeof(return_addr)) != sizeof(return_addr)) {
        LOGE("failed to push return address for x86_64 call");
        return 0;
    }
    regs.REG_IP = func_addr;

#elif defined(__i386__)
    // ABI: All arguments on stack, pushed in reverse order.
    // Our vector is already in the correct order to write in one block.
    if (!args.empty()) {
        size_t stack_args_size = args.size() * sizeof(long);
        regs.REG_SP -= stack_args_size;
        if (write_proc(pid, regs.REG_SP, args.data(), stack_args_size) !=
            (ssize_t) stack_args_size) {
            LOGE("failed to push arguments for i386 call");
            return 0;
        }
    }
    // Push return address
    regs.REG_SP -= sizeof(long);
    if (write_proc(pid, regs.REG_SP, &return_addr, sizeof(return_addr)) != sizeof(return_addr)) {
        LOGE("failed to write return addr for i386 call");
        return 0;
    }
    regs.REG_IP = func_addr;

#elif defined(__aarch64__)
    // ABI: x0-x7, then stack
    for (size_t i = 0; i < args.size() && i < 8; i++) {
        regs.regs[i] = args[i];
    }
    if (args.size() > 8) {
        size_t stack_args_size = (args.size() - 8) * sizeof(long);
        regs.REG_SP -= stack_args_size;
        if (write_proc(pid, regs.REG_SP, args.data() + 8, stack_args_size) !=
            (ssize_t) stack_args_size) {
            LOGE("failed to push stack arguments for aarch64 call");
            return 0;
        }
    }
    regs.regs[30] = return_addr;  // Link Register (LR)
    regs.REG_IP = func_addr;

#elif defined(__arm__)
    // ABI: r0-r3, then stack
    for (size_t i = 0; i < args.size() && i < 4; i++) {
        regs.uregs[i] = args[i];
    }
    if (args.size() > 4) {
        size_t stack_args_size = (args.size() - 4) * sizeof(long);
        regs.REG_SP -= stack_args_size;
        if (write_proc(pid, (uintptr_t) regs.REG_SP, args.data() + 4, stack_args_size) !=
            (ssize_t) stack_args_size) {
            LOGE("failed to push stack arguments for arm call");
            return 0;
        }
    }
    regs.uregs[14] = return_addr;  // Link Register (LR)
    regs.REG_IP = func_addr;       // Program Counter (PC)

    // Handle Thumb vs ARM mode. The lowest bit of an address indicates Thumb mode.
    // The PC register itself must not have this bit set. It's stored in the CPSR.
    constexpr auto CPSR_T_MASK = 1lu << 5;
    if ((regs.REG_IP & 1) != 0) {
        // Thumb mode: remove LSB from PC and set T-bit in CPSR
        regs.REG_IP &= ~1;
        regs.uregs[16] |= CPSR_T_MASK;
    } else {
        // ARM mode: clear T-bit in CPSR
        regs.uregs[16] &= ~CPSR_T_MASK;
    }

#else
#error "Unsupported architecture for remote_call"
#endif

    if (!set_regs(pid, regs)) {
        LOGE("remote_call: failed to set registers before call");
        return 0;
    }

    ptrace(PTRACE_CONT, pid, 0, 0);
    int status;
    wait_for_trace(pid, &status, __WALL);  // wait_for_trace handles intermediate stops

    if (!get_regs(pid, regs)) {
        LOGE("remote_call: failed to get registers after call");
        return 0;
    }

    // We expect the tracee to stop at our fake return address.
    if (WIFSTOPPED(status) && static_cast<uintptr_t>(regs.REG_IP) == return_addr) {
        LOGV("remote call returned, result: 0x%" PRIXPTR, (uintptr_t) regs.REG_RET);
        if (ok) *ok = true;
        return regs.REG_RET;
    } else {
        LOGE("process stopped unexpectedly after remote call: %s at ip=0x%" PRIXPTR
             ", expected stop at 0x%" PRIXPTR,
             parse_status(status).c_str(), (uintptr_t) regs.REG_IP, return_addr);
        return 0;
    }
}

bool remote_call_checked(int pid, struct user_regs_struct &regs, uintptr_t func_addr,
                         uintptr_t return_addr, std::vector<long> &args, uintptr_t *result) {
    bool ok = false;
    const uintptr_t value = remote_call(pid, regs, func_addr, return_addr, args, &ok);
    if (!ok) return false;
    if (result != nullptr) *result = value;
    return true;
}

// --- Process Management ---

/**
 * @brief Creates a fully detached daemon process using a double-fork.
 *
 * A double-fork ensures the final process is not a child of the original process,
 * but rather a child of init (PID 1). This prevents it from becoming a zombie
 * if the original parent exits without waiting for it.
 *
 * @return This function has different return values depending on which process is running:
 *         - In the **original parent process**, it returns the PID of the first child (> 0).
 *         - In the **final daemon (grandchild) process**, it returns 0.
 *         - On an initial fork error, it returns -1.
 */
int fork_dont_care() {
    pid_t pid = fork();
    if (pid < 0) {
        PLOGE("fork child");
        return -1;  // Return -1 on the first fork failure.
    }

    if (pid > 0) {
        // --- Original Parent Process ---
        // The parent waits for the *first* child to exit. This first child exits
        // almost immediately, allowing the parent to continue its work while the
        // second child (the daemon) continues in the background. It then returns
        // the PID of the child it forked, signaling to the caller that it is the parent.
        int status;
        waitpid(pid, &status, __WALL);
        return pid;
    }

    // --- First Child Process ---
    // This process exists only to spawn the final daemon process.
    pid_t grandchild_pid = fork();
    if (grandchild_pid < 0) {
        PLOGE("fork grandchild");
        exit(1);  // Exit with an error code if the second fork fails.
    }

    if (grandchild_pid > 0) {
        // The first child has successfully forked the grandchild, so its job is
        // done. It exits immediately. This orphans the grandchild, which is
        // then adopted by the 'init' process (PID 1). This is the key to detachment.
        exit(0);
    }

    // --- Second Child (Grandchild / Daemon) Process ---
    // The second fork() call returned 0 to this process. Now, we return 0 from
    // this function to let the new daemon's internal logic know that it is the
    // child process and should begin its work.
    return 0;
}

// Clears the syscall number at an event stop, which makes the kernel skip the call and answer
// -ENOSYS. On arm and arm64 the number does not live in the general-purpose register set, so
// the architecture requests follow; they fail on some kernels, hence the ignored errors.
void tracee_skip_syscall(int pid) {
    user_regs_struct regs;
    if (!get_regs(pid, regs)) {
        LOGE("tracee_skip_syscall: failed to get registers");
        exit(1);
    }

    regs.REG_SYSNR = -1;

    if (!set_regs(pid, regs)) {
        LOGE("tracee_skip_syscall: failed to set registers to skip syscall");
        exit(1);
    }

#if defined(__aarch64__)
    int sysnr = -1;
    struct iovec iov = {.iov_base = &sysnr, .iov_len = sizeof(sysnr)};
    ptrace(PTRACE_SETREGSET, pid, NT_ARM_SYSTEM_CALL, &iov);
#elif defined(__arm__)
    ptrace(PTRACE_SET_SYSCALL, pid, 0, (void *) -1);
#endif
}

// waitpid, retried over EINTR, with the injector's own seccomp event answered in place: its
// syscall is skipped and the tracee resumed, so callers only ever see a stop they asked for.
void wait_for_trace(int pid, int *status, int flags) {
    while (true) {
        if (waitpid(pid, status, flags) == -1) {
            if (errno == EINTR) {
                continue;
            }
            PLOGE("waitpid(%d)", pid);
            exit(1);
        }

        // The event itself is the point: raising it overwrote ptrace_message with zero.
        if (*status >> 8 == (SIGTRAP | (PTRACE_EVENT_SECCOMP << 8))) {
            LOGV("seccomp event on pid %d cleared its ptrace event message", pid);
            tracee_skip_syscall(pid);
            ptrace(PTRACE_CONT, pid, 0, 0);
            continue;
        }

        if (!WIFSTOPPED(*status)) {
            LOGE("process %d did not stop as expected: %s", pid, parse_status(*status).c_str());
            exit(1);
        }

        return;
    }
}

std::string parse_status(int status) {
    std::ostringstream os;
    os << "0x" << std::hex << status << std::dec << " ";
    if (WIFEXITED(status)) {
        os << "exited with " << WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        os << "signaled with " << sigabbrev_np(WTERMSIG(status)) << "(" << WTERMSIG(status) << ")";
    } else if (WIFSTOPPED(status)) {
        os << "stopped by ";
        auto stop_sig = WSTOPSIG(status);
        os << "signal=" << sigabbrev_np(stop_sig) << "(" << stop_sig << "),";
        os << "event=" << parse_ptrace_event(status);
    } else {
        os << "unknown";
    }
    return os.str();
}

/**
 * @brief Gets the executable path of a process from /proc/[pid]/exe.
 * @return The path to the executable, or an empty string on failure.
 */
std::string get_program(int pid) {
    std::string path = "/proc/";
    path += std::to_string(pid);
    path += "/exe";
    constexpr const auto SIZE = 256;
    char buf[SIZE + 1];
    auto sz = readlink(path.c_str(), buf, SIZE);
    if (sz == -1) {
        PLOGE("readlink /proc/%d/exe", pid);
        return "";
    }
    buf[sz] = 0;
    return buf;
}

/**
 * @brief Returns the module directory, resolved once from /proc/self/exe
 *        ($MODDIR/bin/zygisk-ptrace64 -> $MODDIR).
 *
 * Nothing the monitor needs may be named relative to the working directory. A hot install
 * renames the live module directory into ksud's trash, so a monitor that inherited it keeps
 * resolving to the retired copy until the next boot deletes it; the late-load entry point is
 * a root shell, whose working directory is wherever the user happened to be. Pinned on first
 * use so the answer stays the path the running binary was started from.
 */
const std::string &get_module_dir() {
    static const std::string dir = [] {
        char exe_path[PATH_MAX];
        auto len = readlink("/proc/self/exe", exe_path, sizeof(exe_path) - 1);
        if (len == -1) {
            PLOGE("readlink /proc/self/exe");
            return std::string(".");
        }
        exe_path[len] = '\0';
        // .../bin/zygisk-ptrace64 -> .../bin -> $MODDIR. Nesting is safe: bionic's dirname()
        // returns a buffer it owns and accepts one back as input.
        return std::string(dirname(dirname(exe_path)));
    }();
    return dir;
}

/**
 * @brief Reads /proc/[pid]/comm, without the trailing newline.
 */
std::string get_comm(pid_t pid) {
    std::string path = "/proc/" + std::to_string(pid) + "/comm";
    auto file = std::unique_ptr<FILE, decltype(&fclose)>(fopen(path.c_str(), "re"), &fclose);
    if (file == nullptr) return "";

    char buf[64];
    if (fgets(buf, sizeof(buf), file.get()) == nullptr) return "";

    std::string comm(buf);
    while (!comm.empty() && (comm.back() == '\n' || comm.back() == '\0')) {
        comm.pop_back();
    }
    return comm;
}

/**
 * @brief Reads /proc/[pid]/cmdline as the argument vector it stores.
 */
std::vector<std::string> read_cmdline(pid_t pid) {
    std::vector<std::string> argv;
    std::string path = "/proc/" + std::to_string(pid) + "/cmdline";
    auto file = std::unique_ptr<FILE, decltype(&fclose)>(fopen(path.c_str(), "re"), &fclose);
    if (file == nullptr) return argv;

    // The arguments are NUL-separated. A process that rewrote argv[0] with a shorter name
    // leaves the rest of the original block zeroed, so empty entries are dropped rather
    // than reported as arguments.
    std::string arg;
    int ch;
    while ((ch = fgetc(file.get())) != EOF) {
        if (ch == '\0') {
            if (!arg.empty()) argv.push_back(arg);
            arg.clear();
        } else {
            arg.push_back(static_cast<char>(ch));
        }
    }
    if (!arg.empty()) argv.push_back(arg);
    return argv;
}

/**
 * @brief Reads the parent pid from /proc/[pid]/status.
 *
 * Parsed from status rather than stat, whose second field is a parenthesised comm that may
 * itself contain spaces and parentheses and so cannot be field-split safely.
 */
pid_t get_ppid(pid_t pid) {
    std::string path = "/proc/" + std::to_string(pid) + "/status";
    auto file = std::unique_ptr<FILE, decltype(&fclose)>(fopen(path.c_str(), "re"), &fclose);
    if (file == nullptr) return -1;

    char line[256];
    while (fgets(line, sizeof(line), file.get()) != nullptr) {
        int ppid = -1;
        if (sscanf(line, "PPid: %d", &ppid) == 1) return ppid;
    }
    return -1;
}

/**
 * @brief Finds every live process whose /proc/[pid]/exe resolves to the given path.
 */
std::vector<pid_t> find_processes_by_exe(std::string_view exe) {
    std::vector<pid_t> found;

    auto dir = std::unique_ptr<DIR, decltype(&closedir)>(opendir("/proc"), &closedir);
    if (dir == nullptr) {
        PLOGE("opendir /proc");
        return found;
    }

    while (auto *entry = readdir(dir.get())) {
        char *end_ptr = nullptr;
        errno = 0;
        long value = strtol(entry->d_name, &end_ptr, 10);
        if (*end_ptr != '\0' || errno != 0 || value <= 0) continue;
        auto pid = static_cast<pid_t>(value);

        // Read the link directly instead of going through get_program(), which logs on
        // every failure. Most /proc entries here are processes we cannot or need not
        // inspect, so a failure is the normal case and not worth reporting.
        std::string path = "/proc/" + std::string(entry->d_name) + "/exe";
        char buf[PATH_MAX];
        auto len = readlink(path.c_str(), buf, sizeof(buf) - 1);
        if (len == -1) continue;
        buf[len] = '\0';

        if (exe == buf) found.push_back(pid);
    }

    return found;
}

/**
 * @brief Tests whether a library whose path contains the given suffix is mapped into a process.
 */
bool has_library_mapped(pid_t pid, std::string_view suffix) {
    for (const auto &info : MapInfo::Scan(std::to_string(pid))) {
        if (info.path.find(suffix) != std::string::npos) return true;
    }
    return false;
}

/**
 * @brief Reads the tracer pid from /proc/[pid]/status.
 */
char get_process_state(pid_t pid) {
    std::string path = "/proc/" + std::to_string(pid) + "/status";
    auto file = std::unique_ptr<FILE, decltype(&fclose)>(fopen(path.c_str(), "re"), &fclose);
    if (file == nullptr) return '\0';

    char line[256];
    while (fgets(line, sizeof(line), file.get()) != nullptr) {
        char state = '\0';
        if (sscanf(line, "State: %c", &state) == 1) return state;
    }
    return '\0';
}

pid_t get_tracer_pid(pid_t pid) {
    std::string path = "/proc/" + std::to_string(pid) + "/status";
    auto file = std::unique_ptr<FILE, decltype(&fclose)>(fopen(path.c_str(), "re"), &fclose);
    if (file == nullptr) return -1;

    char line[256];
    while (fgets(line, sizeof(line), file.get()) != nullptr) {
        int tracer = -1;
        if (sscanf(line, "TracerPid: %d", &tracer) == 1) return tracer;
    }
    return -1;
}

/**
 * @brief Tests whether argv says a process is a zygote.
 */
bool has_zygote_cmdline(pid_t pid) {
    auto argv = read_cmdline(pid);
    if (argv.empty()) return false;

    std::string_view name = argv.front();
    if (auto slash = name.rfind('/'); slash != std::string_view::npos) {
        name.remove_prefix(slash + 1);
    }
    if (name.starts_with("zygote")) return true;

    for (const auto &arg : argv) {
        if (arg == "--zygote") return true;
    }
    return false;
}

/**
 * @brief Finds every running zygote of this build's own ABI.
 */
std::vector<pid_t> find_zygotes() {
    std::vector<pid_t> found;
    for (auto pid : find_processes_by_exe(kZygoteProgram)) {
        if (get_ppid(pid) == 1 && has_zygote_cmdline(pid)) found.push_back(pid);
    }
    return found;
}
