#include "daemon.hpp"

#include <fcntl.h>
#include <linux/un.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <optional>

#include "api.hpp"
#include "logging.hpp"
#include "socket_utils.hpp"

namespace zygiskd {
static std::string TMP_PATH;
static pid_t g_loader_pid = -1;

namespace {

// GetCapabilities replies with this mask. The injector writes it before installing
// hooks, so zygote children inherit an immutable copy without opening any driver FD.
constexpr uint32_t kCapabilityBatchModules = 1u << 0;
constexpr uint32_t kCapabilityLocalKsuFlags = 1u << 1;
constexpr uint32_t kCapabilityKernelMntGuard = 1u << 2;
constexpr uint32_t kCapabilityKernelMntGuardTakeover = 1u << 3;
std::atomic<uint32_t> daemon_capabilities{0};

template <typename T>
bool send_request(int fd, SocketAction action, T argument) {
    std::array<uint8_t, 1 + sizeof(argument)> request;
    request[0] = static_cast<uint8_t>(action);
    memcpy(request.data() + 1, &argument, sizeof(argument));
    return socket_utils::xwrite(fd, request.data(), request.size()) == request.size();
}

constexpr uint32_t kKsuInstallMagic1 = 0xDEADBEEF;
constexpr uint32_t kKsuInstallMagic2 = 0xCAFEBABE;
constexpr unsigned long kKsuIoctlUidGrantedRoot = 0xC0004B08;
constexpr unsigned long kKsuIoctlUidShouldUmount = 0xC0004B09;
constexpr unsigned long kKsuIoctlGetManagerUid = 0x80004B0A;

struct KsuUidGrantedRootCmd {
    uint32_t uid;
    uint8_t granted;
};

struct KsuUidShouldUmountCmd {
    uint32_t uid;
    uint8_t should_umount;
};

struct KsuGetManagerUidCmd {
    uint32_t uid;
};

bool ksu_ioctl(int fd, unsigned long request, void *arg) {
    return ioctl(fd, request, arg) >= 0;
}

// The daemon has already selected the modern KernelSU backend. Keep the handle scoped
// to the child query: a driver FD in the parent breaks Android's FileDescriptorTable.
std::optional<uint32_t> query_ksu_flags(uid_t uid) {
    int driver_fd = -1;
    // KernelSU returns the descriptor through the fourth argument. The syscall itself may
    // report an error even when the descriptor was installed, so only `fd` is meaningful.
    syscall(SYS_reboot, kKsuInstallMagic1, kKsuInstallMagic2, 0, &driver_fd);
    if (driver_fd < 0) return std::nullopt;
    UniqueFd fd(driver_fd);

    KsuGetManagerUidCmd manager{};
    if (!ksu_ioctl(fd, kKsuIoctlGetManagerUid, &manager)) return std::nullopt;
    if (uid == manager.uid) return kProcessRootIsKsu | kProcessIsManager;

    KsuUidGrantedRootCmd granted{uid, 0};
    KsuUidShouldUmountCmd umount{uid, 0};
    if (!ksu_ioctl(fd, kKsuIoctlUidGrantedRoot, &granted) ||
        !ksu_ioctl(fd, kKsuIoctlUidShouldUmount, &umount)) {
        return std::nullopt;
    }
    uint32_t flags = kProcessRootIsKsu;
    if (granted.granted != 0) flags |= zygisk::StateFlag::PROCESS_GRANTED_ROOT;
    if (umount.should_umount != 0) flags |= zygisk::StateFlag::PROCESS_ON_DENYLIST;
    return flags;
}

}  // namespace

void Init(const char *path) {
    TMP_PATH = path;
    g_loader_pid = getpid();
    daemon_capabilities.store(0, std::memory_order_relaxed);
}

std::string GetTmpPath() { return TMP_PATH; }

static int connect_daemon(uint8_t retry, int flags) {
    UniqueFd fd = socket(PF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | flags, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr{
        .sun_family = AF_UNIX,
        .sun_path = {0},
    };
    auto socket_path = GetTmpPath() + kCPSocketName;
    if (socket_path.size() >= sizeof(addr.sun_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(addr.sun_path, socket_path.c_str(), socket_path.size() + 1);
    socklen_t socklen = sizeof(addr);

    while (retry--) {
        int r = connect(fd, reinterpret_cast<struct sockaddr *>(&addr), socklen);
        if (r == 0) return fd.release();
        if (retry) {
            LOGW("retrying to connect to zygiskd, sleep 1s");
            sleep(1);
        }
    }

    return -1;
}

int Connect(uint8_t retry) { return connect_daemon(retry, 0); }

bool PingHeartbeat() {
    UniqueFd fd = Connect(5);
    if (fd == -1) {
        PLOGE("connecting to zygiskd");
        return false;
    }
    return socket_utils::write_u8(fd, (uint8_t) SocketAction::PingHeartbeat);
}

static bool query_capabilities(uint32_t &out_caps) {
    // Use a blocking connect with bounded I/O timeouts (not SOCK_NONBLOCK, which can
    // fail with EINPROGRESS under listen backlog).
    UniqueFd fd = connect_daemon(1, 0);
    if (fd < 0) return false;
    const timeval timeout{.tv_sec = 1, .tv_usec = 0};
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0 ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) < 0) {
        return false;
    }
    const auto action = static_cast<uint8_t>(SocketAction::GetCapabilities);
    if (send(fd, &action, sizeof(action), MSG_NOSIGNAL) != sizeof(action)) return false;

    uint32_t capabilities = 0;
    ssize_t received;
    do {
        received = recv(fd, &capabilities, sizeof(capabilities), MSG_WAITALL);
    } while (received < 0 && errno == EINTR);
    if (received == static_cast<ssize_t>(sizeof(capabilities))) {
        out_caps = capabilities;
        return true;
    }
    return false;
}

void LoadCapabilities() {
    uint32_t capabilities = 0;
    if (query_capabilities(capabilities)) {
        daemon_capabilities.store(capabilities, std::memory_order_relaxed);
    } else if (geteuid() == 0) {
        // Only clear kernel-guard bits on a failed negotiation; preserve non-kernel
        // capability bits like BATCH_MODULES / LOCAL_KSU_FLAGS across transient failures.
        constexpr uint32_t kGuardMask =
            kCapabilityKernelMntGuard | kCapabilityKernelMntGuardTakeover;
        const uint32_t prev = daemon_capabilities.load(std::memory_order_relaxed);
        daemon_capabilities.store(prev & ~kGuardMask, std::memory_order_relaxed);
    }
}

uint32_t GetProcessFlags(uid_t uid) {
    if ((daemon_capabilities.load(std::memory_order_relaxed) & kCapabilityLocalKsuFlags) &&
        getpid() != g_loader_pid && geteuid() == 0) {
        if (auto flags = query_ksu_flags(uid)) return *flags;
    }

    UniqueFd fd = Connect(1);
    if (fd == -1) {
        PLOGE("GetProcessFlags");
        return 0;
    }
    if (!send_request(fd, SocketAction::GetProcessFlags, static_cast<uint32_t>(uid))) return 0;
    return socket_utils::read_u32(fd);
}

bool CacheMountNamespace(pid_t pid) {
    UniqueFd fd = Connect(1);
    if (fd == -1) {
        PLOGE("CacheMountNamespace");
        return false;
    }
    if (!send_request(fd, SocketAction::CacheMountNamespace, static_cast<uint32_t>(pid))) {
        return false;
    }
    // A daemon that could not prove a usable view answers with a partial mask; one from an
    // older build closes the socket, which reads as 0 and therefore as "not proven". When
    // the kernel guard owns cleanup, the clean bit is replaced by the by-kernel bit.
    const uint8_t status = socket_utils::read_u8(fd);
    const bool clean = (status & (kNamespaceCachedClean | kNamespaceCachedCleanByKernel)) != 0;
    return clean && (status & kNamespaceCachedRoot) != 0;
}

bool KernelMountGuardActive() {
    LoadCapabilities();
    return (daemon_capabilities.load(std::memory_order_relaxed) & kCapabilityKernelMntGuard) != 0;
}

bool KernelMountGuardTakeover() {
    LoadCapabilities();
    return (daemon_capabilities.load(std::memory_order_relaxed) &
            kCapabilityKernelMntGuardTakeover) != 0;
}

bool CleanNamespaceInPlace(pid_t pid) {
    UniqueFd fd = Connect(1);
    if (fd == -1) {
        PLOGE("CleanNamespaceInPlace");
        return false;
    }
    if (!send_request(fd, SocketAction::CleanNamespace, static_cast<uint32_t>(pid))) {
        return false;
    }
    return socket_utils::read_u8(fd) == 1;
}

// Returns the file descriptor >= 0 on success, or -1 on failure.
int UpdateMountNamespace(MountNamespace type) {
    UniqueFd fd = Connect(1);
    if (fd == -1) {
        PLOGE("UpdateMountNamespace");
        return -1;
    }
    if (!send_request(fd, SocketAction::UpdateMountNamespace, static_cast<uint8_t>(type))) return -1;

    // Read Status Byte
    uint8_t status = socket_utils::read_u8(fd);
    // Handle Failure Case (Not Cached)
    if (status == 0) {
        // Daemon explicitly told us it doesn't have it.
        return -1;
    }
    // Handle Success Case
    int namespace_fd = socket_utils::recv_fd(fd);
    if (namespace_fd < 0) {
        PLOGE("UpdateMountNamespace: failed to receive fd");
        return -1;
    }

    return namespace_fd;
}

namespace {

constexpr size_t kMaxModuleName = 4096;
constexpr size_t kModuleChunk = socket_utils::kMaxFdsPerMessage;

bool read_module_name(int fd, std::string& name) {
    size_t length;
    if (socket_utils::xread(fd, &length, sizeof(length)) != sizeof(length)) return false;
    if (length > kMaxModuleName) {
        LOGE("ReadModules returned an implausible name length: %zu", length);
        return false;
    }
    name.resize(length);
    return length == 0 || socket_utils::xread(fd, name.data(), length) == (ssize_t) length;
}

// Keep the daemon's ordering: callers use the position as the module ID. A failed
// reply destroys the whole partial snapshot before the caller retries.
std::optional<std::vector<Module>> request_modules(SocketAction action) {
    UniqueFd fd = Connect(1);
    if (fd < 0) {
        PLOGE("ReadModules");
        return std::nullopt;
    }
    if (!socket_utils::write_u8(fd, static_cast<uint8_t>(action))) return std::nullopt;

    size_t count;
    if (socket_utils::xread(fd, &count, sizeof(count)) != sizeof(count)) return std::nullopt;
    std::vector<Module> modules;
    // Base allocations on received entries, so a malformed count alone cannot allocate
    // a huge vector and a valid large snapshot is not silently discarded.
    modules.reserve(std::min(count, kModuleChunk));
    if (action == SocketAction::ReadModules) {
        for (size_t i = 0; i < count; ++i) {
            std::string name;
            if (!read_module_name(fd, name)) return std::nullopt;
            UniqueFd library = socket_utils::recv_fd(fd);
            if (library < 0) return std::nullopt;
            modules.emplace_back(std::move(name), std::move(library));
        }
        return modules;
    }

    for (size_t i = 0; i < count; ++i) {
        std::string name;
        if (!read_module_name(fd, name)) return std::nullopt;
        modules.emplace_back(std::move(name), UniqueFd{});
    }
    for (size_t i = 0; i < count;) {
        std::array<UniqueFd, kModuleChunk> libraries;
        const size_t size = std::min(count - i, libraries.size());
        if (!socket_utils::recv_fds(fd, std::span(libraries).first(size))) return std::nullopt;
        for (size_t j = 0; j < size; ++j) {
            modules[i + j].memfd = std::move(libraries[j]);
        }
        i += size;
    }
    return modules;
}

}  // namespace

std::vector<Module> ReadModules() {
    if (daemon_capabilities.load(std::memory_order_relaxed) & kCapabilityBatchModules) {
        if (auto modules = request_modules(SocketAction::ReadModulesBatch)) {
            return std::move(*modules);
        }
    }
    if (auto modules = request_modules(SocketAction::ReadModules)) return std::move(*modules);
    return {};
}

int ConnectCompanion(size_t index) {
    UniqueFd fd = Connect(1);
    if (fd == -1) {
        PLOGE("ConnectCompanion");
        return -1;
    }
    if (!send_request(fd, SocketAction::RequestCompanionSocket, index)) return -1;
    return socket_utils::read_u8(fd) == 1 ? fd.release() : -1;
}

int ConnectHideSocket() {
    UniqueFd fd = Connect(1);
    if (fd == -1) {
        PLOGE("ConnectHideSocket");
        return -1;
    }
    if (!socket_utils::write_u8(fd, static_cast<uint8_t>(SocketAction::RequestHideSocket))) {
        return -1;
    }
    return socket_utils::read_u8(fd) == 1 ? fd.release() : -1;
}

int GetModuleDir(size_t index) {
    UniqueFd fd = Connect(1);
    if (fd == -1) {
        PLOGE("GetModuleDir");
        return -1;
    }
    if (!send_request(fd, SocketAction::GetModuleDir, index)) return -1;
    return socket_utils::recv_fd(fd);
}

void ZygoteRestart() {
    UniqueFd fd = Connect(1);
    if (fd == -1) {
        if (errno == ENOENT) {
            LOGD("could not notify ZygoteRestart (maybe it hasn't been created)");
        } else {
            PLOGE("notify ZygoteRestart");
        }
        return;
    }
    if (!socket_utils::write_u8(fd, (uint8_t) SocketAction::ZygoteRestart)) {
        PLOGE("request ZygoteRestart");
    }
}

bool TryZygoteRestart() {
    UniqueFd fd = connect_daemon(1, SOCK_NONBLOCK);
    if (fd == -1) return false;
    const auto action = static_cast<uint8_t>(SocketAction::ZygoteRestart);
    return send(fd, &action, sizeof(action), MSG_NOSIGNAL) == sizeof(action);
}

bool RefreshModules(bool ignore_disable) {
    // Same retry budget as PingHeartbeat: a rearm can reach here immediately after the
    // monitor forked the daemon, before it has bound its socket, and the whole point of
    // this call is that nothing is injected until the snapshot is known to be current. The
    // caller is an injector child, so a wedged daemon must still release it within a bound.
    UniqueFd fd = Connect(5);
    if (fd == -1) {
        PLOGE("request RefreshModules");
        return false;
    }
    const timeval timeout{.tv_sec = 2, .tv_usec = 0};
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == -1 ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == -1) {
        PLOGE("set RefreshModules timeout");
        return false;
    }
    if (!send_request(fd, SocketAction::RefreshModules, static_cast<uint8_t>(ignore_disable))) {
        PLOGE("request RefreshModules");
        return false;
    }
    return socket_utils::read_u8(fd) == 1;
}
}  // namespace zygiskd
