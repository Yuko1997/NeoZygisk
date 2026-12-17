#pragma once

#include <unistd.h>

#include <string>
#include <vector>

#include "unique_fd.hpp"

#if defined(__LP64__)
#define LP_SELECT(lp32, lp64) lp64
#else
#define LP_SELECT(lp32, lp64) lp32
#endif

constexpr auto kCPSocketName = "/" LP_SELECT("cp32", "cp64") ".sock";

// The zygote this build injects. A device gets one ABI's tracer and injector, the 64-bit
// ones wherever they run at all, so this is the only zygote it can attach.
constexpr auto kZygoteProgram = "/system/bin/app_process" LP_SELECT("32", "64");

namespace zygiskd {

struct Module {
    std::string name;
    UniqueFd memfd;

    Module(std::string name, UniqueFd memfd) : name(std::move(name)), memfd(std::move(memfd)) {}
};

enum class SocketAction {
    PingHeartbeat,
    GetProcessFlags,
    CacheMountNamespace,
    UpdateMountNamespace,
    ReadModules,
    RequestCompanionSocket,
    GetModuleDir,
    ZygoteRestart,
    RefreshModules,
    ReadModulesBatch,
    GetCapabilities,
    CleanNamespace,
    RequestHideSocket,
};

// Private bits in the GetProcessFlags reply, shared with the injector's mount policy.
enum : uint32_t {
    kProcessIsManager = 1u << 27,
    kProcessRootIsAPatch = 1u << 28,
    kProcessRootIsKsu = 1u << 29,
    kProcessRootIsMagisk = 1u << 30,
};

enum class MountNamespace { Clean, Root };

void Init(const char* path);

std::string GetTmpPath();

int Connect(uint8_t retry);

bool PingHeartbeat();

void LoadCapabilities();

std::vector<Module> ReadModules();

uint32_t GetProcessFlags(uid_t uid);

// Bits in the daemon's CacheMountNamespace reply, mirroring zygiskd's constants.
enum : uint8_t {
    kNamespaceCachedClean = 1u << 0,
    kNamespaceCachedRoot = 1u << 1,
    /// The kernel mount guard owns cleanup, so the Clean view did not need a userspace
    /// capture. Root is still captured for manager/granted-root re-entry.
    kNamespaceCachedCleanByKernel = 1u << 2,
};

/// Asks the daemon to prepare both namespace views from `pid`. When the kernel guard owns
/// cleanup, the Clean view is reported as kernel-owned instead of being captured.
///
/// Returns true only when the daemon proved a usable Clean-or-kernel view and Root, so a
/// caller can tell "isolated" from "not isolated" instead of assuming the capture worked.
bool CacheMountNamespace(pid_t pid);

/// Asks the daemon to unmount module mounts in `pid`'s own mount namespace, in place.
///
/// Unlike a capture this does not unshare, so the target keeps its view and every child it
/// forks afterwards inherits the cleaned one. Used when the target cannot unmount a mount
/// itself. Returns true only when the daemon proved that nothing remains.
bool CleanNamespaceInPlace(pid_t pid);

/// The kernel mount guard is loaded and patched.
bool KernelMountGuardActive();

/// The kernel mount guard owns mount cleanup, so userspace Clean paths must be skipped.
bool KernelMountGuardTakeover();

int UpdateMountNamespace(MountNamespace type);

int ConnectCompanion(size_t index);

int ConnectHideSocket();

int GetModuleDir(size_t index);

void ZygoteRestart();

/// Queues the restart notice without waiting for a busy daemon to accept a connection.
bool TryZygoteRestart();

/// Asks the daemon to rebuild its module snapshot from disk, and waits for the result.
/// Synchronous on purpose: the rearm path must not inject against a stale snapshot. The
/// flag travels with the request, so it holds for this daemon's later rescans as well.
bool RefreshModules(bool ignore_disable);
}  // namespace zygiskd
