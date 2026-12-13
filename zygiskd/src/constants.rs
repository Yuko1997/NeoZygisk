// src/constants.rs

//! Defines global constants, enums, and bitflags used throughout the project.

use bitflags::bitflags;
use konst::primitive::parse_i32;
use konst::unwrap_ctx;
use log::LevelFilter;
use num_enum::TryFromPrimitive;

// --- Versioning Constants ---
// These are set at compile time from environment variables.

/// The minimum compatible version of APatch.
pub const MIN_APATCH_VERSION: i32 = unwrap_ctx!(parse_i32(env!("MIN_APATCH_VERSION")));
/// The minimum compatible version of KernelSU.
pub const MIN_KSU_VERSION: i32 = unwrap_ctx!(parse_i32(env!("MIN_KSU_VERSION")));
/// The minimum compatible version of Magisk.
pub const MIN_MAGISK_VERSION: i32 = unwrap_ctx!(parse_i32(env!("MIN_MAGISK_VERSION")));
/// The version of the NeoZygisk daemon itself.
pub const ZKSU_VERSION: &str = env!("ZKSU_VERSION");

// --- Configuration Constants ---

/// The maximum log level for the daemon. Set to `Trace` for debug builds and `Info` for release builds.
#[cfg(debug_assertions)]
pub const MAX_LOG_LEVEL: LevelFilter = LevelFilter::Trace;
#[cfg(not(debug_assertions))]
pub const MAX_LOG_LEVEL: LevelFilter = LevelFilter::Info;

/// Where Zygisk modules live, the same path under APatch, KernelSU and Magisk. Absolute
/// rather than resolved against the working directory, which a reinstall invalidates by
/// renaming the live module directory away.
pub const PATH_MODULES_DIR: &str = "/data/adb/modules";

// --- IPC Constants ---
// These are magic numbers used in communication with the controller.

/// IPC code indicating that Zygote has been successfully injected.
pub const ZYGOTE_INJECTED: i32 = 4;
/// IPC code for sending daemon status information.
pub const DAEMON_SET_INFO: i32 = 5;
/// IPC code for sending daemon error information.
pub const DAEMON_SET_ERROR_INFO: i32 = 6;

/// Defines the set of actions that can be requested from the daemon over its main Unix socket.
#[derive(Debug, Eq, PartialEq, TryFromPrimitive, Copy, Clone)]
#[repr(u8)]
pub enum DaemonSocketAction {
    PingHeartbeat,
    GetProcessFlags,
    CacheMountNamespace,
    UpdateMountNamespace,
    ReadModules,
    RequestCompanionSocket,
    GetModuleDir,
    ZygoteRestart,
    /// Rebuild the module snapshot from disk and acknowledge with 1 (ok) or 0 (kept the
    /// previous snapshot).
    RefreshModules,
    /// Action numbers and capability bits are shared with the C++ loader.
    ReadModulesBatch,
    GetCapabilities,
    /// Unmount module mounts in the caller-named process's own namespace, without
    /// unsharing it. Used when the zygote cannot unmount a mount itself.
    CleanNamespace,
    /// Open a root-backed kernel-hiding IPC channel bound to the caller's PID.
    RequestHideSocket,
}

bitflags! {
    pub struct DaemonCapabilities: u32 {
        const BATCH_MODULES = 1 << 0;
        const LOCAL_KSU_FLAGS = 1 << 1;
        /// The kernel mount guard is loaded and patched. It may still leave the
        /// module mounts to userspace.
        const KERNEL_MNT_GUARD = 1 << 2;
        /// The kernel mount guard owns mount cleanup for new namespaces; the loader may
        /// skip the userspace Clean FD and in-place unmount paths.
        const KERNEL_MNT_GUARD_TAKEOVER = 1 << 3;
    }
}

bitflags! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct ProcessFlags: u32 {
        /// The process has been granted root privileges.
        const PROCESS_GRANTED_ROOT = 1 << 0;
        /// The process is on the denylist and module mounts should be hidden.
        const PROCESS_ON_DENYLIST = 1 << 1;
        /// The process is the root manager application itself.
        const PROCESS_IS_MANAGER = 1 << 27;
        /// The active root solution is APatch.
        const PROCESS_ROOT_IS_APATCH = 1 << 28;
        /// The active root solution is KernelSU.
        const PROCESS_ROOT_IS_KSU = 1 << 29;
        /// The active root solution is Magisk.
        const PROCESS_ROOT_IS_MAGISK = 1 << 30;
    }
}
