// src/root_impl/mod.rs

//! A module for detecting and interfacing with the underlying root solution.
//!
//! It supports APatch, KernelSU, and Magisk. The active root solution is detected
//! once at startup and cached for all subsequent calls.

mod apatch;
mod kernelsu;
mod magisk;

use std::sync::OnceLock;

/// Represents the detected root solution on the system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootImpl {
    /// No supported root solution was found.
    None,
    /// A supported root solution was found, but its version is too old.
    TooOld,
    /// Multiple conflicting root solutions were detected.
    Multiple,
    /// APatch is the active root solution.
    APatch,
    /// KernelSU is the active root solution.
    KernelSU,
    /// Magisk is the active root solution.
    Magisk,
}

#[derive(Clone, Copy)]
enum VersionStatus {
    Supported,
    TooOld,
}

impl VersionStatus {
    fn from_minimum(version: i32, minimum: i32) -> Self {
        if version >= minimum {
            Self::Supported
        } else {
            Self::TooOld
        }
    }
}

static ROOT_IMPL: OnceLock<RootImpl> = OnceLock::new();

fn select_root(versions: [(RootImpl, Option<VersionStatus>); 3]) -> RootImpl {
    let mut detected = versions.into_iter().filter_map(|(implementation, version)| {
        version.map(|status| match status {
            VersionStatus::Supported => implementation,
            VersionStatus::TooOld => RootImpl::TooOld,
        })
    });
    match (detected.next(), detected.next()) {
        (None, _) => RootImpl::None,
        (Some(only), None) => only,
        (Some(_), Some(_)) => RootImpl::Multiple,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use VersionStatus::{Supported, TooOld};

    #[test]
    fn minimum_is_inclusive() {
        assert!(matches!(VersionStatus::from_minimum(9, 10), TooOld));
        assert!(matches!(VersionStatus::from_minimum(10, 10), Supported));
        assert!(matches!(VersionStatus::from_minimum(11, 10), Supported));
    }

    #[test]
    fn selection_covers_all_version_combinations() {
        let states = [None, Some(Supported), Some(TooOld)];
        for a in states {
            for k in states {
                for m in states {
                    let expected = match (a, k, m) {
                        (None, None, None) => RootImpl::None,
                        (Some(Supported), None, None) => RootImpl::APatch,
                        (None, Some(Supported), None) => RootImpl::KernelSU,
                        (None, None, Some(Supported)) => RootImpl::Magisk,
                        (Some(TooOld), None, None)
                        | (None, Some(TooOld), None)
                        | (None, None, Some(TooOld)) => RootImpl::TooOld,
                        _ => RootImpl::Multiple,
                    };
                    let actual = select_root([
                        (RootImpl::APatch, a),
                        (RootImpl::KernelSU, k),
                        (RootImpl::Magisk, m),
                    ]);
                    assert_eq!(actual, expected);
                }
            }
        }
    }
}

fn detect_root() -> RootImpl {
    select_root([
        (RootImpl::APatch, apatch::detect_version()),
        (RootImpl::KernelSU, kernelsu::detect_version()),
        (RootImpl::Magisk, magisk::detect_version()),
    ])
}

/// Performs and caches root detection before the runtime starts.
pub fn setup() {
    ROOT_IMPL.get_or_init(detect_root);
}

/// Returns a reference to the detected root implementation.
/// Panics if `setup()` has not been called first.
pub fn get() -> &'static RootImpl {
    ROOT_IMPL
        .get()
        .expect("root_impl::setup() must be called before get()")
}

pub fn supports_local_ksu_flags() -> bool {
    *get() == RootImpl::KernelSU && kernelsu::uses_ioctl()
}

/// Returns the root grant and mount isolation policy for a UID.
pub fn uid_access(uid: i32) -> (bool, bool) {
    match get() {
        RootImpl::APatch => apatch::uid_access(uid),
        RootImpl::KernelSU => (
            kernelsu::uid_granted_root(uid),
            kernelsu::uid_should_umount(uid),
        ),
        RootImpl::Magisk => (
            magisk::uid_granted_root(uid),
            magisk::uid_should_umount(uid),
        ),
        _ => (false, false),
    }
}

/// Ensures the active root solution does not unmount modules on its own.
///
/// NeoZygisk performs module unmounting itself, so any kernel-side unmount must be
/// turned off to keep it from racing with our logic. Only KernelSU exposes such a
/// feature (`kernel_umount`); every other implementation is a no-op.
pub fn disable_self_umount() {
    if *get() == RootImpl::KernelSU {
        kernelsu::set_kernel_umount(false);
    }
}

/// Checks if a given UID belongs to the active root manager application.
pub fn uid_is_manager(uid: i32) -> bool {
    match get() {
        RootImpl::APatch => apatch::uid_is_manager(uid),
        RootImpl::KernelSU => kernelsu::uid_is_manager(uid),
        RootImpl::Magisk => magisk::uid_is_manager(uid),
        _ => false,
    }
}
