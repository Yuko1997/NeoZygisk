// src/mount_guard.rs

//! Userspace side of the kernel mount-guard handoff.
//!
//! The kernel module publishes `/proc/neozygisk_mnt_guard/status`. A loaded module is
//! not by itself permission to stop unmounting module mounts in userspace: the current
//! P1 guard only normalizes propagation, while a future guard can advertise that it also
//! removes the module mounts. `userspace_cleanup` controls that handoff.

use log::{info, warn};
use std::fs;
use std::path::PathBuf;

pub const STATUS_PATH: &str = "/proc/neozygisk_mnt_guard/status";
pub const ENV_OVERRIDE: &str = "NZ_MNT_GUARD_USERSPACE";
const CONFIG_NAME: &str = "kernel-modules.conf";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CleanupPolicy {
    /// Skip userspace cleanup only when the kernel status explicitly advertises takeover.
    Auto,
    /// Keep the userspace Clean/CleanNamespace path even when the guard is active.
    Userspace,
    /// Skip userspace cleanup while the guard is active. This is for testing and for
    /// kernels that already remove module mounts.
    Kernel,
}

impl CleanupPolicy {
    pub fn load() -> Self {
        if let Ok(raw) = std::env::var(ENV_OVERRIDE) {
            if let Some(policy) = Self::parse(&raw) {
                info!(
                    "mount guard userspace cleanup: {} (environment)",
                    policy.as_str()
                );
                return policy;
            }
            warn!("ignoring invalid {}={:?}", ENV_OVERRIDE, raw);
        }

        if let Some(path) = config_path() {
            if let Ok(text) = fs::read_to_string(&path) {
                if let Some(raw) = config_value(&text, "userspace_cleanup") {
                    if let Some(policy) = Self::parse(raw) {
                        info!(
                            "mount guard userspace cleanup: {} ({})",
                            policy.as_str(),
                            path.display()
                        );
                        return policy;
                    }
                    warn!(
                        "ignoring invalid userspace_cleanup={:?} in {}",
                        raw,
                        path.display()
                    );
                }
            }
        }

        info!("mount guard userspace cleanup: auto (default)");
        Self::Auto
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "on" | "userspace" | "user" | "1" => Some(Self::Userspace),
            "off" | "kernel" | "lkm" | "0" => Some(Self::Kernel),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Userspace => "userspace",
            Self::Kernel => "kernel",
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GuardStatus {
    pub state: String,
    pub enabled: bool,
    pub patched: bool,
    pub normalize: bool,
    pub unmount_available: bool,
    pub require_private_root: bool,
    pub abi: Option<u32>,
    pub takeover: bool,
}

impl GuardStatus {
    pub fn active(&self) -> bool {
        self.state == "loaded" && self.enabled && self.patched
    }
}

#[derive(Clone, Debug)]
pub struct Decision {
    pub policy: CleanupPolicy,
    pub status: Option<GuardStatus>,
    pub active: bool,
    pub takeover: bool,
}

impl Decision {
    pub fn summary(&self) -> String {
        match &self.status {
            Some(status) => format!(
                "state={} enabled={} patched={} normalize={} abi={} kernel_takeover={} policy={} userspace_cleanup={}",
                status.state,
                u8::from(status.enabled),
                u8::from(status.patched),
                u8::from(status.normalize),
                status
                    .abi
                    .map_or_else(|| "unknown".to_owned(), |abi| abi.to_string()),
                u8::from(status.takeover),
                self.policy.as_str(),
                if self.takeover { "skip" } else { "keep" },
            ),
            None => format!(
                "state=absent policy={} userspace_cleanup=keep",
                self.policy.as_str()
            ),
        }
    }
}

pub fn read_status() -> Option<GuardStatus> {
    let text = fs::read_to_string(STATUS_PATH).ok()?;
    Some(parse_status(&text))
}

pub fn evaluate(policy: CleanupPolicy) -> Decision {
    decide(read_status(), policy)
}

pub fn decide(status: Option<GuardStatus>, policy: CleanupPolicy) -> Decision {
    let active = status.as_ref().is_some_and(GuardStatus::active);
    let kernel_takeover = status.as_ref().is_some_and(|value| {
        value.normalize && value.unmount_available && !value.require_private_root
    });
    let takeover = match policy {
        CleanupPolicy::Userspace => false,
        // Explicitly forcing kernel must still respect the kernel's own takeover
        // safety gates and its explicit capability announcement. A normalization-only
        // or strict-root guard cannot remove module mounts, so userspace cleanup
        // remains the only correct fallback.
        CleanupPolicy::Kernel => active && kernel_takeover,
        CleanupPolicy::Auto => {
            active
                && kernel_takeover
                && status
                    .as_ref()
                    .is_some_and(|value| value.takeover)
        }
    };
    Decision {
        policy,
        status,
        active,
        takeover,
    }
}

pub fn parse_status(text: &str) -> GuardStatus {
    let mut status = GuardStatus {
        state: "unknown".to_owned(),
        ..GuardStatus::default()
    };

    for line in text.lines() {
        let Some((key, value)) = line.trim().split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "state" => status.state = value.to_ascii_lowercase(),
            "enabled" => status.enabled = value == "1",
            "patched" => status.patched = value == "1",
            "normalize" => status.normalize = value == "1",
            "unmount_available" => status.unmount_available = value == "1",
            "require_private_root" => status.require_private_root = value == "1",
            "abi" => status.abi = value.parse().ok(),
            // A future guard that removes module mounts can advertise it with any of
            // these names. Auto mode will only stop userspace cleanup when one is set.
            "takeover" | "userspace_takeover" | "unmounts_modules" | "removes_module_mounts" => {
                status.takeover |= value == "1";
            }
            _ => {}
        }
    }

    status
}

fn config_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let module_dir = exe.parent()?.parent()?;
    let path = module_dir.join(CONFIG_NAME);
    path.is_file().then_some(path)
}

fn config_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        if name.trim() == key {
            return Some(value.trim());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loaded(takeover: bool) -> GuardStatus {
        GuardStatus {
            state: "loaded".to_owned(),
            enabled: true,
            patched: true,
            normalize: true,
            unmount_available: true,
            require_private_root: false,
            abi: Some(1),
            takeover,
        }
    }

    #[test]
    fn parses_the_status_file() {
        let status = parse_status(
            "state=loaded\nenabled=1\npatched=1\nnormalize=1\nabi=1\nunmounts_modules=1\n",
        );
        assert!(status.active());
        assert!(status.normalize);
        assert_eq!(status.abi, Some(1));
        assert!(status.takeover);
    }

    #[test]
    fn auto_keeps_userspace_cleanup_for_a_normalization_only_guard() {
        let decision = decide(Some(loaded(false)), CleanupPolicy::Auto);
        assert!(decision.active);
        assert!(!decision.takeover);
    }

    #[test]
    fn auto_skips_only_when_the_kernel_advertises_takeover() {
        let decision = decide(Some(loaded(true)), CleanupPolicy::Auto);
        assert!(decision.takeover);
    }

    #[test]
    fn explicit_policies_override_the_status() {
        assert!(!decide(Some(loaded(true)), CleanupPolicy::Userspace).takeover);
        assert!(decide(Some(loaded(true)), CleanupPolicy::Kernel).takeover);
    }

    #[test]
    fn kernel_policy_respects_the_kernel_takeover_gates() {
        let mut unavailable = loaded(false);
        unavailable.unmount_available = false;
        unavailable.takeover = true;
        assert!(!decide(Some(unavailable), CleanupPolicy::Kernel).takeover);

        let mut strict_root = loaded(false);
        strict_root.require_private_root = true;
        strict_root.takeover = true;
        assert!(!decide(Some(strict_root), CleanupPolicy::Kernel).takeover);
    }

    #[test]
    fn a_missing_guard_never_allows_kernel_takeover() {
        let decision = decide(None, CleanupPolicy::Kernel);
        assert!(!decision.active);
        assert!(!decision.takeover);
    }

    #[test]
    fn the_p0_empty_trampoline_never_allows_takeover() {
        let mut status = loaded(true);
        status.normalize = false;
        assert!(!decide(Some(status.clone()), CleanupPolicy::Kernel).takeover);
        assert!(!decide(Some(status), CleanupPolicy::Auto).takeover);
    }

    #[test]
    fn config_value_ignores_comments() {
        let text = "# userspace_cleanup=kernel\nuserspace_cleanup = auto # default\n";
        assert_eq!(config_value(text, "userspace_cleanup"), Some("auto"));
    }

    #[test]
    fn cleanup_policy_names_are_accepted() {
        assert_eq!(CleanupPolicy::parse("auto"), Some(CleanupPolicy::Auto));
        assert_eq!(
            CleanupPolicy::parse("userspace"),
            Some(CleanupPolicy::Userspace)
        );
        assert_eq!(CleanupPolicy::parse("off"), Some(CleanupPolicy::Kernel));
        assert_eq!(CleanupPolicy::parse("bogus"), None);
    }
}
