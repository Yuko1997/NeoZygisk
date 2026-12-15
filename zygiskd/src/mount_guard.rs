// src/mount_guard.rs

//! Userspace side of the kernel mount-guard handoff.
//!
//! The kernel module exposes mount-guard status and commands over the stealth prctl
//! control channel. A loaded module is
//! not by itself permission to stop unmounting module mounts in userspace: the current
//! P1 guard only normalizes propagation, while a future guard can advertise that it also
//! removes the module mounts. `userspace_cleanup` controls that handoff.

use crate::kernel_ctl;
use crate::root_impl;
use log::{debug, info, warn};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

pub const ENV_OVERRIDE: &str = "NZ_MNT_GUARD_USERSPACE";
const CONFIG_NAME: &str = "kernel-modules.conf";
const PACKAGES_LIST_PATH: &str = "/data/system/packages.list";
const MIN_APP_UID: i32 = 10_000;

static SETUID_POLICY_SYNC_ENABLED: AtomicBool = AtomicBool::new(false);
static SYNCED_UID_POLICY: OnceLock<Mutex<HashMap<i32, bool>>> = OnceLock::new();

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
    pub unmount_mode: String,
    pub policy_synced: bool,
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
    let text = kernel_ctl::read_status(kernel_ctl::TARGET_MNT_GUARD)?;
    Some(parse_status(&text))
}

fn write_control(command: &str) -> std::io::Result<()> {
    kernel_ctl::write_cmd(kernel_ctl::TARGET_MNT_GUARD, command)
}

fn parse_package_uids(text: &str) -> Vec<i32> {
    let mut seen = HashSet::new();
    let mut uids = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(_pkg) = parts.next() else {
            continue;
        };
        let Some(uid_raw) = parts.next() else {
            continue;
        };
        if let Ok(uid) = uid_raw.parse::<i32>() {
            if uid >= MIN_APP_UID && seen.insert(uid) {
                uids.push(uid);
            }
        }
    }
    uids
}

/// Seeds the kernel mount guard's UID exemption list when the module operates
/// in `setuid_task_work` mode (KernelSU with `respect_app_profile=1`).
///
/// The kernel side stays at `takeover=0` until `policy_ready` is written, so
/// older daemons that do not push App Profile exemptions safely fall back to
/// userspace cleanup.
pub fn sync_app_profiles() {
    let Some(status) = read_status() else {
        SETUID_POLICY_SYNC_ENABLED.store(false, Ordering::Relaxed);
        return;
    };
    if !status.active() || status.unmount_mode != "setuid_task_work" {
        SETUID_POLICY_SYNC_ENABLED.store(false, Ordering::Relaxed);
        return;
    }

    if let Err(e) = write_control("clear_exempt\n") {
        warn!("mount guard: cannot reset kernel UID exemption list: {}", e);
        SETUID_POLICY_SYNC_ENABLED.store(false, Ordering::Relaxed);
        return;
    }

    let cache = SYNCED_UID_POLICY.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    guard.clear();

    let mut exempt_count = 0usize;
    if let Ok(raw) = fs::read_to_string(PACKAGES_LIST_PATH) {
        for uid in parse_package_uids(&raw) {
            let exempt = if root_impl::uid_is_manager(uid) {
                true
            } else {
                let (granted, should_umount) = root_impl::uid_access(uid);
                granted || !should_umount
            };
            if exempt {
                if let Err(e) = write_control(&format!("exempt {}\n", uid)) {
                    warn!("mount guard: failed to push exempt uid {}: {}", uid, e);
                    continue;
                }
                exempt_count += 1;
            }
            guard.insert(uid, exempt);
        }
    } else {
        debug!(
            "mount guard: {} unavailable during startup sync; live per-launch sync will populate exemptions",
            PACKAGES_LIST_PATH
        );
    }
    drop(guard);

    if let Err(e) = write_control("policy_ready\n") {
        warn!("mount guard: failed to mark kernel policy ready: {}", e);
        SETUID_POLICY_SYNC_ENABLED.store(false, Ordering::Relaxed);
        return;
    }

    SETUID_POLICY_SYNC_ENABLED.store(true, Ordering::Relaxed);
    info!(
        "mount guard: synced {} exempt UID(s) to kernel setuid_task_work policy",
        exempt_count
    );
}

/// Returns whether kernel `setuid_task_work` UID policy sync is active.
pub fn is_setuid_policy_sync_enabled() -> bool {
    SETUID_POLICY_SYNC_ENABLED.load(Ordering::Relaxed)
}

/// Pushes a single app UID's live App Profile exemption state to the kernel
/// before `SpecializeCommon()` calls `setresuid()`.
pub fn sync_uid_policy(uid: i32, exempt: bool) {
    if uid < MIN_APP_UID || !SETUID_POLICY_SYNC_ENABLED.load(Ordering::Relaxed) {
        return;
    }

    let cache = SYNCED_UID_POLICY.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if guard.get(&uid).copied() == Some(exempt) {
        return;
    }

    let cmd = if exempt {
        format!("exempt {}\n", uid)
    } else {
        format!("enforce {}\n", uid)
    };
    match write_control(&cmd) {
        Ok(()) => {
            guard.insert(uid, exempt);
        }
        Err(e) => {
            guard.remove(&uid);
            warn!(
                "mount guard: failed to sync uid {} (exempt={}): {}",
                uid, exempt, e
            );
        }
    }
}

/// Asks the kernel mount guard to strip module mounts in place from `pid`'s
/// mount namespace (and sibling 32-bit `zygote` / `webview_zygote` if running)
/// while keeping non-module propagation intact.
///
/// Cleaning `zygote64`/`zygote` once after `MountNamespace::Root` is cached
/// guarantees that subsequent `copy_mnt_ns()` clones for ordinary apps,
/// `app_zygote`, and `webview_zygote` never allocate mount IDs for removed
/// module mounts (avoiding NativeTest bit8/bit16 mount ID gaps).
pub fn clean_pid(pid: i32) -> bool {
    if pid <= 1 {
        return false;
    }
    if let Err(e) = write_control(&format!("clean_pid {}\n", pid)) {
        warn!(
            "mount guard: kernel clean_pid {} failed: {}",
            pid, e
        );
        return false;
    }

    // Best-effort: also clean sibling 32-bit zygote / webview_zygote so
    // non-injected 32-bit and isolated children never inherit module mounts.
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Ok(other_pid) = name.parse::<i32>() else {
                continue;
            };
            if other_pid <= 1 || other_pid == pid {
                continue;
            }
            let Ok(comm) = fs::read_to_string(format!("/proc/{}/comm", other_pid)) else {
                continue;
            };
            let comm = comm.trim();
            if matches!(comm, "zygote" | "zygote64" | "webview_zygote") {
                if let Err(e) = write_control(&format!("clean_pid {}\n", other_pid)) {
                    debug!(
                        "mount guard: optional clean_pid {} ({}) failed: {}",
                        other_pid, comm, e
                    );
                }
            }
        }
    }
    true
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
            "unmount_mode" => status.unmount_mode = value.to_ascii_lowercase(),
            "policy_synced" => status.policy_synced = value == "1",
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
            unmount_mode: "copy_mnt_ns".to_owned(),
            policy_synced: false,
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

    #[test]
    fn parses_setuid_task_work_status_fields() {
        let status = parse_status(
            "state=loaded\nenabled=1\npatched=1\nnormalize=1\nunmount_available=1\nunmount_mode=setuid_task_work\npolicy_synced=1\ntakeover=1\nabi=1\n",
        );
        assert!(status.active());
        assert_eq!(status.unmount_mode, "setuid_task_work");
        assert!(status.policy_synced);
        assert!(decide(Some(status), CleanupPolicy::Auto).takeover);
    }

    #[test]
    fn parses_unique_app_uids_from_packages_list() {
        let raw = "\
com.android.systemui 1000 0 /data/user_de/0/com.android.systemui default:privapp:targetSdkVersion=35 none 0 1
com.example.one 10200 0 /data/user/0/com.example.one default none 0 1
com.example.shared 10200 0 /data/user/0/com.example.shared default none 0 1
com.example.two 10503 0 /data/user/0/com.example.two default none 0 1
badline
";
        assert_eq!(parse_package_uids(raw), vec![10200, 10503]);
    }
}
