// src/mount.rs

//! Manages Linux mount namespaces for the NeoZygisk daemon.
//!
//! Two views are handed out: `Root`, the view the injected zygote was started in, and
//! `Clean`, a private copy of it with every module mount removed.
//!
//! Both are captured by a short-lived helper process that this binary `exec`s. The daemon
//! serves requests from worker threads, so a plain `fork()` could inherit a lock another
//! thread held at that moment; every allocation and lookup the capture needs therefore
//! happens in a fresh process. The helper receives the source pid and one socketpair
//! descriptor, answers with a fixed-size report followed by the descriptor of the namespace
//! it built, and exits.
//!
//! Capture is strict. A namespace is published only when the helper proves that the view
//! changed, that propagation was cut, and that no module mount survived, and this side
//! additionally checks the descriptor identity against the source process. Any failure
//! leaves the slot empty so callers fall back to the platform view instead of receiving a
//! namespace that was never verified.

use anyhow::{bail, Context, Result};
use log::{debug, info, trace, warn};
use procfs::process::MountInfo;
use std::ffi::CString;
use std::fs;
use std::io::{Error, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::ipc::{recv_fd, send_fds, take_inherited_stream};
use crate::root_impl;

/// The two types of mount namespaces the daemon manages.
#[derive(Debug, Eq, PartialEq, Copy, Clone)]
#[repr(u8)]
pub enum MountNamespace {
    /// A private copy of the source view with every root-related mount removed.
    Clean,
    /// The root namespace of the system, as seen by Zygote.
    Root,
}

impl TryFrom<u8> for MountNamespace {
    type Error = anyhow::Error;
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(MountNamespace::Clean),
            1 => Ok(MountNamespace::Root),
            _ => anyhow::bail!("Invalid MountNamespace value: {}", value),
        }
    }
}

impl From<MountNamespace> for u8 {
    fn from(value: MountNamespace) -> Self {
        value as u8
    }
}

fn describe(namespace_type: MountNamespace) -> &'static str {
    match namespace_type {
        MountNamespace::Clean => "clean",
        MountNamespace::Root => "root",
    }
}

/// Argument that turns this binary into the namespace capture helper.
const HELPER_COMMAND: &str = "mount-helper";
/// Argument that turns this binary into the in-place cleanup helper.
const CLEAN_HELPER_COMMAND: &str = "clean-helper";
/// Upper bound for one capture, including the helper's exit. The daemon must answer a
/// stalled request with an error rather than hold an accept-path caller forever.
const HELPER_TIMEOUT: Duration = Duration::from_secs(5);
/// Fixed report layout: status, stage, 2 reserved bytes, errno, attempted, remaining.
const REPORT_LEN: usize = 16;
/// Module mounts can sit on top of each other, so a pass can reveal the next candidate.
/// Three passes bound the work while still reaching the fixpoint on real layouts.
const MAX_UNMOUNT_PASSES: usize = 3;
/// Mount points that vold creates when the primary user starts. A capture taken before they
/// exist is a view with no internal storage, and it stays that way: the capture cuts
/// propagation, so a volume mounted later can never appear in it.
const USER_STORAGE_ANCHORS: [&str; 2] = [
    "/mnt/user/0/emulated",
    "/mnt/pass_through/0/emulated",
];

const STAGE_NONE: u8 = 0;
const STAGE_SETNS: u8 = 1;
const STAGE_UNSHARE: u8 = 2;
const STAGE_PRIVATE: u8 = 3;
const STAGE_SCAN: u8 = 4;
const STAGE_UNMOUNT: u8 = 5;
const STAGE_RESIDUAL: u8 = 6;
const STAGE_NS_FD: u8 = 7;

/// Switches the current thread into the mount namespace of a given process.
pub fn switch_mount_namespace(pid: i32) -> Result<()> {
    // Entering the namespace is the point of this call. Saving and restoring the working
    // directory around it is a convenience and must not be able to fail it: a module
    // update can have renamed the tree this process was started from.
    let cwd = std::env::current_dir();
    enter_mount_namespace(pid)?;
    // `setns` can change the current working directory, so we restore it.
    match cwd {
        Ok(cwd) => {
            if let Err(e) = std::env::set_current_dir(&cwd) {
                debug!("Could not restore the working directory {:?}: {}", cwd, e);
            }
        }
        Err(e) => debug!("Could not read the working directory to restore it: {}", e),
    }
    Ok(())
}

fn enter_mount_namespace(pid: i32) -> std::io::Result<()> {
    if pid <= 0 {
        return Err(Error::from_raw_os_error(libc::EINVAL));
    }
    let ns_file = fs::File::open(format!("/proc/{}/ns/mnt", pid))?;
    if unsafe { libc::setns(ns_file.as_raw_fd(), libc::CLONE_NEWNS) } != 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}

/// Identity of a mount namespace, as reported by the nsfs inode behind its descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct NsIdentity {
    device: u64,
    inode: u64,
}

impl NsIdentity {
    fn from_fd(fd: BorrowedFd<'_>) -> Result<Self> {
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) } != 0 {
            return Err(Error::last_os_error())
                .context("stat on a mount namespace descriptor failed");
        }
        Ok(Self {
            device: stat.st_dev as u64,
            inode: stat.st_ino as u64,
        })
    }

    fn from_path(path: &Path) -> Result<Self> {
        let file =
            fs::File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
        Self::from_fd(file.as_fd())
    }
}

/// What one helper run established. The caller publishes the namespace only for `ok()`.
#[derive(Debug, Default, Clone, Copy, Eq, PartialEq)]
struct Report {
    /// 0 when the capture completed, 1 when the helper stopped early.
    status: u8,
    /// The first step that could not be completed.
    stage: u8,
    /// `errno` of the failing step, or 0 when the step has no `errno`.
    errno: i32,
    /// Mounts the helper tried to unmount.
    attempted: u32,
    /// Module mounts still visible in the captured view when it finished.
    remaining: u32,
}

impl Report {
    fn error(stage: u8, errno: i32) -> Self {
        Self {
            status: 1,
            stage,
            errno,
            attempted: 0,
            remaining: 0,
        }
    }

    fn ok(attempted: u32) -> Self {
        Self {
            status: 0,
            stage: STAGE_NONE,
            errno: 0,
            attempted,
            remaining: 0,
        }
    }

    fn encode(&self) -> [u8; REPORT_LEN] {
        let mut bytes = [0u8; REPORT_LEN];
        bytes[0] = self.status;
        bytes[1] = self.stage;
        bytes[4..8].copy_from_slice(&self.errno.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.attempted.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.remaining.to_le_bytes());
        bytes
    }

    fn decode(bytes: &[u8; REPORT_LEN]) -> Self {
        let mut errno = [0u8; 4];
        let mut attempted = [0u8; 4];
        let mut remaining = [0u8; 4];
        errno.copy_from_slice(&bytes[4..8]);
        attempted.copy_from_slice(&bytes[8..12]);
        remaining.copy_from_slice(&bytes[12..16]);
        Self {
            status: bytes[0],
            stage: bytes[1],
            errno: i32::from_le_bytes(errno),
            attempted: u32::from_le_bytes(attempted),
            remaining: u32::from_le_bytes(remaining),
        }
    }
}

fn last_errno() -> i32 {
    Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)
}

fn errno_of(error: &Error) -> i32 {
    error.raw_os_error().unwrap_or(libc::EIO)
}

// --- Helper side -------------------------------------------------------------------------

/// Entry point for `argv[1] == "mount-helper"`: `<pid> <kind> <socket fd>`.
///
/// Returns the process exit code: 0 only when the report says the capture completed.
pub fn run_helper(args: &[String]) -> i32 {
    let parsed = (|| -> Result<(i32, MountNamespace, UnixStream)> {
        let pid: i32 = args
            .get(2)
            .context("mount-helper needs a source pid")?
            .parse()
            .context("mount-helper received an invalid pid")?;
        let kind = MountNamespace::try_from(
            args.get(3)
                .context("mount-helper needs a namespace type")?
                .parse::<u8>()
                .context("mount-helper received an invalid namespace type")?,
        )?;
        let fd: RawFd = args
            .get(4)
            .context("mount-helper needs a socket descriptor")?
            .parse()
            .context("mount-helper received an invalid socket descriptor")?;
        Ok((pid, kind, take_inherited_stream(fd)?))
    })();

    let (pid, kind, mut stream) = match parsed {
        Ok(parsed) => parsed,
        Err(e) => {
            log::error!("mount namespace helper: {e:#}");
            return 2;
        }
    };

    // The helper is a fresh process, so it must detect the root implementation itself
    // before the unmount pass can classify module mounts.
    root_impl::setup();
    let report = capture(pid, kind, &mut stream);
    if report.status != 0 {
        warn!(
            "mount namespace helper: {} capture stopped at stage {} (errno {}): {} attempted, {} remaining",
            describe(kind),
            report.stage,
            report.errno,
            report.attempted,
            report.remaining
        );
        let _ = stream.write_all(&report.encode());
        return 1;
    }
    0
}

/// Entry point for `argv[1] == "clean-helper"`: `<pid> <socket fd>`.
///
/// Unlike a capture this does not unshare: the target process's own mount namespace is
/// changed in place, so every child it forks afterwards inherits the cleaned view. Only
/// used for a namespace whose owner cannot perform the unmount itself.
///
/// Returns the process exit code: 0 only when the report says nothing remains.
pub fn run_clean_helper(args: &[String]) -> i32 {
    let parsed = (|| -> Result<(i32, UnixStream)> {
        let pid: i32 = args
            .get(2)
            .context("clean-helper needs a target pid")?
            .parse()
            .context("clean-helper received an invalid pid")?;
        let fd: RawFd = args
            .get(3)
            .context("clean-helper needs a socket descriptor")?
            .parse()
            .context("clean-helper received an invalid socket descriptor")?;
        Ok((pid, take_inherited_stream(fd)?))
    })();

    let (pid, mut stream) = match parsed {
        Ok(parsed) => parsed,
        Err(e) => {
            log::error!("mount namespace clean helper: {e:#}");
            return 2;
        }
    };

    root_impl::setup();
    let report = clean_in_place(pid);
    if report.status != 0 {
        warn!(
            "mount namespace clean helper: pid {} stopped at stage {} (errno {}): {} attempted, {} remaining",
            pid, report.stage, report.errno, report.attempted, report.remaining
        );
    }
    if let Err(e) = stream.write_all(&report.encode()) {
        log::error!("mount namespace clean helper: cannot send the report: {e}");
        return 1;
    }
    if report.status == 0 { 0 } else { 1 }
}

/// Unmounts module mounts in the target's own namespace without unsharing it.
fn clean_in_place(pid: i32) -> Report {
    if let Err(e) = switch_mount_namespace(pid) {
        return Report::error(STAGE_SETNS, errno_of_anyhow(&e));
    }
    match clean_module_mounts() {
        Ok((attempted, 0)) => Report::ok(attempted),
        Ok((attempted, remaining)) => Report {
            status: 1,
            stage: STAGE_RESIDUAL,
            errno: 0,
            attempted,
            remaining,
        },
        Err(e) => Report::error(STAGE_UNMOUNT, errno_of_anyhow(&e)),
    }
}

fn capture(pid: i32, namespace_type: MountNamespace, stream: &mut UnixStream) -> Report {
    if let Err(e) = switch_mount_namespace(pid) {
        return Report::error(STAGE_SETNS, errno_of_anyhow(&e));
    }

    let mut attempted = 0u32;
    if namespace_type == MountNamespace::Clean {
        let original = match NsIdentity::from_path(Path::new("/proc/self/ns/mnt")) {
            Ok(identity) => identity,
            Err(e) => return Report::error(STAGE_SCAN, errno_of_anyhow(&e)),
        };

        if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
            return Report::error(STAGE_UNSHARE, last_errno());
        }
        let unshared = match NsIdentity::from_path(Path::new("/proc/self/ns/mnt")) {
            Ok(identity) => identity,
            Err(e) => return Report::error(STAGE_SCAN, errno_of_anyhow(&e)),
        };
        // A successful return value alone does not prove that the view changed.
        if unshared == original {
            return Report::error(STAGE_UNSHARE, libc::EINVAL);
        }

        // Cut propagation before enumerating, so a mount published by init or a root
        // daemon while this pass runs cannot land back in the tree.
        let root = CString::new("/").expect("a slash is a valid C string");
        let flags = (libc::MS_REC | libc::MS_PRIVATE) as libc::c_ulong;
        if unsafe {
            libc::mount(
                std::ptr::null(),
                root.as_ptr(),
                std::ptr::null(),
                flags,
                std::ptr::null(),
            )
        } != 0
        {
            return Report::error(STAGE_PRIVATE, last_errno());
        }

        let (removed, remaining) = match clean_module_mounts() {
            Ok(counts) => counts,
            Err(e) => return Report::error(STAGE_UNMOUNT, errno_of_anyhow(&e)),
        };
        attempted = removed;
        if remaining != 0 {
            return Report {
                status: 1,
                stage: STAGE_RESIDUAL,
                errno: 0,
                attempted,
                remaining,
            };
        }
    } else if namespace_type == MountNamespace::Root {
        // Snapshot the root view into its own mount namespace so a subsequent
        // in-place clean of zygote64/zygote cannot strip module mounts out from
        // under App-Profile-exempt apps that re-enter MountNamespace::Root.
        let original = match NsIdentity::from_path(Path::new("/proc/self/ns/mnt")) {
            Ok(identity) => identity,
            Err(e) => return Report::error(STAGE_SCAN, errno_of_anyhow(&e)),
        };
        if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
            return Report::error(STAGE_UNSHARE, last_errno());
        }
        let unshared = match NsIdentity::from_path(Path::new("/proc/self/ns/mnt")) {
            Ok(identity) => identity,
            Err(e) => return Report::error(STAGE_SCAN, errno_of_anyhow(&e)),
        };
        if unshared == original {
            return Report::error(STAGE_UNSHARE, libc::EINVAL);
        }
    }

    let ns_file = match fs::File::open("/proc/self/ns/mnt") {
        Ok(file) => file,
        Err(e) => return Report::error(STAGE_NS_FD, errno_of(&e)),
    };
    if namespace_type == MountNamespace::Root {
        trace!("handing out the root view of pid {}", pid);
    }
    let encoded = Report::ok(attempted).encode();
    // Report first, descriptor second: the parent reads a fixed block, then the ancillary
    // data, so it never has to guess how many bytes belong to which.
    if let Err(e) = stream.write_all(&encoded) {
        return Report::error(STAGE_NS_FD, errno_of(&e));
    }
    if let Err(e) = send_fds(stream, &[ns_file.as_fd()]) {
        return Report::error(STAGE_NS_FD, errno_of_anyhow(&e));
    }
    Report::ok(attempted)
}

fn errno_of_anyhow(error: &anyhow::Error) -> i32 {
    error
        .downcast_ref::<Error>()
        .and_then(|e| e.raw_os_error())
        .or_else(|| error.downcast_ref::<rustix::io::Errno>().map(|e| e.raw_os_error()))
        .unwrap_or(libc::EIO)
}

/// Unmounts every module mount in the current view and proves the view is clean.
///
/// Returns how many unmounts were attempted and how many candidates survived.
fn clean_module_mounts() -> Result<(u32, u32)> {
    let mut attempted = 0u32;
    for pass in 0..MAX_UNMOUNT_PASSES {
        let mut targets = collect_unmount_targets()?;
        if targets.is_empty() {
            return Ok((attempted, 0));
        }
        // Detaching a parent can reveal a nested candidate, so re-read before giving up.
        targets.sort_by_key(|info| std::cmp::Reverse(info.mnt_id));
        debug!(
            "unmount pass {}: {} module mount(s) to remove",
            pass + 1,
            targets.len()
        );
        for target in &targets {
            unmount_one(target)?;
            attempted += 1;
        }
    }
    let remaining = collect_unmount_targets()?.len() as u32;
    Ok((attempted, remaining))
}

/// Reads the current view and returns the mounts that carry module traces.
///
/// An unreadable, empty or truncated snapshot is an error, not an empty result: reporting
/// "nothing to remove" for a failed read is what let a dirty namespace look ready.
fn collect_unmount_targets() -> Result<Vec<MountInfo>> {
    let raw = fs::read("/proc/self/mountinfo").context("cannot read /proc/self/mountinfo")?;
    if raw.is_empty() {
        bail!("/proc/self/mountinfo is empty");
    }
    if !raw.ends_with(b"\n") {
        bail!("/proc/self/mountinfo was read short");
    }
    // Parse the same snapshot that was just validated. Asking procfs to read the file a
    // second time would leave a window where the second read is empty or truncated and
    // the caller mistakes a dirty view for a clean one.
    let text = std::str::from_utf8(&raw).context("/proc/self/mountinfo is not UTF-8")?;
    let mut mount_infos = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        mount_infos.push(
            MountInfo::from_line(line)
                .with_context(|| format!("cannot parse mountinfo line {}", index + 1))?,
        );
    }
    if mount_infos.is_empty() {
        bail!("/proc/self/mountinfo has no mount entries");
    }

    let root_source = match root_impl::get() {
        root_impl::RootImpl::APatch => Some("APatch"),
        root_impl::RootImpl::KernelSU => Some("KSU"),
        root_impl::RootImpl::Magisk => Some("magisk"),
        _ => None,
    };

    let ksu_module_source: Option<String> =
        if matches!(root_impl::get(), root_impl::RootImpl::KernelSU) {
            mount_infos
                .iter()
                .find(|info| info.mount_point.as_path().to_str() == Some("/data/adb/modules"))
                .and_then(|info| info.mount_source.clone())
                .filter(|source| source.starts_with("/dev/block/loop"))
        } else {
            None
        };

    Ok(mount_infos
        .into_iter()
        .filter(|info| {
            let path_str = info.mount_point.to_str().unwrap_or("");
            let mount_source_str = info.mount_source.as_deref();
            info.root.starts_with("/adb/modules")
                || path_str.starts_with("/data/adb/modules")
                || (root_source.is_some() && mount_source_str == root_source)
                || (ksu_module_source.is_some() && info.mount_source == ksu_module_source)
        })
        .collect())
}

fn unmount_one(target: &MountInfo) -> Result<()> {
    let path = target
        .mount_point
        .to_str()
        .context("a mount point is not valid UTF-8")?;
    let c_path = CString::new(path).context("a mount point contains a NUL byte")?;
    debug!("Unmounting {} (mnt_id: {})", path, target.mnt_id);
    // `MNT_DETACH` removes a module subtree that still has mounts below it. It is only an
    // action here; the following snapshot decides whether the mount really went away.
    if unsafe { libc::umount2(c_path.as_ptr(), libc::MNT_DETACH) } == 0 {
        return Ok(());
    }
    let error = Error::last_os_error();
    // A parent detached earlier in this pass takes its nested mounts with it, so a later
    // candidate can already be gone. Accepting that here is safe only because the caller
    // re-reads the view: a marker that is still visible will fail the next pass.
    if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::EINVAL)) {
        debug!("{} (mnt_id: {}) was already gone", path, target.mnt_id);
        return Ok(());
    }
    Err(error).with_context(|| format!("failed to unmount {} (mnt_id: {})", path, target.mnt_id))
}

// --- Daemon side -------------------------------------------------------------------------

/// One cache slot: the published view plus the bookkeeping that decides when it may be
/// replaced.
///
/// `generation` changes when the view can no longer describe its source process at all, as
/// happens when the zygote it was taken from restarts. `revision` changes when the module
/// set changes: a published view stays usable, because it is a private copy that had every
/// module mount removed and no later mount can appear in it, but it no longer matches the
/// module set and the next capture replaces it.
struct Slot {
    generation: u64,
    revision: u64,
    view: Option<Arc<ReadyNamespace>>,
    stale: bool,
    capturing: bool,
    retrying: bool,
    last_failure: Option<String>,
}

impl Default for Slot {
    fn default() -> Self {
        Self {
            generation: 0,
            revision: 0,
            view: None,
            stale: false,
            capturing: false,
            retrying: false,
            last_failure: None,
        }
    }
}

struct ReadyNamespace {
    fd: OwnedFd,
    identity: NsIdentity,
}

/// Manages the lifecycle and caching of mount namespace file descriptors.
pub struct MountNamespaceManager {
    clean: Mutex<Slot>,
    root: Mutex<Slot>,
}

impl MountNamespaceManager {
    /// Creates a new, empty `MountNamespaceManager`.
    pub fn new() -> Self {
        Self {
            clean: Mutex::new(Slot::default()),
            root: Mutex::new(Slot::default()),
        }
    }

    fn slot(&self, namespace_type: MountNamespace) -> &Mutex<Slot> {
        match namespace_type {
            MountNamespace::Clean => &self.clean,
            MountNamespace::Root => &self.root,
        }
    }

    /// Gets an independent descriptor for a published namespace, if there is one.
    ///
    /// A capture that is still running reports "not available": readers must never block
    /// on the accept path, and they must never see a half-built view. The descriptor is a
    /// duplicate, so a concurrent invalidation cannot close it while the caller is sending
    /// it to another process.
    pub fn get_namespace_fd(&self, namespace_type: MountNamespace) -> Option<OwnedFd> {
        let slot = self.slot(namespace_type).lock().unwrap();
        let ready = slot.view.as_ref()?;
        let raw = unsafe { libc::fcntl(ready.fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if raw < 0 {
            return None;
        }
        Some(unsafe { OwnedFd::from_raw_fd(raw) })
    }

    /// Why the last capture failed, when it did. Diagnostic only.
    pub fn last_failure(&self, namespace_type: MountNamespace) -> Option<String> {
        self.slot(namespace_type)
            .lock()
            .unwrap()
            .last_failure
            .clone()
    }

    /// Drops the published namespace and starts a new generation.
    ///
    /// Readers see "not available" until a capture for the new generation is published.
    /// Descriptors already handed out keep their holder's view alive; that reference is
    /// reclaimed by the holder, not by this cache.
    pub fn invalidate(&self, namespace_type: MountNamespace) {
        let mut slot = self.slot(namespace_type).lock().unwrap();
        if slot.view.is_none() && !slot.capturing && !slot.retrying && slot.last_failure.is_none() {
            return;
        }
        slot.generation = slot.generation.wrapping_add(1);
        slot.view = None;
        slot.stale = false;
        slot.capturing = false;
        slot.retrying = false;
        slot.last_failure = None;
        info!(
            "retired the {} mount namespace (generation {})",
            describe(namespace_type),
            slot.generation
        );
    }

    /// Keeps the published view but records that it predates the current module set.
    ///
    /// Dropping it instead would send callers to the platform view until the next capture,
    /// and the platform view is the one that still carries the module mounts.
    pub fn mark_stale(&self, namespace_type: MountNamespace) {
        let mut slot = self.slot(namespace_type).lock().unwrap();
        slot.revision = slot.revision.wrapping_add(1);
        slot.stale = slot.view.is_some();
        if slot.stale {
            info!(
                "the {} mount namespace predates the current module set",
                describe(namespace_type)
            );
        }
    }

    /// Captures and publishes a namespace, or reports why it could not be proven.
    ///
    /// # Arguments
    /// * `pid` - The PID of a process currently in the target mount namespace.
    /// * `namespace_type` - The type of namespace to capture.
    pub fn save_mount_namespace(&self, pid: i32, namespace_type: MountNamespace) -> Result<()> {
        self.capture_and_publish(pid, namespace_type, None)
    }

    fn capture_and_publish(
        &self,
        pid: i32,
        namespace_type: MountNamespace,
        expected_generation: Option<u64>,
    ) -> Result<()> {
        let (generation, revision) = {
            let mut slot = self.slot(namespace_type).lock().unwrap();
            if expected_generation.is_some_and(|expected| expected != slot.generation) {
                bail!(
                    "the {} namespace was retired before retry ran",
                    describe(namespace_type)
                );
            }
            if slot.view.is_some() && !slot.stale {
                return Ok(());
            }
            if slot.capturing {
                bail!(
                    "a {} namespace capture is already in progress",
                    describe(namespace_type)
                );
            }
            slot.capturing = true;
            (slot.generation, slot.revision)
        };

        let outcome = prepare(pid, namespace_type);

        let mut slot = self.slot(namespace_type).lock().unwrap();
        if slot.generation != generation {
            // Invalidated while the helper ran: the result belongs to a retired source
            // instance and must not be published, and the descriptor drops here.
            // `invalidate` already cleared `capturing`, so a capture for the new generation
            // may be running right now and must keep its own flag.
            bail!(
                "the {} namespace was retired while it was being captured",
                describe(namespace_type)
            );
        }
        slot.capturing = false;
        match outcome {
            Ok(ready) => {
                trace!(
                    "{} namespace identity {:?} cached",
                    describe(namespace_type),
                    ready.identity
                );
                // A capture that began before the module set changed still describes a
                // view with no module mounts; it is published, but as stale so the next
                // capture replaces it instead of reusing it forever.
                slot.stale = slot.revision != revision;
                slot.view = Some(Arc::new(ready));
                slot.last_failure = None;
                Ok(())
            }
            Err(e) => {
                // A failed replacement keeps whatever was published: an older view with
                // module mounts removed is still safer than the platform view.
                slot.last_failure = Some(format!("{e:#}"));
                if slot.view.is_some() {
                    warn!(
                        "keeping the previous {} mount namespace: {e:#}",
                        describe(namespace_type)
                    );
                    Ok(())
                } else {
                    Err(e)
                }
            }
        }
    }

    /// Claims the one background retry slot for the current `Clean` generation.
    pub fn begin_retry(&self) -> Option<u64> {
        let mut slot = self.clean.lock().unwrap();
        if slot.retrying {
            return None;
        }
        slot.retrying = true;
        Some(slot.generation)
    }

    /// Returns whether a retry loop bound to `generation` still matches the active slot.
    pub fn retry_active(&self, generation: u64) -> bool {
        let slot = self.clean.lock().unwrap();
        slot.retrying && slot.generation == generation && !(slot.view.is_some() && !slot.stale)
    }

    /// Captures and publishes `Clean` only if `generation` is still current.
    pub fn save_clean_for_generation(&self, pid: i32, expected_generation: u64) -> Result<()> {
        self.capture_and_publish(pid, MountNamespace::Clean, Some(expected_generation))
    }

    /// Releases the background retry slot if it still belongs to `generation`.
    pub fn end_retry(&self, generation: u64) {
        let mut slot = self.clean.lock().unwrap();
        if slot.generation == generation {
            slot.retrying = false;
        }
    }
}

#[cfg(test)]
impl MountNamespaceManager {
    /// Publishes this process's own mount namespace, for tests that only need a slot to
    /// hold something without spawning a helper.
    fn publish_for_test(&self, namespace_type: MountNamespace) {
        let file = fs::File::open("/proc/self/ns/mnt").expect("this process has a mount ns");
        let fd: OwnedFd = file.into();
        let identity = NsIdentity::from_fd(fd.as_fd()).expect("the namespace fd must stat");
        let mut slot = self.slot(namespace_type).lock().unwrap();
        slot.view = Some(Arc::new(ReadyNamespace { fd, identity }));
        slot.stale = false;
    }
}

impl Default for MountNamespaceManager {
    fn default() -> Self {
        Self::new()
    }
}

fn prepare(pid: i32, namespace_type: MountNamespace) -> Result<ReadyNamespace> {
    // Fail before paying for a spawn when the source is already gone, so the common
    // "zygote child exited" case leaves no trace behind.
    let source = NsIdentity::from_path(&PathBuf::from(format!("/proc/{}/ns/mnt", pid)))
        .with_context(|| format!("the source process {} has no readable mount namespace", pid))?;

    // A clean view captured before vold mounts the primary user's storage has no
    // /storage at all, and the capture cuts propagation so it never gains one. Publishing
    // it would leave every app in a view where internal storage looks empty. Wait for the
    // platform view instead: the caller falls back to it, and the daemon retries.
    if namespace_type == MountNamespace::Clean && !source_has_user_storage(pid)? {
        bail!("the source view has no user storage mount yet");
    }

    let (report, fd) = run_helper_process(pid, namespace_type)?;
    let fd = fd.context("the helper reported success without a namespace descriptor")?;
    let identity = NsIdentity::from_fd(fd.as_fd())
        .context("the descriptor the helper sent is not a mount namespace")?;

    match namespace_type {
        MountNamespace::Root | MountNamespace::Clean => {
            if identity == source {
                bail!(
                    "the captured {} namespace is still the source namespace",
                    describe(namespace_type)
                );
            }
        }
    }
    if report.remaining != 0 {
        bail!(
            "the captured clean namespace still has {} module mount(s)",
            report.remaining
        );
    }
    Ok(ReadyNamespace { fd, identity })
}

/// Whether the source process's view already contains the mounted primary user storage.
fn source_has_user_storage(pid: i32) -> Result<bool> {
    let path = format!("/proc/{}/mountinfo", pid);
    let raw = fs::read(&path).with_context(|| format!("cannot read {}", path))?;
    if raw.is_empty() || !raw.ends_with(b"\n") {
        bail!("{} is empty or was read short", path);
    }
    let text = std::str::from_utf8(&raw).with_context(|| format!("{} is not UTF-8", path))?;
    Ok(text.lines().any(|line| {
        line.split(' ')
            .nth(4)
            .is_some_and(|mount_point| USER_STORAGE_ANCHORS.contains(&mount_point))
    }))
}

fn run_helper_process(
    pid: i32,
    namespace_type: MountNamespace,
) -> Result<(Report, Option<OwnedFd>)> {
    let (mut parent_sock, child_sock) =
        UnixStream::pair().context("cannot create the helper socket pair")?;
    // One deadline covers the reply and the exit, so a helper that answers late cannot
    // keep the accept path blocked past the bound this capture was given.
    let deadline = Instant::now() + HELPER_TIMEOUT;
    let child_fd = child_sock.as_raw_fd();
    let exe = std::env::current_exe().context("cannot resolve the daemon executable")?;
    let mut command = Command::new(&exe);
    command
        .arg(HELPER_COMMAND)
        .arg(pid.to_string())
        .arg(u8::from(namespace_type).to_string())
        .arg(child_fd.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // Clear close-on-exec inside pre_exec (after fork, before exec) so concurrent
    // Command::spawn() calls on other threads cannot inherit child_fd.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(child_fd, libc::F_SETFD, 0) == -1 {
                return Err(Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command
        .spawn()
        .with_context(|| format!("cannot spawn the helper at {}", exe.display()))?;
    drop(child_sock);

    // Bound the reply by what is left of the capture, so a slow spawn cannot push the
    // accept path past the deadline it was given.
    let remaining = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(1));
    parent_sock.set_read_timeout(Some(remaining))?;
    parent_sock.set_write_timeout(Some(HELPER_TIMEOUT))?;

    let reply = read_helper_reply(&mut parent_sock);
    // Reclaim the child on every path, including a timed-out or silent helper: nothing
    // may be left running once this call returns.
    if reply.is_err() {
        let _ = child.kill();
    }
    let status = wait_bounded(&mut child, deadline)?;
    let (report, fd) = reply?;
    if !status.success() {
        bail!(
            "the helper for the {} namespace exited with {} after reporting stage {}",
            describe(namespace_type),
            status,
            report.stage
        );
    }
    Ok((report, fd))
}

/// Waits for the helper to exit, then kills it if it outlives its own report.
///
/// A helper that answered and then stopped exiting would otherwise hold a descriptor and
/// a process slot for as long as the daemon runs.
fn wait_bounded(child: &mut Child, deadline: Instant) -> Result<std::process::ExitStatus> {
    let mut backoff = Duration::from_micros(100);
    let max_backoff = Duration::from_millis(10);
    loop {
        if let Some(status) = child.try_wait().context("cannot poll the helper process")? {
            return Ok(status);
        }
        let now = Instant::now();
        if now >= deadline {
            warn!("the helper outlived its report; killing it");
            let _ = child.kill();
            return child.wait().context("cannot reap the killed helper");
        }
        std::thread::sleep(backoff.min(deadline - now));
        backoff = (backoff * 4).min(max_backoff);
    }
}

/// Unmounts module mounts in `pid`'s own namespace, without unsharing it.
///
/// Returns `Ok` only when the helper proved that nothing remains, so a caller can keep
/// its "not cleaned" state instead of assuming the namespace is clean.
pub fn clean_namespace(pid: i32) -> Result<()> {
    if pid <= 1 {
        return Err(Error::from_raw_os_error(libc::EINVAL))
            .context("the target pid is not valid");
    }
    let (mut parent_sock, child_sock) =
        UnixStream::pair().context("cannot create the helper socket pair")?;
    let deadline = Instant::now() + HELPER_TIMEOUT;
    let child_fd = child_sock.as_raw_fd();

    let exe = std::env::current_exe().context("cannot resolve the daemon executable")?;
    let mut command = Command::new(&exe);
    command
        .arg(CLEAN_HELPER_COMMAND)
        .arg(pid.to_string())
        .arg(child_fd.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(child_fd, libc::F_SETFD, 0) == -1 {
                return Err(Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command
        .spawn()
        .with_context(|| format!("cannot spawn the helper at {}", exe.display()))?;
    drop(child_sock);

    let remaining = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(1));
    parent_sock.set_read_timeout(Some(remaining))?;
    parent_sock.set_write_timeout(Some(HELPER_TIMEOUT))?;

    let reply = read_report(&mut parent_sock);
    if reply.is_err() {
        let _ = child.kill();
    }
    let status = wait_bounded(&mut child, deadline)?;
    let report = reply?;
    if !status.success() {
        bail!(
            "the clean helper for pid {} exited with {} after reporting stage {}",
            pid,
            status,
            report.stage
        );
    }
    if report.remaining != 0 {
        bail!(
            "{} module mount(s) survived the in-place cleanup of pid {}",
            report.remaining,
            pid
        );
    }
    Ok(())
}

fn read_helper_reply(stream: &mut UnixStream) -> Result<(Report, Option<OwnedFd>)> {
    let report = read_report(stream)?;
    let fd = recv_fd(stream)?.context("the helper did not send its namespace descriptor")?;
    Ok((report, Some(fd)))
}

fn read_report(stream: &mut UnixStream) -> Result<Report> {
    let mut bytes = [0u8; REPORT_LEN];
    stream
        .read_exact(&mut bytes)
        .context("the helper sent no report")?;
    let report = Report::decode(&bytes);
    if report.status != 0 {
        bail!(
            "the helper stopped at stage {} (errno {}): {} mount(s) attempted, {} remaining",
            report.stage,
            report.errno,
            report.attempted,
            report.remaining
        );
    }
    Ok(report)
}

// --- Diagnostics -------------------------------------------------------------------------

/// Retires nothing and prints what a real capture produces, for device evidence.
///
/// Runs the same helper the daemon uses, then re-enters the captured view from a forked
/// child so this process keeps its own mounts. Intended for manual verification:
/// `zygiskd probe-namespace [--self-test|pid]`.
///
/// `--self-test` first moves this process into a private namespace and mounts a synthetic
/// module mount there, so the unmount pass is exercised on a device whose real module
/// mounts are absent. Nothing outside the private copy is touched.
pub fn probe(source_pid: Option<i32>, self_test: bool) -> Result<()> {
    root_impl::setup();
    // Keep the synthetic mount alive until the inspection is done. It deliberately uses
    // a sibling of the module directory: mounting over `/data/adb/modules` itself would
    // hide the daemon binary the helper has to re-exec.
    let _synthetic = if self_test {
        Some(plant_synthetic_module_mount()?)
    } else {
        None
    };
    let pid = source_pid.unwrap_or_else(|| std::process::id() as i32);
    let before = count_module_mounts()?;
    println!("source pid {pid}: this view has {before} module mount(s)");

    let manager = MountNamespaceManager::new();
    manager.save_mount_namespace(pid, MountNamespace::Clean)?;
    let fd = manager
        .get_namespace_fd(MountNamespace::Clean)
        .context("the clean namespace was not published")?;
    println!("clean namespace captured as fd {}", fd.as_raw_fd());

    match unsafe { libc::fork() } {
        -1 => Err(Error::last_os_error()).context("cannot fork the inspector"),
        0 => {
            let code = if unsafe { libc::setns(fd.as_raw_fd(), libc::CLONE_NEWNS) } != 0 {
                println!("inspector: setns failed: {}", Error::last_os_error());
                3
            } else {
                match count_module_mounts() {
                    Ok(0) => {
                        println!("clean view has 0 module mount(s)");
                        0
                    }
                    Ok(count) => {
                        println!("clean view still has {count} module mount(s)");
                        1
                    }
                    Err(e) => {
                        println!("clean view could not be read: {e:#}");
                        2
                    }
                }
            };
            let _ = std::io::stdout().flush();
            unsafe { libc::_exit(code) }
        }
        child => {
            let mut status = 0;
            if unsafe { libc::waitpid(child, &mut status, 0) } != child {
                bail!("cannot wait for the inspector: {}", Error::last_os_error());
            }
            let code = libc::WEXITSTATUS(status);
            if code != 0 {
                bail!("the captured clean view failed inspection (exit {code})");
            }
            Ok(())
        }
    }
}

fn count_module_mounts() -> Result<usize> {
    Ok(collect_unmount_targets()?.len())
}

/// A temporary mount used only by `probe --self-test`, removed when the probe exits.
struct SyntheticModuleMount {
    path: PathBuf,
}

impl Drop for SyntheticModuleMount {
    fn drop(&mut self) {
        if let Ok(path) = CString::new(self.path.to_string_lossy().as_bytes()) {
            unsafe {
                libc::umount2(path.as_ptr(), libc::MNT_DETACH);
            }
        }
        let _ = fs::remove_dir(&self.path);
    }
}

/// Builds a view that carries one mount the unmount pass must remove.
///
/// The path shares the `/data/adb/modules` prefix that the production predicate matches,
/// but is not inside it: the helper still has to be able to exec the daemon binary.
fn plant_synthetic_module_mount() -> Result<SyntheticModuleMount> {
    let path = PathBuf::from(format!("/data/adb/modules-probe-{}", std::process::id()));
    fs::create_dir(&path).with_context(|| {
        format!(
            "self-test: cannot create the synthetic mount point {}",
            path.display()
        )
    })?;
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        let error = Error::last_os_error();
        let _ = fs::remove_dir(&path);
        return Err(error).context("self-test: cannot create a private view");
    }
    let root = CString::new("/").expect("a slash is a valid C string");
    let flags = (libc::MS_REC | libc::MS_PRIVATE) as libc::c_ulong;
    if unsafe {
        libc::mount(
            std::ptr::null(),
            root.as_ptr(),
            std::ptr::null(),
            flags,
            std::ptr::null(),
        )
    } != 0
    {
        let error = Error::last_os_error();
        let _ = fs::remove_dir(&path);
        return Err(error).context("self-test: cannot cut propagation");
    }
    let target =
        CString::new(path.to_string_lossy().as_bytes()).context("self-test: bad target path")?;
    let fstype = CString::new("tmpfs").context("self-test: bad filesystem type")?;
    if unsafe {
        libc::mount(
            fstype.as_ptr(),
            target.as_ptr(),
            fstype.as_ptr(),
            0,
            std::ptr::null(),
        )
    } != 0
    {
        let error = Error::last_os_error();
        let _ = fs::remove_dir(&path);
        return Err(error).context("self-test: cannot plant the synthetic module mount");
    }
    Ok(SyntheticModuleMount { path })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_round_trips() {
        let report = Report {
            status: 1,
            stage: STAGE_RESIDUAL,
            errno: 17,
            attempted: 12,
            remaining: 2,
        };
        assert_eq!(Report::decode(&report.encode()), report);
    }

    #[test]
    fn helper_reports_are_bounded() {
        assert_eq!(Report::ok(7).encode().len(), REPORT_LEN);
    }

    #[test]
    fn a_missing_source_is_refused_without_touching_the_cache() {
        let manager = MountNamespaceManager::new();
        let pid = i32::MAX - 1;
        assert!(manager
            .save_mount_namespace(pid, MountNamespace::Clean)
            .is_err());
        assert!(manager.get_namespace_fd(MountNamespace::Clean).is_none());
        // A failed capture must not leave the slot "preparing", or every later request
        // would be refused for the rest of the boot.
        assert!(manager
            .save_mount_namespace(pid, MountNamespace::Clean)
            .is_err());
        assert!(manager.last_failure(MountNamespace::Clean).is_some());
    }

    #[test]
    fn an_invalid_pid_is_refused() {
        let manager = MountNamespaceManager::new();
        assert!(manager
            .save_mount_namespace(0, MountNamespace::Root)
            .is_err());
        assert!(manager
            .save_mount_namespace(-1, MountNamespace::Root)
            .is_err());
    }

    #[test]
    fn invalidation_retires_the_slot() {
        let manager = MountNamespaceManager::new();
        manager.invalidate(MountNamespace::Clean);
        assert!(manager.get_namespace_fd(MountNamespace::Clean).is_none());
        manager.invalidate(MountNamespace::Clean);
        assert!(manager.get_namespace_fd(MountNamespace::Root).is_none());
    }

    #[test]
    fn a_published_view_short_circuits_a_capture() {
        let manager = MountNamespaceManager::new();
        manager.publish_for_test(MountNamespace::Clean);
        // The pid is unusable, so a capture would fail. A fresh view must not start one.
        assert!(manager
            .save_mount_namespace(i32::MAX - 1, MountNamespace::Clean)
            .is_ok());
    }

    #[test]
    fn a_module_refresh_keeps_the_view_until_a_replacement_lands() {
        let manager = MountNamespaceManager::new();
        manager.publish_for_test(MountNamespace::Clean);

        manager.mark_stale(MountNamespace::Clean);

        // The stale view is still served: the platform view still carries module mounts.
        assert!(manager.get_namespace_fd(MountNamespace::Clean).is_some());
        // It is replaced rather than reused, and a failed replacement keeps it -- the
        // caller still reports success because a proven view is available.
        assert!(manager
            .save_mount_namespace(i32::MAX - 1, MountNamespace::Clean)
            .is_ok());
        assert!(manager.get_namespace_fd(MountNamespace::Clean).is_some());
        assert!(manager.last_failure(MountNamespace::Clean).is_some());
    }

    #[test]
    fn invalidation_after_a_refresh_drops_the_view() {
        let manager = MountNamespaceManager::new();
        manager.publish_for_test(MountNamespace::Clean);
        manager.mark_stale(MountNamespace::Clean);

        manager.invalidate(MountNamespace::Clean);

        assert!(manager.get_namespace_fd(MountNamespace::Clean).is_none());
    }

    #[test]
    fn retry_generation_resets_on_invalidate() {
        let manager = MountNamespaceManager::new();
        let gen1 = manager.begin_retry().expect("initial retry should succeed");
        assert!(manager.begin_retry().is_none());
        assert!(manager.retry_active(gen1));

        manager.invalidate(MountNamespace::Clean);
        assert!(!manager.retry_active(gen1));

        let gen2 = manager
            .begin_retry()
            .expect("invalidate must free retry for the new generation");
        assert_ne!(gen1, gen2);
        manager.end_retry(gen1);
        assert!(manager.retry_active(gen2));
        manager.end_retry(gen2);
    }
}
