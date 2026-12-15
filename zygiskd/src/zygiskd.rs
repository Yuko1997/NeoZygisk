// src/zygiskd.rs

//! The core logic for the Zygisk daemon (`zygiskd`).
//!
//! This module is responsible for:
//! - Initializing paths and communication channels.
//! - Loading Zygisk modules from the designated directory.
//! - Listening on a Unix domain socket for requests from the Zygisk injector.
//! - Handling requests such as providing module libraries, querying process flags,
//!   and managing companion processes.

use crate::constants::{DaemonCapabilities, DaemonSocketAction, ProcessFlags, ZKSU_VERSION};
use crate::mount::{MountNamespace, MountNamespaceManager};
use crate::mount_guard::{self, CleanupPolicy};
use crate::utils::{self, UnixStreamExt};
use crate::{constants, lp_select, root_impl};
use anyhow::{Context as AnyhowContext, Result, bail};
use log::{debug, error, info, trace, warn};
use passfd::FdPassingExt;
use rustix::io::Errno;
use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
use std::fs;
use std::io::{Error, IoSlice, Seek, SeekFrom};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::{
    os::unix::net::{UnixListener, UnixStream},
    path::Path,
    process::{Child, Command},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    sync::mpsc::{self, SyncSender, TrySendError},
    sync::{Arc, Mutex, OnceLock, RwLock},
    thread,
    time::{Duration, Instant},
};

const REQUEST_WORKERS_MIN: usize = 8;
const REQUEST_WORKERS_MAX: usize = 16;
const REQUEST_QUEUE_SIZE: usize = 128;
const REQUEST_IO_TIMEOUT: Duration = Duration::from_secs(2);
const COMPANION_INIT_TIMEOUT: Duration = Duration::from_secs(5);
/// Bits in the `CacheMountNamespace` reply, mirrored by the loader.
const CACHE_NAMESPACE_CLEAN: u8 = 1;
const CACHE_NAMESPACE_ROOT: u8 = 2;
const CACHE_NAMESPACE_CLEAN_BY_KERNEL: u8 = 4;

struct Request {
    action: DaemonSocketAction,
    stream: UnixStream,
    enqueued_at: Instant,
}

struct RequestQueue {
    sender: SyncSender<Request>,
}

#[derive(Clone)]
struct RequestStats {
    queued: Arc<AtomicU64>,
    dequeued: Arc<AtomicU64>,
    rejected: Arc<AtomicU64>,
    wait_ms_total: Arc<AtomicU64>,
    wait_ms_max: Arc<AtomicU64>,
}

impl RequestStats {
    fn new() -> Self {
        Self {
            queued: Arc::new(AtomicU64::new(0)),
            dequeued: Arc::new(AtomicU64::new(0)),
            rejected: Arc::new(AtomicU64::new(0)),
            wait_ms_total: Arc::new(AtomicU64::new(0)),
            wait_ms_max: Arc::new(AtomicU64::new(0)),
        }
    }

    fn snapshot(&self) -> (u64, u64, u64, u64, u64) {
        (
            self.queued.load(Ordering::Relaxed),
            self.dequeued.load(Ordering::Relaxed),
            self.rejected.load(Ordering::Relaxed),
            self.wait_ms_total.load(Ordering::Relaxed),
            self.wait_ms_max.load(Ordering::Relaxed),
        )
    }

    fn record_wait_ms(&self, wait_ms: u64) {
        self.wait_ms_total.fetch_add(wait_ms, Ordering::Relaxed);
        let mut current = self.wait_ms_max.load(Ordering::Relaxed);
        while wait_ms > current {
            match self.wait_ms_max.compare_exchange_weak(
                current,
                wait_ms,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
        self.dequeued.fetch_add(1, Ordering::Relaxed);
    }
}

impl RequestQueue {
    fn enqueue(&self, request: Request) -> Result<(), TrySendError<Request>> {
        self.sender.try_send(request)
    }
}

/// Represents a loaded Zygisk module.
struct Module {
    name: String,
    lib_fd: OwnedFd,
    /// Identity of the source library, so a rescan can tell "same module set" from
    /// "same files": replacing the snapshot drops every companion socket below it.
    source_stamp: SourceStamp,
    /// A handle to the module's companion process socket, if it exists and is running.
    companion: Mutex<Option<UnixStream>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct SourceStamp {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}

struct LibrarySnapshot {
    fd: OwnedFd,
    source_stamp: SourceStamp,
}

/// The shared context for the daemon, containing all loaded modules and a mount namespace manager
struct AppContext {
    /// The live module snapshot, replaced when `RefreshModules` sees a changed module set.
    ///
    /// The daemon outlives module promotions and whole root sessions, so the set it serves
    /// has to be replaceable: an `Arc` per request keeps in-flight work on the set it
    /// started with, and retiring a snapshot drops its companions with it.
    modules: RwLock<Arc<Vec<Module>>>,
    /// Whether a module's `disable` flag counts. Carried by the `RefreshModules` request
    /// that asked for it, and kept for the rescans the daemon does on its own.
    ignore_disable: AtomicBool,
    mount_manager: Arc<MountNamespaceManager>,
    mount_guard_policy: CleanupPolicy,
    zygote_generation: AtomicU64,
    request_stats: RequestStats,
    /// Companions spawned and not yet waited for. A companion is a child of a daemon
    /// that never exits, so one that exits stays a zombie until `reap_companions` runs.
    pending_companions: Mutex<Vec<Child>>,
}

impl AppContext {
    /// Takes a reference to the current snapshot. Held only long enough to clone the
    /// `Arc`, so a refresh is never blocked by a slow reader.
    fn modules(&self) -> Arc<Vec<Module>> {
        Arc::clone(&self.modules.read().unwrap())
    }

    fn reap_companions(&self) {
        self.pending_companions
            .lock()
            .unwrap()
            .retain_mut(|child| match child.try_wait() {
                Ok(None) => true,
                Ok(Some(status)) => {
                    if !status.success() {
                        warn!("Companion {} exited: {}", child.id(), status);
                    }
                    false
                }
                Err(e) => {
                    warn!("Cannot wait for companion {}: {}", child.id(), e);
                    false
                }
            });
    }

    /// Rescans the module directory on the terms the request carries, which hold for the
    /// rescans that follow until another request changes them.
    fn refresh_modules(&self, ignore_disable: bool) -> Result<usize> {
        self.ignore_disable.store(ignore_disable, Ordering::Relaxed);
        self.rescan_modules()
    }

    /// Rescans for a refresh the daemon decides on by itself, such as a zygote restart.
    ///
    /// The new snapshot is built completely before anything is published, so a scan that
    /// fails leaves the daemon serving the previous set rather than an empty or partial
    /// one. Returns the number of modules now live.
    fn rescan_modules(&self) -> Result<usize> {
        let ignore_disable = self.ignore_disable.load(Ordering::Relaxed);
        let modules =
            load_modules(ignore_disable).context("Failed to rescan the module directory")?;
        let count = modules.len();
        let names: Vec<_> = modules.iter().map(|m| m.name.clone()).collect();

        // A refresh triggered by the service-stage rearm runs while a companion may be
        // starting for system_server. Replacing an identical snapshot would close that
        // companion's daemon socket underneath it, which is exactly what LSPosed sees as
        // "Failed to receive client FD". Keep the live snapshot when no module file moved.
        let current = self.modules();
        let unchanged = current.len() == modules.len()
            && current.iter().all(|old| {
                modules
                    .iter()
                    .any(|new| new.name == old.name && new.source_stamp == old.source_stamp)
            });
        if unchanged {
            self.reap_companions();
            info!("Module snapshot unchanged: {} module(s) {:?}", count, names);
            return Ok(count);
        }

        // The status readout is written from what the daemon reports, so a refreshed set
        // has to be reported again or the module list the user sees keeps naming the one
        // the daemon served at startup.
        if let Err(e) = send_startup_info(&modules, &self.request_stats) {
            warn!("Failed to report the refreshed module list: {:?}", e);
        }
        // The previous snapshot is dropped once the last in-flight reader releases it,
        // which closes its library memfds and its companion sockets. A companion whose
        // socket is closed has no remaining caller, so it exits on its own.
        *self.modules.write().unwrap() = Arc::new(modules);
        self.reap_companions();
        // The module set decides which mounts exist, so a view captured from the old set
        // no longer matches this one. It is kept and marked stale rather than dropped:
        // readers stay on an isolated view until a capture for the new set replaces it,
        // instead of falling back to the platform view that carries the module mounts.
        self.mount_manager.mark_stale(MountNamespace::Clean);
        info!("Module snapshot refreshed: {} module(s) {:?}", count, names);
        Ok(count)
    }
}

// Global paths, initialized once at startup.
static TMP_PATH: OnceLock<String> = OnceLock::new();
static CONTROLLER_SOCKET: OnceLock<String> = OnceLock::new();
static DAEMON_SOCKET_PATH: OnceLock<String> = OnceLock::new();

/// The main function for the zygiskd daemon.
pub fn main(tmp_path: Option<&str>) -> Result<()> {
    info!("daemon starting, NeoZygisk {}", ZKSU_VERSION);

    initialize_globals(tmp_path)?;
    // Lenient at startup where a refresh is strict: the daemon serves the heartbeat, the
    // process flags and the mount namespaces too, and all of those are worth having even
    // when the module set could not be read. A later `RefreshModules` can still pick it up.
    let modules = load_modules(false).unwrap_or_else(|e| {
        warn!("Starting with no modules: {:?}", e);
        Vec::new()
    });
    let mount_manager = Arc::new(MountNamespaceManager::new());
    mount_guard::sync_app_profiles();
    let mount_guard_policy = CleanupPolicy::load();
    let mount_guard = mount_guard::evaluate(mount_guard_policy);
    info!("mount guard: {}", mount_guard.summary());
    let request_stats = RequestStats::new();
    send_startup_info(&modules, &request_stats)?;
    let context = Arc::new(AppContext {
        modules: RwLock::new(Arc::new(modules)),
        ignore_disable: AtomicBool::new(false),
        mount_manager,
        mount_guard_policy,
        zygote_generation: AtomicU64::new(0),
        request_stats: request_stats.clone(),
        pending_companions: Mutex::new(Vec::new()),
    });
    let listener = create_daemon_socket()?;
    let requests = start_request_workers(&context, &request_stats)?;
    start_stats_reporter(&context);

    info!("Daemon listening on {}", DAEMON_SOCKET_PATH.get().unwrap());

    // Main event loop: accept and handle incoming connections.
    for stream in listener.incoming() {
        let stream = stream.context("Failed to accept incoming connection")?;
        if let Err(e) = handle_connection(stream, &context, &requests) {
            warn!("Error handling connection: {}", e);
        }
    }

    Ok(())
}

fn request_worker_count() -> usize {
    std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(REQUEST_WORKERS_MIN)
        .clamp(REQUEST_WORKERS_MIN, REQUEST_WORKERS_MAX)
}

fn start_request_workers(
    context: &Arc<AppContext>,
    stats: &RequestStats,
) -> Result<RequestQueue> {
    let (sender, receiver) = mpsc::sync_channel::<Request>(REQUEST_QUEUE_SIZE);
    let receiver = Arc::new(Mutex::new(receiver));
    let worker_count = request_worker_count();
    for index in 0..worker_count {
        let receiver = Arc::clone(&receiver);
        let context = Arc::clone(context);
        let stats = stats.clone();
        thread::Builder::new()
            .name(format!("zygiskd-ipc-{index}"))
            .spawn(move || {
                loop {
                    let request = receiver.lock().unwrap().recv();
                    let Ok(request) = request else { break };
                    stats.record_wait_ms(request.enqueued_at.elapsed().as_millis() as u64);
                    run_request(request, &context);
                }
            })?;
    }
    Ok(RequestQueue {
        sender,
    })
}

fn start_stats_reporter(context: &Arc<AppContext>) {
    let context = Arc::clone(context);
    if let Err(e) = thread::Builder::new()
        .name("zygiskd-stats".to_owned())
        .spawn(move || {
            let mut last = context.request_stats.snapshot();
            let mut last_report = Instant::now();
            let mut failed_warned = false;
            loop {
                thread::sleep(Duration::from_secs(5));
                let current = context.request_stats.snapshot();
                if current == last {
                    continue;
                }
                let last_queue_len = last.0.saturating_sub(last.1);
                let queue_len = current.0.saturating_sub(current.1);
                let urgent = current.2 != last.2
                    || (queue_len >= 4) != (last_queue_len >= 4)
                    || current.4.saturating_sub(last.4) >= 50;
                if !urgent && last_report.elapsed() < Duration::from_secs(30) {
                    continue;
                }
                let modules = context.modules();
                match send_startup_info(&modules, &context.request_stats) {
                    Ok(()) => {
                        last = current;
                        last_report = Instant::now();
                        failed_warned = false;
                    }
                    Err(e) => {
                        if !failed_warned {
                            warn!("Failed to report worker stats: {e:#}");
                            failed_warned = true;
                        }
                    }
                }
            }
        })
    {
        warn!("Failed to spawn stats reporter thread: {e:#}");
    }
}

/// Handles a single incoming connection from Zygisk.
fn handle_connection(
    mut stream: UnixStream,
    context: &Arc<AppContext>,
    requests: &RequestQueue,
) -> Result<()> {
    // Only root and system may talk to the daemon: zygote (uid 0) throughout injection and
    // the pre-specialization window, a late-injected system_server (uid 1000), and the root
    // tracer. SO_PEERCRED is recorded by the kernel at connect() time and cannot be spoofed.
    //
    // This is the same boundary `sepolicy.rule` draws -- it grants the socket to the zygote
    // and system_server domains and to nothing else -- and the same one the Zygisk API
    // documents: `connectCompanion()` and `getModuleDir()` work from the pre[XXX]Specialize
    // callbacks and not afterwards, "due to SELinux and UID". A module calling either once
    // its process has dropped to the app uid is refused here as well, and sees the -1 the
    // API already defines for a connection that could not be made. Nothing legitimate is
    // lost: an app reaches its companion over an fd handed to it before the drop, which
    // never re-enters this accept path.
    const AID_ROOT: u32 = 0;
    const AID_SYSTEM: u32 = 1000;
    let peer_pid = match rustix::net::sockopt::socket_peercred(&stream) {
        Ok(cred) => {
            let uid = cred.uid.as_raw();
            if uid != AID_ROOT && uid != AID_SYSTEM {
                warn!(
                    "Rejecting daemon connection from untrusted peer: {:?}",
                    cred
                );
                return Ok(());
            }
            cred.pid.as_raw_nonzero().get()
        }
        Err(e) => {
            warn!(
                "Rejecting daemon connection: cannot read peer credentials: {}",
                e
            );
            return Ok(());
        }
    };

    stream.set_read_timeout(Some(REQUEST_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(REQUEST_IO_TIMEOUT))?;
    let action = stream.read_u8()?;
    let action = DaemonSocketAction::try_from(action)
        .with_context(|| format!("Invalid daemon action code: {}", action))?;
    trace!("New daemon action: {:?}", action);

    match action {
        // Keep control actions in accept order. Namespace caching must complete before
        // subsequent app requests, and refresh acknowledges the published snapshot.
        DaemonSocketAction::CacheMountNamespace => {
            handle_cache_mount_namespace(&mut stream, context)?;
        }
        DaemonSocketAction::CleanNamespace => {
            let pid = stream.read_u32()? as i32;
            let guard = mount_guard::evaluate(context.mount_guard_policy);
            if guard.takeover {
                let ok = mount_guard::clean_pid(pid);
                if ok {
                    info!(
                        "kernel mount guard cleaned the mount namespace of pid {} in place",
                        pid
                    );
                } else {
                    warn!(
                        "kernel mount guard could not clean pid {} in place; keeping setuid fallback",
                        pid
                    );
                }
                stream.write_u8(if ok { 1 } else { 0 })?;
                return Ok(());
            }
            // In-place, so the caller keeps its own namespace and every child it forks
            // afterwards inherits the cleaned view. Boot-only: the zygote asks when its
            // own credential cannot unmount a mount it owns.
            let result = crate::mount::clean_namespace(pid);
            match &result {
                Ok(()) => info!("cleaned the mount namespace of pid {}", pid),
                Err(e) => warn!("cannot clean the mount namespace of pid {}: {e:#}", pid),
            }
            stream.write_u8(if result.is_ok() { 1 } else { 0 })?;
        }
        DaemonSocketAction::PingHeartbeat => {
            // Name the process this answers for. The controller cannot work it out from the
            // outside: our library stays mapped in a zygote whether or not the heartbeat
            // ever reached a daemon, and only one of those two is hooked.
            let mut msg = Vec::<u8>::new();
            msg.extend_from_slice(&constants::ZYGOTE_INJECTED.to_le_bytes());
            msg.extend_from_slice(&(peer_pid.to_le_bytes().len() as u32).to_le_bytes());
            msg.extend_from_slice(&peer_pid.to_le_bytes());
            utils::unix_datagram_sendto(CONTROLLER_SOCKET.get().unwrap(), &msg)?;
        }
        DaemonSocketAction::ZygoteRestart => {
            info!("Zygote restarted, dropping companions and rescanning modules.");
            // The zygote that provided the source process instance is gone, so both cached
            // views belong to a retired generation. The replacement zygote recaptures them
            // when it forks system_server, before any app can ask for one.
            context.mount_manager.invalidate(MountNamespace::Clean);
            context.mount_manager.invalidate(MountNamespace::Root);
            context.zygote_generation.fetch_add(1, Ordering::AcqRel);
            // Drop any idle companions immediately without blocking the accept thread on
            // an in-flight spawn_companion(); in-flight spawns observe the bumped
            // generation and discard their socket on completion.
            for module in context.modules().iter() {
                if let Ok(mut companion) = module.companion.try_lock() {
                    companion.take();
                }
            }
            // This is the only refresh a zygote restart gets, so a module installed while
            // the system was up would otherwise wait for a full reboot. A bare stop and
            // start runs no boot script at all, and `ksud soft-reboot` -- which does replay
            // the boot stages -- stops zygote before it does, so the service stage finds no
            // live zygote and sends no rearm.
            //
            // It is also the only safe point to swap the set: a module handle is an index
            // into the list its process read at startup, and a zygote restart takes
            // system_server and every app holding one down with it.
            if let Err(e) = context.rescan_modules() {
                warn!("Serving the previous module snapshot: {:?}", e);
            }
        }
        DaemonSocketAction::RefreshModules => {
            let ignore_disable = stream.read_u8()? != 0;
            // Synchronous: the rearm path waits for this before injecting anything.
            let ok = match context.refresh_modules(ignore_disable) {
                Ok(_) => 1u8,
                Err(e) => {
                    warn!("Failed to refresh the module snapshot: {:?}", e);
                    0u8
                }
            };
            stream.write_u8(ok)?;
        }
        DaemonSocketAction::GetCapabilities => {
            let mut capabilities = DaemonCapabilities::BATCH_MODULES;
            if root_impl::supports_local_ksu_flags() && !mount_guard::is_setuid_policy_sync_enabled()
            {
                capabilities |= DaemonCapabilities::LOCAL_KSU_FLAGS;
            }
            let guard = mount_guard::evaluate(context.mount_guard_policy);
            if guard.active {
                capabilities |= DaemonCapabilities::KERNEL_MNT_GUARD;
            }
            if guard.takeover {
                capabilities |= DaemonCapabilities::KERNEL_MNT_GUARD_TAKEOVER;
            }
            stream.write_u32(capabilities.bits())?;
        }
        // Companion setup and Magisk shell commands can wait for another process. Keep
        // them separate from the pool serving module and mount descriptors.
        DaemonSocketAction::RequestCompanionSocket => {
            start_external_request(action, stream, context)?
        }
        DaemonSocketAction::RequestHideSocket => {
            crate::hide_ipc::register_hide_socket(stream, peer_pid)?;
        }
        DaemonSocketAction::GetProcessFlags if *root_impl::get() == root_impl::RootImpl::Magisk => {
            start_external_request(action, stream, context)?;
        }
        DaemonSocketAction::GetProcessFlags
        | DaemonSocketAction::ReadModules
        | DaemonSocketAction::ReadModulesBatch
        | DaemonSocketAction::UpdateMountNamespace
        | DaemonSocketAction::GetModuleDir => {
            enqueue_request(requests, &context.request_stats, Request {
                action,
                stream,
                enqueued_at: Instant::now(),
            })?;
        }
    }
    Ok(())
}

fn enqueue_request(queue: &RequestQueue, stats: &RequestStats, request: Request) -> Result<()> {
    let action = request.action;
    stats.queued.fetch_add(1, Ordering::Relaxed);
    match queue.enqueue(request) {
        Ok(()) => Ok(()),
        Err(TrySendError::Full(_)) => {
            stats.queued.fetch_sub(1, Ordering::Relaxed);
            stats.rejected.fetch_add(1, Ordering::Relaxed);
            bail!("IPC queue full for {action:?}")
        }
        Err(TrySendError::Disconnected(_)) => {
            stats.queued.fetch_sub(1, Ordering::Relaxed);
            stats.rejected.fetch_add(1, Ordering::Relaxed);
            bail!("IPC workers stopped for {action:?}")
        }
    }
}

fn start_external_request(
    action: DaemonSocketAction,
    stream: UnixStream,
    context: &Arc<AppContext>,
) -> Result<()> {
    let context = Arc::clone(context);
    thread::Builder::new().spawn(move || {
        run_request(
            Request {
                action,
                stream,
                enqueued_at: Instant::now(),
            },
            &context,
        )
    })?;
    Ok(())
}

fn run_request(
    Request {
        action,
        mut stream,
        enqueued_at: _,
    }: Request,
    context: &AppContext,
) {
    let result = match action {
        DaemonSocketAction::GetProcessFlags => handle_get_process_flags(&mut stream),
        DaemonSocketAction::CacheMountNamespace => {
            handle_cache_mount_namespace(&mut stream, context)
        }
        DaemonSocketAction::ReadModules => handle_read_modules(&mut stream, context),
        DaemonSocketAction::ReadModulesBatch => handle_read_modules_batch(&mut stream, context),
        DaemonSocketAction::UpdateMountNamespace => {
            handle_update_mount_namespace(&mut stream, context)
        }
        DaemonSocketAction::GetModuleDir => handle_get_module_dir(&mut stream, context),
        DaemonSocketAction::RequestCompanionSocket => {
            handle_request_companion_socket(&mut stream, context)
        }
        other => {
            warn!("Unexpected queued daemon action: {other:?}");
            Ok(())
        }
    };
    if let Err(e) = result {
        warn!("Error handling daemon action {action:?}: {e:#}");
    }
}

/// Initializes global path variables from the daemon work directory.
fn initialize_globals(tmp_path: Option<&str>) -> Result<()> {
    let tmp_path = match tmp_path {
        // The normal path: the loader passes the work directory via `--workdir`.
        Some(path) if !path.is_empty() => path.to_owned(),
        Some(_) => bail!("TMP_PATH daemon argument is empty"),
        // Escape hatch for manual invocation without `--workdir`.
        None => std::env::var("TMP_PATH").context("TMP_PATH environment variable not set")?,
    };
    TMP_PATH.set(tmp_path).unwrap();

    CONTROLLER_SOCKET
        .set(format!("{}/init_monitor", TMP_PATH.get().unwrap()))
        .unwrap();
    DAEMON_SOCKET_PATH
        .set(format!(
            "{}/{}",
            TMP_PATH.get().unwrap(),
            lp_select!("cp32.sock", "cp64.sock")
        ))
        .unwrap();
    Ok(())
}

/// Sends initial status information to the controller.
fn send_startup_info(modules: &[Module], request_stats: &RequestStats) -> Result<()> {
    let mut msg = Vec::<u8>::new();
    let (queued, dequeued, rejected, wait_ms_total, wait_ms_max) = request_stats.snapshot();
    let queue_len = queued.saturating_sub(dequeued);
    let worker_emoji = if rejected > 0 { "⚠️" } else { "😋" };
    let info = match root_impl::get() {
        root_impl::RootImpl::APatch
        | root_impl::RootImpl::KernelSU
        | root_impl::RootImpl::Magisk => {
            msg.extend_from_slice(&constants::DAEMON_SET_INFO.to_le_bytes());
            let module_names: Vec<_> = modules
                .iter()
                .map(|m| format!("😋 {}", m.name))
                .collect();
            // Indented one level, to stand as its own block in the status readout, with
            // module names one level deeper again under their count.
            if !module_names.is_empty() {
                format!(
                    "\tRoot: 😋 {:?}\n\tModules ({}):\n\t\t{}\n\tWorkers: {} queued={} dequeued={} queue_len={} rejected={} wait_ms={} wait_max_ms={}",
                    root_impl::get(),
                    modules.len(),
                    module_names.join("\n\t\t"),
                    worker_emoji,
                    queued,
                    dequeued,
                    queue_len,
                    rejected,
                    wait_ms_total,
                    wait_ms_max,
                )
            } else {
                format!(
                    "\tRoot: 😋 {:?}\n\tWorkers: {} queued={} dequeued={} queue_len={} rejected={} wait_ms={} wait_max_ms={}",
                    root_impl::get(),
                    worker_emoji,
                    queued,
                    dequeued,
                    queue_len,
                    rejected,
                    wait_ms_total,
                    wait_ms_max,
                )
            }
        }
        _ => {
            msg.extend_from_slice(&constants::DAEMON_SET_ERROR_INFO.to_le_bytes());
            format!("\t\t❌ Invalid root implementation: {:?}", root_impl::get())
        }
    };
    msg.extend_from_slice(&(info.len() as u32 + 1).to_le_bytes());
    msg.extend_from_slice(info.as_bytes());
    msg.push(0); // Null terminator
    utils::unix_datagram_sendto(CONTROLLER_SOCKET.get().unwrap(), &msg)
        .context("Failed to send startup info to controller")
}

/// Detects the device architecture.
fn get_arch() -> Result<&'static str> {
    let system_arch = utils::get_property("ro.product.cpu.abi")?;
    if system_arch.contains("arm") {
        Ok(lp_select!("armeabi-v7a", "arm64-v8a"))
    } else if system_arch.contains("x86") {
        Ok(lp_select!("x86", "x86_64"))
    } else {
        bail!("Unsupported system architecture: {}", system_arch)
    }
}

/// Scans the module directory, loads valid modules, and creates memfds for their libraries.
fn load_modules(ignore_disable: bool) -> Result<Vec<Module>> {
    let arch = get_arch()?;
    debug!("Daemon architecture: {arch}");

    if ignore_disable {
        info!("Loading modules that are marked disabled, as requested");
    }

    let mut modules = Vec::new();
    let dir = match fs::read_dir(constants::PATH_MODULES_DIR) {
        Ok(dir) => dir,
        // No module directory at all means no modules, which is the normal state on a
        // build with no root framework. Anything else is a failure to read a directory
        // that does exist, and must be reported rather than passed off as an empty set:
        // `refresh_modules` would otherwise retire every live module and call it success.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            warn!("No module directory at {}", constants::PATH_MODULES_DIR);
            return Ok(modules);
        }
        Err(e) => {
            return Err(e)
                .with_context(|| format!("Failed to read {}", constants::PATH_MODULES_DIR));
        }
    };

    for entry in dir.flatten() {
        let name = entry.file_name().into_string().unwrap_or_default();
        let so_path = entry.path().join(format!("zygisk/{arch}.so"));
        if !so_path.exists() {
            continue;
        }
        if !ignore_disable && entry.path().join("disable").exists() {
            continue;
        }

        info!("Loading module `{}`...", name);
        match create_library_fd(&so_path) {
            Ok(snapshot) => {
                modules.push(Module {
                    name,
                    lib_fd: snapshot.fd,
                    source_stamp: snapshot.source_stamp,
                    companion: Mutex::new(None),
                });
            }
            Err(e) => {
                warn!("Failed to create memfd for `{}`: {}", name, e);
            }
        };
    }

    Ok(modules)
}

fn source_stamp(metadata: &fs::Metadata) -> SourceStamp {
    SourceStamp {
        dev: metadata.dev(),
        ino: metadata.ino(),
        len: metadata.len(),
        mtime: metadata.mtime(),
        mtime_nsec: metadata.mtime_nsec(),
        ctime: metadata.ctime(),
        ctime_nsec: metadata.ctime_nsec(),
    }
}

/// Creates a sealed, read-only memfd containing one coherent version of the module library.
/// This is a security measure to prevent the library from being tampered with after loading.
fn create_library_fd(so_path: &Path) -> Result<LibrarySnapshot> {
    for _ in 0..2 {
        let file = fs::File::open(so_path)?;
        let before = source_stamp(&file.metadata()?);
        let opts = memfd::MemfdOptions::default().allow_sealing(true);
        let memfd = opts.create("zygisk-module")?;

        copy_library(&file, &memfd, before.len)?;

        let after = source_stamp(&file.metadata()?);
        if before != after {
            warn!(
                "Module library changed while it was copied: {}",
                so_path.display()
            );
            continue;
        }

        // Apply seals to make the memfd immutable.
        let mut seals = memfd::SealsHashSet::new();
        seals.insert(memfd::FileSeal::SealShrink);
        seals.insert(memfd::FileSeal::SealGrow);
        seals.insert(memfd::FileSeal::SealWrite);
        seals.insert(memfd::FileSeal::SealSeal);

        if let Err(e) = memfd.add_seals(&seals) {
            // Ignore errors for the sake of compatibility
            warn!("Failed to add seals : {}", e);
        }

        return Ok(LibrarySnapshot {
            fd: OwnedFd::from(memfd.into_file()),
            source_stamp: after,
        });
    }
    bail!(
        "module library kept changing while it was copied: {}",
        so_path.display()
    )
}

/// Copies the library into its memfd. `sendfile` keeps the data in the kernel and avoids
/// the userspace bounce buffer that made a multi-megabyte LSPosed library dominate the
/// daemon's scan. A source filesystem that refuses `sendfile` falls back to a plain copy
/// rather than failing the module load.
fn copy_library(file: &fs::File, memfd: &memfd::Memfd, len: u64) -> Result<()> {
    let mut out = memfd.as_file();
    let mut offset: libc::off_t = 0;
    let mut remaining = len;

    while remaining > 0 {
        let n = unsafe {
            libc::sendfile(
                out.as_raw_fd(),
                file.as_raw_fd(),
                &mut offset,
                usize::try_from(remaining).unwrap_or(usize::MAX),
            )
        };
        if n > 0 {
            remaining -= n as u64;
        } else if n == 0 {
            break;
        } else {
            let err = Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            warn!("sendfile failed for the module library: {}", err);
            break;
        }
    }

    if remaining == 0 {
        return Ok(());
    }

    // Restart from an empty memfd: a partial sendfile would otherwise leave a prefix of
    // the library in place and the fallback would append a second copy behind it.
    out.set_len(0)?;
    out.seek(SeekFrom::Start(0))?;
    let mut reader = file;
    std::io::copy(&mut reader, &mut out)?;
    Ok(())
}

/// Creates and binds the main daemon Unix socket.
fn create_daemon_socket() -> Result<UnixListener> {
    utils::set_socket_create_context("u:r:zygote:s0")?;
    let listener = utils::unix_listener_from_path(DAEMON_SOCKET_PATH.get().unwrap())?;
    Ok(listener)
}

/// Spawns a companion process for a module: this binary re-executed as
/// `companion <fd>`, holding one end of a socket pair.
fn spawn_companion(context: &AppContext, name: &str, lib_fd: RawFd) -> Result<Option<UnixStream>> {
    let (mut daemon_sock, companion_sock) = UnixStream::pair()?;

    let self_exe = std::env::current_exe().context("Cannot resolve current daemon executable")?;
    let nice_name = self_exe
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("zygiskd");

    let companion_fd = companion_sock.as_raw_fd();
    let mut command = Command::new(&self_exe);
    command
        .arg0(format!("{}-{}", nice_name, name))
        .arg("companion")
        .arg(companion_fd.to_string());
    // The socket is the one fd that has to survive exec, and clearing the flag is all a
    // child forked from a multi-threaded process should do before it is replaced.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(companion_fd, libc::F_SETFD, 0) == -1 {
                return Err(Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = command.spawn().context("Failed to spawn companion")?;
    // The companion owns its copy now. Keeping ours would deny the read below the EOF it
    // needs when a companion dies before answering.
    drop(companion_sock);

    daemon_sock.set_read_timeout(Some(COMPANION_INIT_TIMEOUT))?;
    daemon_sock.set_write_timeout(Some(COMPANION_INIT_TIMEOUT))?;

    let init_reply = (|| -> Result<u8> {
        daemon_sock.write_string(name)?;
        daemon_sock.send_fd(lib_fd)?;
        daemon_sock.read_u8()
    })();

    let reply = match init_reply {
        Ok(byte) => byte,
        Err(e) => {
            let _ = child.kill();
            context.pending_companions.lock().unwrap().push(child);
            return Err(e);
        }
    };
    context.pending_companions.lock().unwrap().push(child);
    daemon_sock.set_read_timeout(None)?;
    daemon_sock.set_write_timeout(None)?;

    // Wait for the companion's response to know if it loaded the module successfully.
    match reply {
        0 => Ok(None),              // Module has no companion entry point or failed to load.
        1 => Ok(Some(daemon_sock)), // Companion is ready.
        _ => bail!("Invalid response from companion setup"),
    }
}

// --- Action Handlers ---

fn handle_cache_mount_namespace(stream: &mut UnixStream, context: &AppContext) -> Result<()> {
    let pid = stream.read_u32()? as i32;
    let guard = mount_guard::evaluate(context.mount_guard_policy);
    let clean_by_kernel = guard.takeover;
    // Report each namespace separately, and never publish a capture that was not
    // proven: a caller that only received one of the two must not conclude that
    // the clean view exists.
    //
    // When the kernel guard owns cleanup, do not spend a helper process building
    // a clean view that the loader will never request.
    let clean = if clean_by_kernel {
        None
    } else {
        Some(
            context
                .mount_manager
                .save_mount_namespace(pid, MountNamespace::Clean),
        )
    };
    let root = context
        .mount_manager
        .save_mount_namespace(pid, MountNamespace::Root);
    if let Some(Err(e)) = &clean {
        warn!("Clean mount namespace is unavailable: {e:#}");
    }
    if let Err(e) = &root {
        warn!("Root mount namespace is unavailable: {e:#}");
    }
    // The first capture of a boot runs before vold mounts the primary user's
    // storage; publishing that view would hide internal storage from every app.
    // Keep the platform view for now and publish a clean one once it settles.
    if !clean_by_kernel && clean.as_ref().is_some_and(|value| value.is_err()) {
        if let Some(generation) = context.mount_manager.begin_retry() {
            let manager = Arc::clone(&context.mount_manager);
            let spawned = thread::Builder::new()
                .name("mount-retry".to_owned())
                .spawn(move || {
                    for _ in 0..120 {
                        std::thread::sleep(Duration::from_millis(500));
                        if !manager.retry_active(generation) {
                            break;
                        }
                        if manager
                            .save_clean_for_generation(pid, generation)
                            .is_ok()
                        {
                            info!(
                                "clean mount namespace published after the platform view settled"
                            );
                            break;
                        }
                    }
                    manager.end_retry(generation);
                });
            if let Err(e) = spawned {
                context.mount_manager.end_retry(generation);
                warn!("cannot start the mount namespace retry: {}", e);
            }
        }
    }
    let mut status = 0u8;
    if clean_by_kernel {
        status |= CACHE_NAMESPACE_CLEAN_BY_KERNEL;
    } else if clean.as_ref().is_some_and(|value| value.is_ok()) {
        status |= CACHE_NAMESPACE_CLEAN;
    }
    if root.is_ok() {
        status |= CACHE_NAMESPACE_ROOT;
    }
    stream.write_u8(status)?;
    Ok(())
}

fn handle_get_process_flags(stream: &mut UnixStream) -> Result<()> {
    let uid = stream.read_u32()? as i32;
    let flags = compute_process_flags(uid);
    let exempt = flags.contains(ProcessFlags::PROCESS_IS_MANAGER)
        || flags.contains(ProcessFlags::PROCESS_GRANTED_ROOT)
        || !flags.contains(ProcessFlags::PROCESS_ON_DENYLIST);
    mount_guard::sync_uid_policy(uid, exempt);
    trace!("Flags for UID {}: {:?}", uid, flags);
    stream.write_u32(flags.bits())?;
    Ok(())
}

fn compute_process_flags(uid: i32) -> ProcessFlags {
    let mut flags = ProcessFlags::empty();

    if root_impl::uid_is_manager(uid) {
        flags |= ProcessFlags::PROCESS_IS_MANAGER;
    } else {
        let (granted, should_umount) = root_impl::uid_access(uid);
        if granted {
            flags |= ProcessFlags::PROCESS_GRANTED_ROOT;
        }
        // KernelSU resolves UID_SHOULD_UMOUNT through AppProfile, including
        // non_root_profile.umount_modules and allow_su. Keep this query rather
        // than reconstructing a global denylist from package state.
        if should_umount {
            flags |= ProcessFlags::PROCESS_ON_DENYLIST;
        }
    }

    match root_impl::get() {
        root_impl::RootImpl::APatch => flags |= ProcessFlags::PROCESS_ROOT_IS_APATCH,
        root_impl::RootImpl::KernelSU => flags |= ProcessFlags::PROCESS_ROOT_IS_KSU,
        root_impl::RootImpl::Magisk => flags |= ProcessFlags::PROCESS_ROOT_IS_MAGISK,
        _ => (), // No flag for None, TooOld, or Multiple
    }
    flags
}

fn handle_update_mount_namespace(stream: &mut UnixStream, context: &AppContext) -> Result<()> {
    let namespace_type = MountNamespace::try_from(stream.read_u8()?)?;
    if namespace_type == MountNamespace::Clean
        && mount_guard::evaluate(context.mount_guard_policy).takeover
    {
        // The loader should have skipped this request. Answer "not available" rather than
        // preserving a stale clean view that no longer matches the module set.
        debug!("kernel mount guard owns cleanup; refusing to send a Clean namespace fd");
        stream.write_u8(0)?;
        return Ok(());
    }
    if let Some(fd) = context.mount_manager.get_namespace_fd(namespace_type) {
        // Namespace is already cached, send the FD to the client.
        // SUCCESS: Send Status '1', then the FD.
        stream.write_u8(1)?;
        stream.send_fd(fd.as_raw_fd())?;
    } else {
        // FAILURE: Send Status '0'.
        // Do NOT send an FD or random u32 bytes, just stop here.
        // Say why: a capture that failed and a capture that never ran both leave the
        // caller on the platform path, and the two need different answers.
        let reason = context
            .mount_manager
            .last_failure(namespace_type)
            .unwrap_or_else(|| "no capture has completed yet".to_owned());
        warn!(
            "Namespace {:?} is not available: {}",
            namespace_type, reason
        );
        stream.write_u8(0)?;
    }
    Ok(())
}

fn handle_read_modules(stream: &mut UnixStream, context: &AppContext) -> Result<()> {
    let modules = module_snapshot(context);
    stream.write_usize(modules.len())?;
    for module in modules.iter() {
        stream.write_string(&module.name)?;
        stream.send_fd(module.lib_fd.as_raw_fd())?;
    }
    Ok(())
}

/// One snapshot for the whole reply, so the count written first always matches the number
/// of entries that follow even if a refresh lands mid-reply. Every injected process comes
/// through here, which is also what keeps a dead companion from staying a zombie.
fn module_snapshot(context: &AppContext) -> Arc<Vec<Module>> {
    context.reap_companions();
    context.modules()
}

fn handle_read_modules_batch(stream: &mut UnixStream, context: &AppContext) -> Result<()> {
    let modules = module_snapshot(context);
    stream.write_usize(modules.len())?;
    for module in modules.iter() {
        stream.write_string(&module.name)?;
    }
    for chunk in modules.chunks(MAX_FDS_PER_MESSAGE) {
        let mut fds = [chunk[0].lib_fd.as_fd(); MAX_FDS_PER_MESSAGE];
        for (fd, module) in fds.iter_mut().zip(chunk) {
            *fd = module.lib_fd.as_fd();
        }
        send_fd_message(stream, &fds[..chunk.len()])?;
    }
    Ok(())
}

/// Kernel `SCM_MAX_FD` is 253; stay well below it so one module list never has to be
/// rejected because it grew. The loader drains one message per chunk in the same order.
const MAX_FDS_PER_MESSAGE: usize = 64;

fn send_fd_message(stream: &UnixStream, fds: &[BorrowedFd<'_>]) -> Result<()> {
    // The loader consumes one four-byte payload with each ancillary record.
    let payload = [0; size_of::<u32>()];
    let iov = [IoSlice::new(&payload)];
    let mut storage = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS_PER_MESSAGE))];
    let mut control = SendAncillaryBuffer::new(&mut storage);
    if !control.push(SendAncillaryMessage::ScmRights(fds)) {
        bail!("Module descriptor message exceeds control buffer");
    }
    loop {
        match sendmsg(stream, &iov, &mut control, SendFlags::NOSIGNAL) {
            Ok(count) if count == payload.len() => return Ok(()),
            Ok(count) => bail!("Short module descriptor message ({count} bytes)"),
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e).context("Failed to send module library descriptors"),
        }
    }
}

/// Resolves a client-supplied module index against a snapshot.
///
/// The index comes from a previous `ReadModules` reply, so a client holding one from a
/// retired snapshot can present an index this one no longer has.
fn module_at(modules: &Arc<Vec<Module>>, index: usize) -> Result<&Module> {
    modules
        .get(index)
        .with_context(|| format!("Module index {} is out of range ({})", index, modules.len()))
}

fn handle_request_companion_socket(stream: &mut UnixStream, context: &AppContext) -> Result<()> {
    let index = stream.read_usize()?;
    let modules = context.modules();
    let module = match module_at(&modules, index) {
        Ok(module) => module,
        Err(e) => {
            warn!("{}", e);
            // Tell the client no companion is available rather than dropping the
            // connection, which is what it already handles.
            stream.write_u8(0)?;
            return Ok(());
        }
    };
    let mut companion = module.companion.lock().unwrap();

    // Check if the existing companion socket is still alive.
    if let Some(sock) = companion.as_ref() {
        if !utils::is_socket_alive(sock) {
            error!(
                "Companion for module `{}` appears to have crashed.",
                module.name
            );
            companion.take();
        }
    }

    // If no companion exists, try to spawn one.
    if companion.is_none() {
        let spawn_gen = context.zygote_generation.load(Ordering::Acquire);
        match spawn_companion(context, &module.name, module.lib_fd.as_raw_fd()) {
            Ok(Some(sock)) => {
                if context.zygote_generation.load(Ordering::Acquire) != spawn_gen {
                    info!(
                        "Dropping companion spawned across ZygoteRestart for `{}`.",
                        module.name
                    );
                } else {
                    trace!("Spawned new companion for `{}`.", module.name);
                    *companion = Some(sock);
                }
            }
            Ok(None) => {
                warn!(
                    "Module `{}` does not have a companion entry point.",
                    module.name
                );
            }
            Err(e) => {
                warn!("Failed to spawn companion for `{}`: {}", module.name, e);
            }
        };
    }

    // Send the companion FD to the client if available.
    if let Some(sock) = companion.as_ref() {
        // The companion receives the accepted socket itself. Its next owner controls
        // the module protocol, including how long it can wait for application data.
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(None)?;
        if let Err(e) = sock.send_fd(stream.as_raw_fd()) {
            error!(
                "Failed to send companion socket FD for module `{}`: {}",
                module.name, e
            );
            // Inform client of failure.
            stream.write_u8(0)?;
        }
        // If successful, the companion itself will notify the client.
    } else {
        // Inform client that no companion is available.
        stream.write_u8(0)?;
    }
    Ok(())
}

fn handle_get_module_dir(stream: &mut UnixStream, context: &AppContext) -> Result<()> {
    let index = stream.read_usize()?;
    let modules = context.modules();
    let module = module_at(&modules, index)?;
    let dir_path = format!("{}/{}", constants::PATH_MODULES_DIR, module.name);
    let dir = fs::File::open(dir_path)?;
    stream.send_fd(dir.as_raw_fd())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};
    use std::io::IoSliceMut;

    fn context(modules: Vec<Module>) -> AppContext {
        AppContext {
            modules: RwLock::new(Arc::new(modules)),
            ignore_disable: AtomicBool::new(false),
            mount_manager: Arc::new(MountNamespaceManager::new()),
            mount_guard_policy: CleanupPolicy::Auto,
            zygote_generation: AtomicU64::new(0),
            request_stats: RequestStats::new(),
            pending_companions: Mutex::new(Vec::new()),
        }
    }

    #[test]
    fn stalled_namespace_request_leaves_another_worker_available() -> Result<()> {
        let context = Arc::new(context(Vec::new()));
        let requests = start_request_workers(&context, &context.request_stats)?;
        let (_idle_client, stream) = UnixStream::pair()?;
        stream.set_read_timeout(Some(REQUEST_IO_TIMEOUT))?;
        requests.enqueue(Request {
            action: DaemonSocketAction::UpdateMountNamespace,
            stream,
            enqueued_at: Instant::now(),
        })?;

        let (mut client, stream) = UnixStream::pair()?;
        client.set_read_timeout(Some(Duration::from_millis(500)))?;
        requests.enqueue(Request {
            action: DaemonSocketAction::ReadModulesBatch,
            stream,
            enqueued_at: Instant::now(),
        })?;
        assert_eq!(client.read_usize()?, 0);
        Ok(())
    }

    #[test]
    fn batch_retains_snapshot_order_and_splits_at_descriptor_limit() -> Result<()> {
        let modules = (0..=MAX_FDS_PER_MESSAGE)
            .map(|i| -> Result<Module> {
                let file = fs::File::open("/dev/null")?;
                Ok(Module {
                    name: i.to_string(),
                    source_stamp: source_stamp(&file.metadata()?),
                    lib_fd: file.into(),
                    companion: Mutex::new(None),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let (mut client, mut server) = UnixStream::pair()?;
        client.set_read_timeout(Some(REQUEST_IO_TIMEOUT))?;
        let context = context(modules);
        let sender = thread::spawn(move || handle_read_modules_batch(&mut server, &context));

        assert_eq!(client.read_usize()?, MAX_FDS_PER_MESSAGE + 1);
        for i in 0..=MAX_FDS_PER_MESSAGE {
            assert_eq!(client.read_string()?, i.to_string());
        }
        for expected in [MAX_FDS_PER_MESSAGE, 1] {
            let mut data = [0; size_of::<u32>()];
            let mut iov = [IoSliceMut::new(&mut data)];
            let mut storage =
                [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS_PER_MESSAGE))];
            let mut control = RecvAncillaryBuffer::new(&mut storage);
            let reply = recvmsg(&client, &mut iov, &mut control, RecvFlags::WAITALL)?;
            assert_eq!(reply.bytes, data.len());
            let mut messages = control.drain();
            match messages.next() {
                Some(RecvAncillaryMessage::ScmRights(fds)) => assert_eq!(fds.count(), expected),
                _ => panic!("missing SCM_RIGHTS"),
            }
            assert!(messages.next().is_none());
        }
        sender.join().expect("batch sender panicked")?;
        Ok(())
    }
}
