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
use crate::ipc::{MAX_FDS_PER_MESSAGE, UnixStreamExt, is_socket_alive, send_fds};
use crate::mount::{MountNamespace, MountNamespaceManager};
use crate::mount_guard::{self, CleanupPolicy};
use crate::request_stats::{RequestStats, RequestStatsSnapshot};
use crate::snapshot::{ModuleIdentity, SourceStamp, matches_snapshot};
use crate::utils;
use crate::{constants, lp_select, root_impl};
use anyhow::{Context as AnyhowContext, Result, bail};
use log::{debug, error, info, trace, warn};
use std::collections::VecDeque;
use std::fs;
use std::io::{Error, ErrorKind, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::{
    os::unix::net::{UnixListener, UnixStream},
    path::Path,
    process::{Child, Command},
    sync::atomic::{AtomicU64, Ordering},
    sync::mpsc::{self, SyncSender},
    sync::{Arc, Condvar, Mutex, RwLock},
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

struct RequestQueueState {
    pending: VecDeque<Request>,
    waiting: usize,
    closed: bool,
}

struct RequestQueueInner {
    state: Mutex<RequestQueueState>,
    available: Condvar,
    capacity: usize,
}

#[derive(Debug)]
enum EnqueueError {
    Full,
    Disconnected,
}

impl std::fmt::Display for EnqueueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Full => f.write_str("queue full"),
            Self::Disconnected => f.write_str("queue disconnected"),
        }
    }
}

impl std::error::Error for EnqueueError {}

struct RequestQueue {
    inner: Arc<RequestQueueInner>,
}

impl RequestQueue {
    fn new(capacity: usize) -> Self {
        Self {
            inner: Arc::new(RequestQueueInner {
                state: Mutex::new(RequestQueueState {
                    pending: VecDeque::with_capacity(capacity),
                    waiting: 0,
                    closed: false,
                }),
                available: Condvar::new(),
                capacity,
            }),
        }
    }

    fn enqueue(&self, request: Request) -> std::result::Result<(), EnqueueError> {
        let should_notify = {
            let mut state = self.inner.state.lock().unwrap();
            if state.closed {
                return Err(EnqueueError::Disconnected);
            }
            if state.pending.len() >= self.inner.capacity {
                return Err(EnqueueError::Full);
            }
            state.pending.push_back(request);
            state.waiting > 0
        };
        if should_notify {
            self.inner.available.notify_one();
        }
        Ok(())
    }
}

impl Drop for RequestQueue {
    fn drop(&mut self) {
        let mut state = self.inner.state.lock().unwrap();
        state.closed = true;
        self.inner.available.notify_all();
    }
}

fn pop_request(inner: &RequestQueueInner) -> Option<Request> {
    let mut state = inner.state.lock().unwrap();
    loop {
        if let Some(request) = state.pending.pop_front() {
            return Some(request);
        }
        if state.closed {
            return None;
        }
        state.waiting += 1;
        state = inner.available.wait(state).unwrap();
        state.waiting -= 1;
    }
}

/// Represents a loaded Zygisk module.
struct Module {
    identity: ModuleIdentity,
    lib_fd: OwnedFd,
    /// A handle to the module's companion process socket, if it exists and is running.
    companion: Mutex<Option<UnixStream>>,
}

impl Module {
    fn name(&self) -> &str {
        self.identity.name()
    }
}

struct ModuleNames<'a>(&'a [Module]);

impl std::fmt::Debug for ModuleNames<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(Module::name))
            .finish()
    }
}

struct LibrarySnapshot {
    fd: OwnedFd,
    source_stamp: SourceStamp,
}

struct ModuleSnapshot {
    modules: Vec<Module>,
    batch_header: Vec<u8>,
}

impl ModuleSnapshot {
    fn new(modules: Vec<Module>) -> Self {
        // The batch protocol sends all names before the ancillary FD records.
        let name_bytes: usize = modules.iter().map(|module| module.name().len()).sum();
        let mut batch_header =
            Vec::with_capacity(size_of::<usize>() * (1 + modules.len()) + name_bytes);
        batch_header.extend_from_slice(&modules.len().to_ne_bytes());
        for module in &modules {
            let name = module.name().as_bytes();
            batch_header.extend_from_slice(&name.len().to_ne_bytes());
            batch_header.extend_from_slice(name);
        }
        Self {
            modules,
            batch_header,
        }
    }
}

/// The shared context for the daemon, containing all loaded modules and a mount namespace manager
struct AppContext {
    /// The live module snapshot, replaced when `RefreshModules` sees a changed module set.
    ///
    /// The daemon outlives module promotions and whole root sessions, so the set it serves
    /// has to be replaceable: an `Arc` per request keeps in-flight work on the set it
    /// started with, and retiring a snapshot drops its companions with it.
    modules: RwLock<Arc<ModuleSnapshot>>,
    mount_manager: Arc<MountNamespaceManager>,
    mount_guard_policy: CleanupPolicy,
    zygote_generation: AtomicU64,
    request_stats: RequestStats,
    status_changed: SyncSender<()>,
    controller_socket: String,
    /// Companions spawned and not yet waited for. A companion is a child of a daemon
    /// that never exits, so one that exits stays a zombie until `reap_companions` runs.
    pending_companions: Mutex<Vec<Child>>,
}

impl AppContext {
    /// Takes a reference to the current snapshot. Held only long enough to clone the
    /// `Arc`, so a refresh is never blocked by a slow reader.
    fn modules(&self) -> Arc<ModuleSnapshot> {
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

    /// Rescans for a refresh the daemon decides on by itself, such as a zygote restart.
    ///
    /// The new snapshot is built completely before anything is published, so a scan that
    /// fails leaves the daemon serving the previous set rather than an empty or partial
    /// one. Returns the number of modules now live.
    fn rescan_modules(&self, ignore_disable: bool) -> Result<usize> {
        let modules =
            load_modules(ignore_disable).context("Failed to rescan the module directory")?;
        let count = modules.len();

        // A refresh triggered by the service-stage rearm runs while a companion may be
        // starting for system_server. Replacing an identical snapshot would close that
        // companion's daemon socket underneath it, which is exactly what LSPosed sees as
        // "Failed to receive client FD". Keep the live snapshot when no module file moved.
        let current = self.modules();
        if matches_snapshot(&current.modules, &modules, |module| &module.identity) {
            self.reap_companions();
            info!(
                "Module snapshot unchanged: {count} module(s) {:?}",
                ModuleNames(&modules)
            );
            return Ok(count);
        }

        let modules = Arc::new(ModuleSnapshot::new(modules));
        *self.modules.write().unwrap() = Arc::clone(&modules);
        self.reap_companions();
        // The module set decides which mounts exist, so a view captured from the old set
        // no longer matches this one. It is kept and marked stale rather than dropped:
        // readers stay on an isolated view until a capture for the new set replaces it,
        // instead of falling back to the platform view that carries the module mounts.
        self.mount_manager.mark_stale(MountNamespace::Clean);
        // Only a new module list needs to wake the status reporter immediately.
        let _ = self.status_changed.try_send(());
        info!(
            "Module snapshot refreshed: {count} module(s) {:?}",
            ModuleNames(&modules.modules)
        );
        Ok(count)
    }
}

struct DaemonPaths {
    controller_socket: String,
    daemon_socket: String,
}

impl DaemonPaths {
    fn resolve(workdir: Option<&str>) -> Result<Self> {
        let workdir = match workdir {
            Some(path) => path.to_owned(),
            None => std::env::var("TMP_PATH").context("TMP_PATH environment variable not set")?,
        };
        if workdir.is_empty() {
            bail!("daemon work directory is empty");
        }
        Ok(Self {
            controller_socket: format!("{workdir}/init_monitor"),
            daemon_socket: format!("{workdir}/{}", lp_select!("cp32.sock", "cp64.sock")),
        })
    }
}

/// Actions on the accept thread share this state and run in acceptance order.
struct ControlState {
    ignore_disable: bool,
}

/// The main function for the zygiskd daemon.
pub fn main(tmp_path: Option<&str>) -> Result<()> {
    info!("daemon starting, NeoZygisk {}", ZKSU_VERSION);

    let paths = DaemonPaths::resolve(tmp_path)?;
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
    let request_stats = RequestStats::default();
    let (status_changed, changes) = mpsc::sync_channel(1);
    let mut report = StatusReport::new(root_impl::get(), &modules);
    report.send(&paths.controller_socket, request_stats.snapshot())?;
    let context = Arc::new(AppContext {
        modules: RwLock::new(Arc::new(ModuleSnapshot::new(modules))),
        mount_manager,
        mount_guard_policy,
        zygote_generation: AtomicU64::new(0),
        request_stats,
        status_changed,
        controller_socket: paths.controller_socket,
        pending_companions: Mutex::new(Vec::new()),
    });
    let listener = create_daemon_socket(&paths.daemon_socket)?;
    let mut control = ControlState {
        ignore_disable: false,
    };
    let requests = start_request_workers(&context)?;
    start_stats_reporter(&context, changes, report).context("failed to start status reporter")?;

    info!("Daemon listening on {}", paths.daemon_socket);

    // Main event loop: accept and handle incoming connections.
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(stream) => stream,
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::Interrupted | ErrorKind::ConnectionAborted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e).context("Failed to accept incoming connection"),
        };
        if let Err(e) = handle_connection(stream, &context, &requests, &mut control) {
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

fn start_request_workers(context: &Arc<AppContext>) -> Result<RequestQueue> {
    let queue = RequestQueue::new(REQUEST_QUEUE_SIZE);
    let worker_count = request_worker_count();
    for index in 0..worker_count {
        let inner = Arc::clone(&queue.inner);
        let context = Arc::clone(context);
        thread::Builder::new()
            .name(format!("zygiskd-ipc-{index}"))
            .spawn(move || {
                while let Some(request) = pop_request(&inner) {
                    context.request_stats.record_wait(request.enqueued_at.elapsed());
                    run_request(request, &context);
                }
            })?;
    }
    Ok(queue)
}

fn start_stats_reporter(
    context: &Arc<AppContext>,
    changes: mpsc::Receiver<()>,
    mut report: StatusReport,
) -> std::io::Result<()> {
    let mut published_modules = Arc::downgrade(&context.modules());
    let context = Arc::downgrade(context);
    thread::Builder::new()
        .name("zygiskd-stats".into())
        .spawn(move || {
            const SAMPLE_INTERVAL: Duration = Duration::from_secs(5);
            let mut failed_warned = false;
            loop {
                // Per-request counters are sampled on a timer. Module publication
                // has its own wakeup because the controller needs the new list promptly.
                if changes.recv_timeout(SAMPLE_INTERVAL)
                    == Err(mpsc::RecvTimeoutError::Disconnected)
                {
                    break;
                }

                let Some(context) = context.upgrade() else {
                    break;
                };
                context.reap_companions();
                let modules = context.modules();
                if !published_modules.ptr_eq(&Arc::downgrade(&modules)) {
                    report = StatusReport::new(root_impl::get(), &modules.modules);
                    published_modules = Arc::downgrade(&modules);
                }
                let current = context.request_stats.snapshot();
                let interval = match report.last {
                    None => Duration::ZERO,
                    Some(last) if current == last => continue,
                    Some(last) if current.urgent_since(last) => SAMPLE_INTERVAL,
                    Some(_) => Duration::from_secs(30),
                };
                if report.sent_at.elapsed() < interval {
                    continue;
                }
                match report.send(&context.controller_socket, current) {
                    Ok(()) => {
                        failed_warned = false;
                    }
                    Err(e) => {
                        if !failed_warned {
                            warn!("Failed to publish daemon status: {e:#}");
                            failed_warned = true;
                        }
                    }
                }
            }
        })?;
    Ok(())
}

fn handle_connection(
    mut stream: UnixStream,
    context: &Arc<AppContext>,
    requests: &RequestQueue,
    control: &mut ControlState,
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
    let header_start = Instant::now();
    let header = stream.read_u8();
    let now = Instant::now();
    context
        .request_stats
        .record_header(now.saturating_duration_since(header_start), header.is_err());
    let action = header?;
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
            let mut msg = [0u8; 12];
            msg[0..4].copy_from_slice(&constants::ZYGOTE_INJECTED.to_le_bytes());
            msg[4..8].copy_from_slice(&(size_of_val(&peer_pid) as u32).to_le_bytes());
            msg[8..12].copy_from_slice(&peer_pid.to_le_bytes());
            utils::unix_datagram_sendto(&context.controller_socket, &msg)?;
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
            for module in &context.modules().modules {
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
            if let Err(e) = context.rescan_modules(control.ignore_disable) {
                warn!("Serving the previous module snapshot: {:?}", e);
            }
        }
        DaemonSocketAction::RefreshModules => {
            control.ignore_disable = stream.read_u8()? != 0;
            // Synchronous: the rearm path waits for this before injecting anything.
            let ok = match context.rescan_modules(control.ignore_disable) {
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
            enqueue_request(
                requests,
                &context.request_stats,
                Request {
                    action,
                    stream,
                    enqueued_at: now,
                },
            )?;
        }
    }
    Ok(())
}

fn enqueue_request(queue: &RequestQueue, stats: &RequestStats, request: Request) -> Result<()> {
    let action = request.action;
    stats.reserve();
    match queue.enqueue(request) {
        Ok(()) => Ok(()),
        Err(EnqueueError::Full) => {
            stats.reject();
            bail!("IPC queue full for {action:?}")
        }
        Err(EnqueueError::Disconnected) => {
            stats.reject();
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
        DaemonSocketAction::ReadModules => {
            handle_read_modules(&mut stream, &context.modules().modules)
        }
        DaemonSocketAction::ReadModulesBatch => {
            handle_read_modules_batch(&mut stream, &context.modules())
        }
        DaemonSocketAction::UpdateMountNamespace => {
            handle_update_mount_namespace(&mut stream, &context.mount_manager, context.mount_guard_policy)
        }
        DaemonSocketAction::GetModuleDir => stream
            .read_usize()
            .and_then(|index| handle_get_module_dir(&stream, &context.modules().modules, index)),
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

struct StatusReport {
    kind: i32,
    message: Vec<u8>,
    prefix_end: usize,
    last: Option<RequestStatsSnapshot>,
    sent_at: Instant,
}

impl StatusReport {
    fn new(root: &root_impl::RootImpl, modules: &[Module]) -> Self {
        use std::fmt::Write;
        let (kind, prefix) = match root {
            root_impl::RootImpl::APatch
            | root_impl::RootImpl::KernelSU
            | root_impl::RootImpl::Magisk => {
                let mut prefix = format!("\tRoot: 😋 {root:?}\n");
                if !modules.is_empty() {
                    writeln!(prefix, "\tModules ({}):", modules.len()).unwrap();
                    for module in modules {
                        writeln!(prefix, "\t\t😋 {}", module.name()).unwrap();
                    }
                }
                (constants::DAEMON_SET_INFO, prefix)
            }
            _ => (
                constants::DAEMON_SET_ERROR_INFO,
                format!("\t\t❌ Invalid root implementation: {root:?}"),
            ),
        };
        let mut message = Vec::with_capacity(8 + prefix.len() + 192);
        message.extend_from_slice(&kind.to_le_bytes());
        message.extend_from_slice(&[0; 4]);
        message.extend_from_slice(prefix.as_bytes());
        Self {
            kind,
            prefix_end: message.len(),
            message,
            last: None,
            sent_at: Instant::now(),
        }
    }

    fn send(&mut self, controller_socket: &str, current: RequestStatsSnapshot) -> Result<()> {
        let msg = &mut self.message;
        msg.truncate(self.prefix_end);
        if self.kind == constants::DAEMON_SET_INFO {
            write!(msg, "{current}")?;
        }
        msg.push(0);
        let length = (msg.len() - 8) as u32;
        msg[4..8].copy_from_slice(&length.to_le_bytes());
        utils::unix_datagram_sendto(controller_socket, msg)
            .context("Failed to send startup info to controller")?;
        self.last = Some(current);
        self.sent_at = Instant::now();
        Ok(())
    }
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

    for entry in dir {
        let entry = entry.context("failed to read module directory entry")?;
        let so_path = entry.path().join(format!("zygisk/{arch}.so"));
        if !so_path.try_exists()? {
            continue;
        }
        if !ignore_disable && entry.path().join("disable").try_exists()? {
            continue;
        }
        let name = match entry.file_name().into_string() {
            Ok(name) => name,
            Err(name) => {
                warn!("Skipping module with invalid directory name: {name:?}");
                continue;
            }
        };

        info!("Loading module `{}`...", name);
        match create_library_fd(&so_path) {
            Ok(snapshot) => {
                modules.push(Module {
                    identity: ModuleIdentity::new(name, snapshot.source_stamp),
                    lib_fd: snapshot.fd,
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

/// Creates a sealed, read-only memfd containing one coherent version of the module library.
/// This is a security measure to prevent the library from being tampered with after loading.
fn create_library_fd(so_path: &Path) -> Result<LibrarySnapshot> {
    for _ in 0..2 {
        let file = fs::File::open(so_path)?;
        let before = SourceStamp::from(&file.metadata()?);
        let opts = memfd::MemfdOptions::default().allow_sealing(true);
        let memfd = opts.create("zygisk-module")?;

        copy_library(&file, &memfd, before.len())?;

        let after = SourceStamp::from(&file.metadata()?);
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
fn create_daemon_socket(path: &str) -> Result<UnixListener> {
    utils::set_socket_create_context("u:r:zygote:s0")?;
    utils::unix_listener_from_path(path)
}

/// Spawns a companion process for a module: this binary re-executed as
/// `companion <fd>`, holding one end of a socket pair.
fn spawn_companion(
    context: &AppContext,
    name: &str,
    lib_fd: std::os::fd::BorrowedFd<'_>,
) -> Result<Option<UnixStream>> {
    use std::os::unix::process::CommandExt;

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
        send_fds(&daemon_sock, &[lib_fd])?;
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

fn handle_update_mount_namespace(
    stream: &mut UnixStream,
    manager: &MountNamespaceManager,
    policy: CleanupPolicy,
) -> Result<()> {
    let namespace_type = MountNamespace::try_from(stream.read_u8()?)?;
    if namespace_type == MountNamespace::Clean && mount_guard::evaluate(policy).takeover {
        // The loader should have skipped this request. Answer "not available" rather than
        // preserving a stale clean view that no longer matches the module set.
        debug!("kernel mount guard owns cleanup; refusing to send a Clean namespace fd");
        stream.write_u8(0)?;
        return Ok(());
    }
    if let Some(fd) = manager.get_namespace_fd(namespace_type) {
        // Namespace is already cached, send the FD to the client.
        // SUCCESS: Send Status '1', then the FD.
        stream.write_u8(1)?;
        send_fds(stream, &[fd.as_fd()])?;
    } else {
        // FAILURE: Send Status '0'.
        // Do NOT send an FD or random u32 bytes, just stop here.
        // Say why: a capture that failed and a capture that never ran both leave the
        // caller on the platform path, and the two need different answers.
        let reason = manager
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

fn handle_read_modules(stream: &mut UnixStream, modules: &[Module]) -> Result<()> {
    stream.write_usize(modules.len())?;
    for module in modules {
        stream.write_string(module.name())?;
        send_fds(stream, &[module.lib_fd.as_fd()])?;
    }
    Ok(())
}

fn handle_read_modules_batch(stream: &mut UnixStream, snapshot: &ModuleSnapshot) -> Result<()> {
    stream.write_all(&snapshot.batch_header)?;
    for chunk in snapshot.modules.chunks(MAX_FDS_PER_MESSAGE) {
        let mut fds = [chunk[0].lib_fd.as_fd(); MAX_FDS_PER_MESSAGE];
        for (fd, module) in fds.iter_mut().zip(chunk) {
            *fd = module.lib_fd.as_fd();
        }
        send_fds(stream, &fds[..chunk.len()])?;
    }
    Ok(())
}

/// Resolves a client-supplied module index against a snapshot.
///
/// The index comes from a previous `ReadModules` reply, so a client holding one from a
/// retired snapshot can present an index this one no longer has.
fn module_at(modules: &[Module], index: usize) -> Result<&Module> {
    modules
        .get(index)
        .with_context(|| format!("Module index {} is out of range ({})", index, modules.len()))
}

fn handle_request_companion_socket(stream: &mut UnixStream, context: &AppContext) -> Result<()> {
    let index = stream.read_usize()?;
    let snapshot = context.modules();
    let module = match module_at(&snapshot.modules, index) {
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
        if !is_socket_alive(sock) {
            error!(
                "Companion for module `{}` appears to have crashed.",
                module.name()
            );
            companion.take();
        }
    }

    // If no companion exists, try to spawn one.
    if companion.is_none() {
        context.reap_companions();
        let spawn_gen = context.zygote_generation.load(Ordering::Acquire);
        match spawn_companion(context, module.name(), module.lib_fd.as_fd()) {
            Ok(Some(sock)) => {
                if context.zygote_generation.load(Ordering::Acquire) != spawn_gen {
                    info!(
                        "Dropping companion spawned across ZygoteRestart for `{}`.",
                        module.name()
                    );
                } else {
                    trace!("Spawned new companion for `{}`.", module.name());
                    *companion = Some(sock);
                }
            }
            Ok(None) => {
                warn!(
                    "Module `{}` does not have a companion entry point.",
                    module.name()
                );
            }
            Err(e) => {
                warn!("Failed to spawn companion for `{}`: {}", module.name(), e);
            }
        };
    }

    // Send the companion FD to the client if available.
    if let Some(sock) = companion.as_ref() {
        // The companion receives the accepted socket itself. Its next owner controls
        // the module protocol, including how long it can wait for application data.
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(None)?;
        if let Err(e) = send_fds(sock, &[stream.as_fd()]) {
            error!(
                "Failed to send companion socket FD for module `{}`: {}",
                module.name(),
                e
            );
            // Inform client of failure.
            stream.set_write_timeout(Some(REQUEST_IO_TIMEOUT))?;
            stream.write_u8(0)?;
        }
        // If successful, the companion itself will notify the client.
    } else {
        // Inform client that no companion is available.
        stream.write_u8(0)?;
    }
    Ok(())
}

fn handle_get_module_dir(stream: &UnixStream, modules: &[Module], index: usize) -> Result<()> {
    let module = module_at(modules, index)?;
    let dir_path = format!("{}/{}", constants::PATH_MODULES_DIR, module.name());
    let dir = fs::File::open(dir_path)?;
    send_fds(stream, &[dir.as_fd()])
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};
    use std::io::IoSliceMut;
    use std::mem::MaybeUninit;

    fn context(modules: Vec<Module>) -> AppContext {
        AppContext {
            modules: RwLock::new(Arc::new(ModuleSnapshot::new(modules))),
            mount_manager: Arc::new(MountNamespaceManager::new()),
            mount_guard_policy: CleanupPolicy::Auto,
            zygote_generation: AtomicU64::new(0),
            request_stats: RequestStats::default(),
            status_changed: mpsc::sync_channel(1).0,
            controller_socket: String::new(),
            pending_companions: Mutex::new(Vec::new()),
        }
    }

    #[test]
    fn stalled_namespace_request_leaves_another_worker_available() -> Result<()> {
        let context = Arc::new(context(Vec::new()));
        let requests = start_request_workers(&context)?;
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
    fn request_queue_enforces_capacity_and_closes_on_drop() -> Result<()> {
        let queue = RequestQueue::new(1);
        let inner = Arc::clone(&queue.inner);
        let (_c1, s1) = UnixStream::pair()?;
        let (_c2, s2) = UnixStream::pair()?;
        queue.enqueue(Request {
            action: DaemonSocketAction::ReadModulesBatch,
            stream: s1,
            enqueued_at: Instant::now(),
        })?;
        assert!(matches!(
            queue.enqueue(Request {
                action: DaemonSocketAction::ReadModulesBatch,
                stream: s2,
                enqueued_at: Instant::now(),
            }),
            Err(EnqueueError::Full)
        ));
        assert!(pop_request(&inner).is_some());
        drop(queue);
        assert!(pop_request(&inner).is_none());
        Ok(())
    }

    #[test]
    fn batch_retains_snapshot_order_and_splits_at_descriptor_limit() -> Result<()> {
        let modules = (0..=MAX_FDS_PER_MESSAGE)
            .map(|i| -> Result<Module> {
                let file = fs::File::open("/dev/null")?;
                Ok(Module {
                    identity: ModuleIdentity::new(
                        i.to_string(),
                        SourceStamp::from(&file.metadata()?),
                    ),
                    lib_fd: file.into(),
                    companion: Mutex::new(None),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let (mut client, mut server) = UnixStream::pair()?;
        client.set_read_timeout(Some(REQUEST_IO_TIMEOUT))?;
        let context = context(modules);
        let sender =
            thread::spawn(move || handle_read_modules_batch(&mut server, &context.modules()));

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
