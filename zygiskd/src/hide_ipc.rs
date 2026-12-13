// src/hide_ipc.rs

//! Root-side IPC bridge between Zygisk modules and the NeoZygisk kernel
//! hiding interfaces (`/proc/soc_info/mem_info`, `/proc/soc_info/chip_id`,
//! and `/proc/soc_info/io_stat`).
//!
//! A module requests a hide socket during `preAppSpecialize` (while still in
//! the zygote SELinux domain). The daemon binds the socket to the caller's
//! `SO_PEERCRED` PID and multiplexes all active hide sockets on a single
//! non-blocking `poll(2)` reactor thread with no idle timeout, so callers
//! can retain `hide_fd` across specialization without spawning per-process
//! daemon threads.

use crate::utils::UnixStreamExt;
use anyhow::{Context, Result};
use log::{debug, warn};
use std::fs::OpenOptions;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::thread;

const VMA_HIDE_PROC: &str = "/proc/soc_info/mem_info";
const PATH_HIDE_PROC: &str = "/proc/soc_info/chip_id";
const FD_HIDE_PROC: &str = "/proc/soc_info/io_stat";

const OP_HIDE_VMA_ANON: u8 = 1;
const OP_HIDE_VMA_REMOVE: u8 = 2;
const OP_UNHIDE_VMA: u8 = 3;
const OP_CLEAR_VMA: u8 = 4;
const OP_HIDE_PATH: u8 = 5;
const OP_QUERY_CAPS: u8 = 6;
const OP_HIDE_FD: u8 = 7;
const OP_SANITIZE_PEERCRED: u8 = 8;
const OP_UNHIDE_FD: u8 = 9;

const CAP_VMA_HIDE: u8 = 1 << 0;
const CAP_PATH_HIDE: u8 = 1 << 1;
const CAP_FD_HIDE: u8 = 1 << 2;

const STATUS_OK: u8 = 0;
const STATUS_ERR: u8 = 1;

const MAX_IN_BUF: usize = 4096;
const MAX_OUT_BUF: usize = 4096;

struct NewClient {
    pid: i32,
    stream: UnixStream,
}

struct ReactorHandle {
    tx: Sender<NewClient>,
    wake_fd: OwnedFd,
    alive: Arc<AtomicBool>,
}

struct HideClient {
    pid: i32,
    stream: UnixStream,
    in_buf: Vec<u8>,
    out_buf: Vec<u8>,
}

enum FrameStatus {
    NeedMore,
    Reply(u8, usize),
    FatalReply(u8),
}

static REACTOR: Mutex<Option<ReactorHandle>> = Mutex::new(None);

fn available_caps() -> u8 {
    let mut caps = 0u8;
    if Path::new(VMA_HIDE_PROC).exists() {
        caps |= CAP_VMA_HIDE;
    }
    if Path::new(PATH_HIDE_PROC).exists() {
        caps |= CAP_PATH_HIDE;
    }
    if Path::new(FD_HIDE_PROC).exists() {
        caps |= CAP_FD_HIDE;
    }
    caps
}

fn write_proc(path: &str, cmd: &str) -> bool {
    match OpenOptions::new().write(true).open(path) {
        Ok(mut f) => match f.write_all(cmd.as_bytes()) {
            Ok(()) => true,
            Err(e) => {
                warn!("hide_ipc: write to {} failed: {}", path, e);
                false
            }
        },
        Err(e) => {
            warn!("hide_ipc: open {} failed: {}", path, e);
            false
        }
    }
}

fn u64_le(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().unwrap())
}

fn u32_le(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().unwrap())
}

fn u16_le(bytes: &[u8]) -> u16 {
    u16::from_le_bytes(bytes.try_into().unwrap())
}

fn process_frame(pid: i32, buf: &[u8]) -> FrameStatus {
    let Some(&op) = buf.first() else {
        return FrameStatus::NeedMore;
    };

    match op {
        OP_HIDE_VMA_ANON => {
            if buf.len() < 18 {
                return FrameStatus::NeedMore;
            }
            let label_len = buf[17] as usize;
            if label_len > 63 {
                return FrameStatus::FatalReply(STATUS_ERR);
            }
            let needed = 18 + label_len;
            if buf.len() < needed {
                return FrameStatus::NeedMore;
            }
            let start = u64_le(&buf[1..9]);
            let end = u64_le(&buf[9..17]);
            let reply = match std::str::from_utf8(&buf[18..needed]) {
                Ok(label)
                    if start < end
                        && !label.contains('\n')
                        && !label.contains('\r')
                        && !label.contains('\0') =>
                {
                    let cmd = if label.is_empty() {
                        format!("add {} {:x} {:x} anon -", pid, start, end)
                    } else {
                        format!("add {} {:x} {:x} anon {}", pid, start, end, label)
                    };
                    if write_proc(VMA_HIDE_PROC, &cmd) {
                        STATUS_OK
                    } else {
                        STATUS_ERR
                    }
                }
                _ => STATUS_ERR,
            };
            FrameStatus::Reply(reply, needed)
        }
        OP_HIDE_VMA_REMOVE => {
            if buf.len() < 17 {
                return FrameStatus::NeedMore;
            }
            let start = u64_le(&buf[1..9]);
            let end = u64_le(&buf[9..17]);
            let reply = if start >= end {
                STATUS_ERR
            } else {
                let cmd = format!("add {} {:x} {:x} hide", pid, start, end);
                if write_proc(VMA_HIDE_PROC, &cmd) {
                    STATUS_OK
                } else {
                    STATUS_ERR
                }
            };
            FrameStatus::Reply(reply, 17)
        }
        OP_UNHIDE_VMA => {
            if buf.len() < 17 {
                return FrameStatus::NeedMore;
            }
            let start = u64_le(&buf[1..9]);
            let end = u64_le(&buf[9..17]);
            let reply = if start >= end {
                STATUS_ERR
            } else {
                let cmd = format!("del {} {:x} {:x}", pid, start, end);
                if write_proc(VMA_HIDE_PROC, &cmd) {
                    STATUS_OK
                } else {
                    STATUS_ERR
                }
            };
            FrameStatus::Reply(reply, 17)
        }
        OP_CLEAR_VMA => {
            let cmd = format!("clear_pid {}", pid);
            let reply = if write_proc(VMA_HIDE_PROC, &cmd) {
                STATUS_OK
            } else {
                STATUS_ERR
            };
            FrameStatus::Reply(reply, 1)
        }
        OP_HIDE_PATH => {
            if buf.len() < 3 {
                return FrameStatus::NeedMore;
            }
            let path_len = u16_le(&buf[1..3]) as usize;
            if path_len == 0 || path_len > 255 {
                return FrameStatus::FatalReply(STATUS_ERR);
            }
            let needed = 3 + path_len;
            if buf.len() < needed {
                return FrameStatus::NeedMore;
            }
            let reply = match std::str::from_utf8(&buf[3..needed]) {
                Ok(path)
                    if path.starts_with('/')
                        && !path.contains('\n')
                        && !path.contains('\r')
                        && !path.contains('\0') =>
                {
                    let cmd = format!("add_path={}", path);
                    if write_proc(PATH_HIDE_PROC, &cmd) {
                        STATUS_OK
                    } else {
                        STATUS_ERR
                    }
                }
                _ => STATUS_ERR,
            };
            FrameStatus::Reply(reply, needed)
        }
        OP_QUERY_CAPS => FrameStatus::Reply(available_caps(), 1),
        OP_HIDE_FD => {
            if buf.len() < 5 {
                return FrameStatus::NeedMore;
            }
            let fd = u32_le(&buf[1..5]);
            let cmd = format!("add {} {}", pid, fd);
            let reply = if write_proc(FD_HIDE_PROC, &cmd) {
                STATUS_OK
            } else {
                STATUS_ERR
            };
            FrameStatus::Reply(reply, 5)
        }
        OP_SANITIZE_PEERCRED => {
            if buf.len() < 5 {
                return FrameStatus::NeedMore;
            }
            let fd = u32_le(&buf[1..5]);
            let cmd = format!("sanitize {} {}", pid, fd);
            let reply = if write_proc(FD_HIDE_PROC, &cmd) {
                STATUS_OK
            } else {
                STATUS_ERR
            };
            FrameStatus::Reply(reply, 5)
        }
        OP_UNHIDE_FD => {
            if buf.len() < 5 {
                return FrameStatus::NeedMore;
            }
            let fd = u32_le(&buf[1..5]);
            let cmd = format!("del {} {}", pid, fd);
            let reply = if write_proc(FD_HIDE_PROC, &cmd) {
                STATUS_OK
            } else {
                STATUS_ERR
            };
            FrameStatus::Reply(reply, 5)
        }
        _ => FrameStatus::FatalReply(STATUS_ERR),
    }
}

fn flush_out(client: &mut HideClient) -> bool {
    while !client.out_buf.is_empty() {
        match client.stream.write(&client.out_buf) {
            Ok(0) => return false,
            Ok(n) => {
                client.out_buf.drain(..n);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => return true,
            Err(_) => return false,
        }
    }
    true
}

fn process_pending_frames(client: &mut HideClient) -> bool {
    while !client.in_buf.is_empty() {
        match process_frame(client.pid, &client.in_buf) {
            FrameStatus::NeedMore => break,
            FrameStatus::Reply(reply, consumed) => {
                client.in_buf.drain(..consumed);
                if client.out_buf.len() >= MAX_OUT_BUF
                    && (!flush_out(client) || client.out_buf.len() >= MAX_OUT_BUF)
                {
                    return false;
                }
                client.out_buf.push(reply);
            }
            FrameStatus::FatalReply(reply) => {
                if client.out_buf.len() >= MAX_OUT_BUF {
                    let _ = flush_out(client);
                }
                if client.out_buf.len() < MAX_OUT_BUF {
                    client.out_buf.push(reply);
                }
                let _ = flush_out(client);
                return false;
            }
        }
    }
    flush_out(client)
}

fn handle_client_readable(client: &mut HideClient) -> bool {
    let mut tmp = [0u8; 256];
    let mut eof = false;
    loop {
        match client.stream.read(&mut tmp) {
            Ok(0) => {
                eof = true;
                break;
            }
            Ok(n) => {
                if client.in_buf.len() + n > MAX_IN_BUF {
                    return false;
                }
                client.in_buf.extend_from_slice(&tmp[..n]);
                if !process_pending_frames(client) {
                    return false;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(_) => return false,
        }
    }

    if !process_pending_frames(client) {
        return false;
    }

    !eof
}

fn drain_wakeup(wake_fd: &OwnedFd) {
    let mut val = 0u64;
    loop {
        let n = unsafe {
            libc::read(
                wake_fd.as_raw_fd(),
                &mut val as *mut u64 as *mut libc::c_void,
                std::mem::size_of::<u64>(),
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if n == 0 {
            break;
        }
    }
}

struct ReactorAliveGuard(Arc<AtomicBool>);

impl Drop for ReactorAliveGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn run_reactor(rx: mpsc::Receiver<NewClient>, wake_fd: OwnedFd, alive: Arc<AtomicBool>) {
    let _guard = ReactorAliveGuard(alive);
    let mut clients: Vec<HideClient> = Vec::new();

    loop {
        while let Ok(new_client) = rx.try_recv() {
            if let Err(e) = new_client.stream.set_nonblocking(true) {
                warn!("hide_ipc: set_nonblocking failed for pid={}: {}", new_client.pid, e);
                continue;
            }
            clients.push(HideClient {
                pid: new_client.pid,
                stream: new_client.stream,
                in_buf: Vec::with_capacity(64),
                out_buf: Vec::with_capacity(8),
            });
        }

        let mut pfds = Vec::with_capacity(1 + clients.len());
        pfds.push(libc::pollfd {
            fd: wake_fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        for client in &clients {
            let mut events = libc::POLLIN;
            if !client.out_buf.is_empty() {
                events |= libc::POLLOUT;
            }
            pfds.push(libc::pollfd {
                fd: client.stream.as_raw_fd(),
                events,
                revents: 0,
            });
        }

        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, -1) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            warn!("hide_ipc: poll failed: {}", err);
            break;
        }

        if (pfds[0].revents & libc::POLLIN) != 0 {
            drain_wakeup(&wake_fd);
        }

        let mut idx = 0usize;
        let mut pfd_idx = 1usize;
        while idx < clients.len() {
            let revents = pfds[pfd_idx].revents;
            pfd_idx += 1;

            let mut keep = true;
            if (revents & libc::POLLOUT) != 0 && !flush_out(&mut clients[idx]) {
                keep = false;
            }
            if keep && (revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                if (revents & libc::POLLIN) != 0 {
                    if !handle_client_readable(&mut clients[idx]) {
                        keep = false;
                    }
                } else {
                    keep = false;
                }
                if keep && (revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                    keep = false;
                }
            }

            if keep {
                idx += 1;
            } else {
                clients.swap_remove(idx);
            }
        }
    }
}

fn spawn_reactor_locked(guard: &mut Option<ReactorHandle>) -> Result<(Sender<NewClient>, OwnedFd)> {
    if let Some(handle) = guard.as_ref() {
        if handle.alive.load(Ordering::Acquire) {
            return Ok((handle.tx.clone(), handle.wake_fd.try_clone()?));
        }
    }

    let raw_efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if raw_efd < 0 {
        return Err(std::io::Error::last_os_error()).context("eventfd failed");
    }
    let wake_fd = unsafe { OwnedFd::from_raw_fd(raw_efd) };
    let wake_fd_dup = wake_fd.try_clone().context("eventfd dup failed")?;
    let alive = Arc::new(AtomicBool::new(true));
    let alive_thread = Arc::clone(&alive);

    let (tx, rx) = mpsc::channel();
    thread::Builder::new()
        .name("hide-ipc".to_owned())
        .spawn(move || run_reactor(rx, wake_fd_dup, alive_thread))
        .context("spawn hide-ipc reactor")?;

    let wake_out = wake_fd.try_clone()?;
    let tx_out = tx.clone();
    *guard = Some(ReactorHandle { tx, wake_fd, alive });
    Ok((tx_out, wake_out))
}

fn reactor() -> Result<(Sender<NewClient>, OwnedFd)> {
    let mut guard = REACTOR.lock().unwrap_or_else(|e| e.into_inner());
    spawn_reactor_locked(&mut guard)
}

fn reset_and_respawn_reactor() -> Result<(Sender<NewClient>, OwnedFd)> {
    let mut guard = REACTOR.lock().unwrap_or_else(|e| e.into_inner());
    *guard = None;
    spawn_reactor_locked(&mut guard)
}

pub fn register_hide_socket(stream: UnixStream, pid: i32) -> Result<()> {
    if pid <= 0 || available_caps() == 0 {
        debug!("hide_ipc: unavailable for pid={}", pid);
        let mut s = stream;
        let _ = s.write_u8(0);
        return Ok(());
    }

    stream.set_read_timeout(None)?;
    stream.set_write_timeout(None)?;
    let mut ack_stream = stream.try_clone()?;

    let (tx, wake_fd) = reactor()?;
    let (tx, wake_fd) = match tx.send(NewClient { pid, stream }) {
        Ok(()) => (tx, wake_fd),
        Err(mpsc::SendError(client)) => {
            let (tx2, wake2) = reset_and_respawn_reactor()?;
            if tx2.send(client).is_err() {
                let _ = ack_stream.write_u8(0);
                anyhow::bail!("hide-ipc reactor stopped");
            }
            (tx2, wake2)
        }
    };
    drop(tx);

    ack_stream.write_u8(1)?;
    drop(ack_stream);

    let val: u64 = 1;
    let _ = unsafe {
        libc::write(
            wake_fd.as_raw_fd(),
            &val as *const u64 as *const libc::c_void,
            std::mem::size_of::<u64>(),
        )
    };
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_parser_handles_partial_and_invalid_frames() {
        assert!(matches!(process_frame(123, &[]), FrameStatus::NeedMore));
        assert!(matches!(
            process_frame(123, &[OP_HIDE_VMA_ANON, 0, 1]),
            FrameStatus::NeedMore
        ));
        // Invalid label_len > 63 triggers fatal error reply.
        let mut bad_anon = vec![OP_HIDE_VMA_ANON; 18];
        bad_anon[17] = 64;
        assert!(matches!(
            process_frame(123, &bad_anon),
            FrameStatus::FatalReply(STATUS_ERR)
        ));
        // Unknown op triggers fatal error reply so stream cannot desync.
        assert!(matches!(
            process_frame(123, &[255]),
            FrameStatus::FatalReply(STATUS_ERR)
        ));
        // OP_QUERY_CAPS is a single-byte frame.
        assert!(matches!(
            process_frame(123, &[OP_QUERY_CAPS]),
            FrameStatus::Reply(_, 1)
        ));
        // Non-UTF8 path is rejected cleanly without lossy expansion.
        let bad_path = [OP_HIDE_PATH, 2, 0, b'/', 0xff];
        assert!(matches!(
            process_frame(123, &bad_path),
            FrameStatus::Reply(STATUS_ERR, 5)
        ));
    }

    #[test]
    fn handle_client_readable_flushes_pipelined_frames_before_eof() -> Result<()> {
        let (mut writer, reader) = UnixStream::pair()?;
        reader.set_nonblocking(true)?;

        // Pipeline 600 single-byte OP_QUERY_CAPS frames (> 512B) then close write half.
        let payload = vec![OP_QUERY_CAPS; 600];
        writer.write_all(&payload)?;
        writer.shutdown(std::net::Shutdown::Write)?;

        let mut client = HideClient {
            pid: 123,
            stream: reader,
            in_buf: Vec::new(),
            out_buf: Vec::new(),
        };
        assert!(!handle_client_readable(&mut client));
        assert!(client.in_buf.is_empty());
        assert!(client.out_buf.is_empty());
        drop(client);

        let mut replies = Vec::new();
        writer.read_to_end(&mut replies)?;
        assert_eq!(replies.len(), 600);
        Ok(())
    }
}
