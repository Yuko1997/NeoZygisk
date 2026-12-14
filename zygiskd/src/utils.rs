// src/utils.rs

//! A collection of utility functions for platform-specific operations.
//!
//! This module provides helpers for:
//! - Interacting with Android properties and SELinux contexts.
//! - Low-level Unix socket and pipe I/O.
//! - A trait (`UnixStreamExt`) for simplified socket communication.

use anyhow::Result;
use rustix::fs::XattrFlags;
use rustix::net::{
    AddressFamily, SendFlags, SocketAddrUnix, SocketType, bind, connect, listen, sendto, socket,
};
use rustix::thread as rustix_thread;
use std::ffi::{CString, c_char};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::Command;
use std::{
    fs,
    io::{Read, Write},
};

// --- Platform-specific Macros ---

/// Selects an expression based on the target pointer width (32-bit vs 64-bit).
#[cfg(target_pointer_width = "64")]
#[macro_export]
macro_rules! lp_select {
    ($lp32:expr, $lp64:expr) => {
        $lp64
    };
}
#[cfg(target_pointer_width = "32")]
#[macro_export]
macro_rules! lp_select {
    ($lp32:expr, $lp64:expr) => {
        $lp32
    };
}

/// Selects an expression based on the build profile (debug vs release).
#[cfg(debug_assertions)]
#[macro_export]
macro_rules! debug_select {
    ($debug:expr, $release:expr) => {
        $debug
    };
}
#[cfg(not(debug_assertions))]
#[macro_export]
macro_rules! debug_select {
    ($debug:expr, $release:expr) => {
        $release
    };
}

// --- SELinux and Android Property Utilities ---

/// Sets the SELinux context for socket creation for the current thread.
pub fn set_socket_create_context(context: &str) -> Result<()> {
    // Try the modern path first.
    let path = "/proc/thread-self/attr/sockcreate";
    if fs::write(path, context).is_ok() {
        return Ok(());
    }
    // Fallback for older kernels.
    let fallback_path = format!(
        "/proc/self/task/{}/attr/sockcreate",
        rustix_thread::gettid().as_raw_nonzero()
    );
    fs::write(fallback_path, context)?;
    Ok(())
}

/// Gets the current SELinux context of the process.
pub fn get_current_attr() -> Result<String> {
    let s = fs::read_to_string("/proc/self/attr/current")?;
    Ok(s.trim().to_string())
}

/// Retrieves an Android system property value.
pub fn get_property(name: &str) -> Result<String> {
    let name = CString::new(name)?;
    let mut buf = vec![0u8; 92]; // PROP_VALUE_MAX
    let len = unsafe { __system_property_get(name.as_ptr(), buf.as_mut_ptr() as *mut c_char) };
    if len > 0 {
        Ok(String::from_utf8_lossy(&buf[..len as usize]).to_string())
    } else {
        Ok(String::new())
    }
}

// --- Unix Socket and IPC Extensions ---

/// An extension trait for `UnixStream` to simplify reading and writing common data types.
pub trait UnixStreamExt {
    fn read_u8(&mut self) -> Result<u8>;
    fn read_u32(&mut self) -> Result<u32>;
    fn read_usize(&mut self) -> Result<usize>;
    fn read_string(&mut self) -> Result<String>;
    fn write_u8(&mut self, value: u8) -> Result<()>;
    fn write_u32(&mut self, value: u32) -> Result<()>;
    fn write_usize(&mut self, value: usize) -> Result<()>;
    fn write_string(&mut self, value: &str) -> Result<()>;
}

impl UnixStreamExt for UnixStream {
    fn read_u8(&mut self) -> Result<u8> {
        let mut buf = [0u8; 1];
        self.read_exact(&mut buf)?;
        Ok(buf[0])
    }

    fn read_u32(&mut self) -> Result<u32> {
        let mut buf = [0u8; 4];
        self.read_exact(&mut buf)?;
        Ok(u32::from_ne_bytes(buf))
    }

    fn read_usize(&mut self) -> Result<usize> {
        let mut buf = [0u8; std::mem::size_of::<usize>()];
        self.read_exact(&mut buf)?;
        Ok(usize::from_ne_bytes(buf))
    }

    fn read_string(&mut self) -> Result<String> {
        const MAX_STRING_LEN: usize = 64 * 1024;
        let len = self.read_usize()?;
        if len > MAX_STRING_LEN {
            anyhow::bail!("String length {} exceeds limit {}", len, MAX_STRING_LEN);
        }
        let mut buf = vec![0u8; len];
        self.read_exact(&mut buf)?;
        Ok(String::from_utf8(buf)?)
    }

    fn write_u8(&mut self, value: u8) -> Result<()> {
        self.write_all(&[value])?;
        Ok(())
    }

    fn write_u32(&mut self, value: u32) -> Result<()> {
        self.write_all(&value.to_ne_bytes())?;
        Ok(())
    }

    fn write_usize(&mut self, value: usize) -> Result<()> {
        self.write_all(&value.to_ne_bytes())?;
        Ok(())
    }

    fn write_string(&mut self, value: &str) -> Result<()> {
        self.write_usize(value.len())?;
        self.write_all(value.as_bytes())?;
        Ok(())
    }
}

/// Creates a `UnixListener` bound to a given path, with the label and mode its peers need.
pub fn unix_listener_from_path(path: &str) -> Result<UnixListener> {
    let _ = fs::remove_file(path);
    let addr = SocketAddrUnix::new(path)?;
    let socket = socket(AddressFamily::UNIX, SocketType::STREAM, None)?;
    bind(&socket, &addr)?;
    listen(&socket, 128)?;
    // Label the socket with the AOSP built-in zygote_socket type so zygote and
    // system_server may connect on enforcing-SELinux devices without declaring a custom type.
    // The xattr is the same label `chcon` writes, without paying for a process spawn on
    // every daemon start. Older kernels or policies that reject it still get the command.
    if rustix::fs::lsetxattr(
        path,
        "security.selinux",
        b"u:object_r:zygote_socket:s0\0",
        XattrFlags::empty(),
    )
    .is_err()
    {
        Command::new("chcon")
            .arg("u:object_r:zygote_socket:s0")
            .arg(path)
            .status()?;
    }
    // As far as DAC has to open: a late-injected system_server connects as system without
    // capabilities, while zygote and the monitor are root and override DAC anyway. Matches
    // the SO_PEERCRED check in `handle_connection`, which admits only root and system.
    const AID_SYSTEM: u32 = 1000;
    chown(path, None, Some(AID_SYSTEM))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
    Ok(UnixListener::from(socket))
}

struct RestoreSocketContext;

impl Drop for RestoreSocketContext {
    fn drop(&mut self) {
        let _ = set_socket_create_context("u:r:zygote:s0");
    }
}

/// Sends a datagram packet to a Unix socket path.
pub fn unix_datagram_sendto(path: &str, buf: &[u8]) -> Result<()> {
    set_socket_create_context(&get_current_attr()?)?;
    let _restore = RestoreSocketContext;
    let addr = SocketAddrUnix::new(path.as_bytes())?;
    let socket = socket(AddressFamily::UNIX, SocketType::DGRAM, None)?;
    connect(&socket, &addr)?;
    sendto(socket, buf, SendFlags::empty(), &addr)?;
    drop(_restore);
    Ok(())
}

/// Checks if a Unix socket is still alive and connected using non-blocking `poll`.
pub fn is_socket_alive(stream: &UnixStream) -> bool {
    let mut pfds = [libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    }];
    loop {
        // A timeout of 0 makes poll return immediately.
        let ret = unsafe { libc::poll(pfds.as_mut_ptr(), 1, 0) };
        if ret < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return false;
        }
        // If `revents` has any flag other than POLLIN (e.g., POLLHUP, POLLERR), the socket is dead.
        return pfds[0].revents & !libc::POLLIN == 0;
    }
}

/// Blocks until a Unix socket becomes readable, or returns false if it closed/errored.
pub fn wait_socket_readable(stream: &UnixStream) -> bool {
    let mut pfds = [libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    }];
    loop {
        let ret = unsafe { libc::poll(pfds.as_mut_ptr(), 1, -1) };
        if ret < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return false;
        }
        let revents = pfds[0].revents;
        if (revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
            return false;
        }
        if (revents & libc::POLLIN) != 0 {
            return true;
        }
        if (revents & libc::POLLHUP) != 0 {
            return false;
        }
    }
}

// --- FFI for Android System APIs ---
unsafe extern "C" {
    fn __system_property_get(name: *const c_char, value: *mut c_char) -> u32;
    // Other __system_property functions could be declared here if needed.
}
