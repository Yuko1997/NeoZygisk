// src/utils.rs

//! A collection of utility functions for platform-specific operations.
//!
//! This module provides helpers for:
//! - Interacting with Android properties and SELinux contexts.
//! - Unix socket setup and labeling.

use anyhow::Result;
use rustix::fs::XattrFlags;
use rustix::net::{
    AddressFamily, SendFlags, SocketAddrUnix, SocketFlags, SocketType, bind, connect, listen,
    sendto, socket_with,
};
use rustix::thread as rustix_thread;
use std::ffi::{CString, c_char};
use std::fs;
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::net::UnixListener;
use std::process::Command;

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
    let mut buf = [0u8; 92]; // PROP_VALUE_MAX
    let len = unsafe { __system_property_get(name.as_ptr(), buf.as_mut_ptr() as *mut c_char) };
    if len > 0 {
        Ok(String::from_utf8_lossy(&buf[..len as usize]).to_string())
    } else {
        Ok(String::new())
    }
}

/// Creates a `UnixListener` bound to a given path, with the label and mode its peers need.
pub fn unix_listener_from_path(path: &str) -> Result<UnixListener> {
    let _ = fs::remove_file(path);
    let addr = SocketAddrUnix::new(path)?;
    let socket = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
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
    let socket = socket_with(
        AddressFamily::UNIX,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?;
    connect(&socket, &addr)?;
    sendto(socket, buf, SendFlags::empty(), &addr)?;
    drop(_restore);
    Ok(())
}

// --- FFI for Android System APIs ---
unsafe extern "C" {
    fn __system_property_get(name: *const c_char, value: *mut c_char) -> u32;
    // Other __system_property functions could be declared here if needed.
}
