//! Stream framing and descriptor ownership for the daemon's Unix IPC.

use anyhow::{Context, Result, bail};
use rustix::io::Errno;
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};
use std::io::{IoSlice, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

/// The loader drains sorted module descriptors in chunks of at most this size.
pub const MAX_FDS_PER_MESSAGE: usize = 64;

/// Claims the socket from an internal CLI argument and prevents it leaking on later execs.
pub fn take_inherited_stream(fd: RawFd) -> Result<UnixStream> {
    if fd < 3 {
        bail!("invalid inherited descriptor {fd}");
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("cannot claim inherited descriptor {fd}"));
    }
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    if rustix::net::sockopt::socket_type(&stream)? != rustix::net::SocketType::STREAM {
        bail!("inherited descriptor {fd} is not a stream socket");
    }
    Ok(stream)
}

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

/// Sends the four-byte payload and SCM_RIGHTS record expected by the loader.
pub fn send_fds(stream: &UnixStream, fds: &[BorrowedFd<'_>]) -> Result<()> {
    let payload = [0; size_of::<u32>()];
    let iov = [IoSlice::new(&payload)];
    let mut storage = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS_PER_MESSAGE))];
    let mut control = SendAncillaryBuffer::new(&mut storage);
    if !control.push(SendAncillaryMessage::ScmRights(fds)) {
        bail!("descriptor message exceeds control buffer");
    }
    loop {
        match sendmsg(stream, &iov, &mut control, SendFlags::NOSIGNAL) {
            Ok(count) if count == payload.len() => return Ok(()),
            Ok(count) => bail!("short descriptor message ({count} bytes)"),
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e).context("failed to send descriptors"),
        }
    }
}

/// Receives one owned descriptor, or clean EOF. Ancillary cleanup closes surplus FDs.
pub fn recv_fd(stream: &UnixStream) -> Result<Option<OwnedFd>> {
    let mut payload = [0; size_of::<u32>()];
    let mut iov = [IoSliceMut::new(&mut payload)];
    let mut storage = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut storage);
    let reply = loop {
        match recvmsg(
            stream,
            &mut iov,
            &mut control,
            RecvFlags::CMSG_CLOEXEC | RecvFlags::WAITALL,
        ) {
            Err(Errno::INTR) => continue,
            result => break result.context("failed to receive descriptor")?,
        }
    };
    if reply.bytes == 0 {
        return Ok(None);
    }
    if reply.bytes != payload.len() || reply.flags.contains(ReturnFlags::CTRUNC) {
        bail!("incomplete descriptor message");
    }
    let mut messages = control.drain();
    let Some(RecvAncillaryMessage::ScmRights(mut fds)) = messages.next() else {
        bail!("missing SCM_RIGHTS record");
    };
    let fd = fds.next().context("missing descriptor")?;
    if fds.next().is_some() {
        bail!("expected one descriptor");
    }
    drop(fds);
    if messages.next().is_some() {
        bail!("unexpected ancillary record");
    }
    Ok(Some(fd))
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

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::io::{FdFlags, fcntl_getfd};
    use std::{fs::File, os::fd::AsFd};

    #[test]
    fn single_descriptor_has_close_on_exec_and_clean_eof() -> Result<()> {
        let (sender, receiver) = UnixStream::pair()?;
        let file = File::open("/dev/null")?;
        send_fds(&sender, &[file.as_fd()])?;
        let received = recv_fd(&receiver)?.context("expected descriptor")?;
        assert!(fcntl_getfd(&received)?.contains(FdFlags::CLOEXEC));
        drop(sender);
        assert!(recv_fd(&receiver)?.is_none());
        Ok(())
    }

    #[test]
    fn single_descriptor_receiver_rejects_extras() -> Result<()> {
        let (sender, receiver) = UnixStream::pair()?;
        let file = File::open("/dev/null")?;
        send_fds(&sender, &[file.as_fd(); 2])?;
        assert!(recv_fd(&receiver).is_err());
        Ok(())
    }
}
