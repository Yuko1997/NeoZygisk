// src/kernel_ctl.rs

//! Stealth prctl-based control channel to `neozygisk_kernel.ko`.

use std::io;

pub const NZ_CTL_PRCTL_OPTION: libc::c_int = 0x4E5A_4354;
pub const NZ_CTL_PRCTL_MAGIC: u32 = 0x544C_5F31;
pub const NZ_CTL_MAGIC: u64 = 0x4E5A_5F43_544C_5F31;
pub const NZ_CTL_ABI_VERSION: u32 = 1;
pub const NZ_CTL_UNHANDLED: i32 = -0x4E5A;

pub const CMD_PING: u32 = 0;
pub const CMD_READ_STATUS: u32 = 2;
pub const CMD_WRITE_CMD: u32 = 3;

pub const TARGET_PATH_HIDE: u32 = 1;
pub const TARGET_MNT_GUARD: u32 = 2;
pub const TARGET_VMA_HIDE: u32 = 3;
pub const TARGET_FD_HIDE: u32 = 4;

pub const CAP_PATH_HIDE: u32 = 1 << 1;
pub const CAP_VMA_HIDE: u32 = 1 << 3;
pub const CAP_FD_HIDE: u32 = 1 << 4;

#[repr(C)]
struct NzCtlReq {
    magic: u64,
    version: u32,
    cmd: u32,
    target: u32,
    status: i32,
    result: i64,
    buf_ptr: u64,
    buf_len: u32,
    out_len: u32,
}

fn invoke(req: &mut NzCtlReq) -> io::Result<()> {
    req.magic = NZ_CTL_MAGIC;
    req.version = NZ_CTL_ABI_VERSION;
    req.status = NZ_CTL_UNHANDLED;
    // Safety: `req` is a valid aligned `NzCtlReq` pointer on the stack for the duration
    // of the synchronous prctl syscall and its TWA_RESUME task_work.
    unsafe {
        libc::prctl(
            NZ_CTL_PRCTL_OPTION,
            NZ_CTL_PRCTL_MAGIC as libc::c_ulong,
            req as *mut NzCtlReq as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        );
    }
    if req.status == NZ_CTL_UNHANDLED {
        return Err(io::Error::from_raw_os_error(libc::ENODEV));
    }
    if req.status < 0 {
        return Err(io::Error::from_raw_os_error(-req.status));
    }
    Ok(())
}

pub fn ping() -> Option<u32> {
    let mut req = NzCtlReq {
        magic: 0,
        version: 0,
        cmd: CMD_PING,
        target: 0,
        status: 0,
        result: 0,
        buf_ptr: 0,
        buf_len: 0,
        out_len: 0,
    };
    invoke(&mut req).ok()?;
    Some(req.result as u32)
}

const _: () = assert!(std::mem::size_of::<NzCtlReq>() == 48);

pub fn read_status(target: u32) -> Option<String> {
    let mut stack_buf = [0u8; 4096];
    let mut req = NzCtlReq {
        magic: 0,
        version: 0,
        cmd: CMD_READ_STATUS,
        target,
        status: 0,
        result: 0,
        buf_ptr: stack_buf.as_mut_ptr() as u64,
        buf_len: (stack_buf.len() - 1) as u32,
        out_len: 0,
    };
    invoke(&mut req).ok()?;
    let len = (req.out_len as usize).min(stack_buf.len() - 1);
    if req.result > len as i64 && req.result <= 65536 {
        let needed = (req.result as usize) + 1;
        let mut heap_buf = vec![0u8; needed];
        let mut retry = NzCtlReq {
            magic: 0,
            version: 0,
            cmd: CMD_READ_STATUS,
            target,
            status: 0,
            result: 0,
            buf_ptr: heap_buf.as_mut_ptr() as u64,
            buf_len: (heap_buf.len() - 1) as u32,
            out_len: 0,
        };
        if invoke(&mut retry).is_ok() {
            let retry_len = (retry.out_len as usize).min(heap_buf.len() - 1);
            heap_buf.truncate(retry_len);
            return String::from_utf8(heap_buf).ok();
        }
    }
    std::str::from_utf8(&stack_buf[..len])
        .ok()
        .map(str::to_owned)
}

pub fn write_cmd(target: u32, cmd: &str) -> io::Result<()> {
    let bytes = cmd.as_bytes();
    let mut req = NzCtlReq {
        magic: 0,
        version: 0,
        cmd: CMD_WRITE_CMD,
        target,
        status: 0,
        result: 0,
        buf_ptr: bytes.as_ptr() as u64,
        buf_len: bytes.len() as u32,
        out_len: 0,
    };
    invoke(&mut req)
}
