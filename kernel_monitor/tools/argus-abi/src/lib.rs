// SPDX-License-Identifier: GPL-2.0-only

use std::fmt;
use std::fmt::Write as _;

pub const ABI_MAGIC: u32 = 0x4152_4744;
pub const ABI_VERSION: u16 = 1;
pub const HDR_LEN: usize = 96;
pub const MAX_RECORD: usize = 8192;
pub const COMM_LEN: usize = 16;

pub const EVF_COMPAT: u32 = 1 << 0;
pub const EVF_NO_ENTER: u32 = 1 << 1;
pub const EVF_NO_EXIT: u32 = 1 << 2;
pub const EVF_TRUNCATED: u32 = 1 << 3;
pub const EVF_FAULT: u32 = 1 << 4;
pub const EVF_SAMPLED: u32 = 1 << 5;
pub const EVF_DEGRADED: u32 = 1 << 6;
pub const EVF_AGENT: u32 = 1 << 7;
pub const EVF_SEMANTIC: u32 = 1 << 8;

pub const TLV_PATH: u16 = 1;
pub const TLV_ARGV: u16 = 2;
pub const TLV_SOCKADDR: u16 = 3;
pub const TLV_STACK: u16 = 4;
pub const TLV_EXE: u16 = 5;
pub const TLV_BUF: u16 = 6;
pub const TLV_ENV: u16 = 7;
pub const TLV_PARCEL: u16 = 8;
pub const TLV_KEYVAL: u16 = 9;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    ShortHeader,
    BadMagic(u32),
    BadVersion(u16),
    BadHeaderLen(u16),
    UnknownAction(u16),
    BadTail(u32, u16),
    ShortRecord { needed: usize, have: usize },
    BadTlv,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ShortHeader => write!(f, "record is shorter than the 96-byte header"),
            Self::BadMagic(magic) => write!(f, "bad event magic 0x{magic:08x}"),
            Self::BadVersion(version) => write!(f, "unsupported ABI version {version}"),
            Self::BadHeaderLen(len) => write!(f, "bad header length {len}"),
            Self::UnknownAction(action) => write!(f, "unknown action 0x{action:04x}"),
            Self::BadTail(len, kind) => write!(f, "invalid tail len={len} kind={kind}"),
            Self::ShortRecord { needed, have } => {
                write!(f, "incomplete record: need {needed} bytes, have {have}")
            }
            Self::BadTlv => write!(f, "malformed TLV tail"),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub magic: u32,
    pub abi_version: u16,
    pub hdr_len: u16,
    pub event_type: u16,
    pub action: u16,
    pub flags: u32,
    pub seq: u64,
    pub ts_ns: u64,
    pub cpu: u32,
    pub pid: u32,
    pub tgid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub mnt_ns_inode: u32,
    pub syscall_nr: u32,
    pub ret: i32,
    pub syscall_seq: u32,
    pub tail_len: u32,
    pub tail_kind: u16,
    pub tail_flags: u16,
    pub comm: String,
}

macro_rules! le_u16 {
    ($b:expr, $o:expr) => {
        u16::from_le_bytes([$b[$o], $b[$o + 1]])
    };
}

macro_rules! le_u32 {
    ($b:expr, $o:expr) => {
        u32::from_le_bytes([$b[$o], $b[$o + 1], $b[$o + 2], $b[$o + 3]])
    };
}

macro_rules! le_u64 {
    ($b:expr, $o:expr) => {
        u64::from_le_bytes([
            $b[$o],
            $b[$o + 1],
            $b[$o + 2],
            $b[$o + 3],
            $b[$o + 4],
            $b[$o + 5],
            $b[$o + 6],
            $b[$o + 7],
        ])
    };
}

impl Header {
    pub fn parse(data: &[u8]) -> Result<Self, Error> {
        if data.len() < HDR_LEN {
            return Err(Error::ShortHeader);
        }

        let magic = le_u32!(data, 0);
        if magic != ABI_MAGIC {
            return Err(Error::BadMagic(magic));
        }
        let abi_version = le_u16!(data, 4);
        if abi_version != ABI_VERSION {
            return Err(Error::BadVersion(abi_version));
        }
        let hdr_len = le_u16!(data, 6);
        if hdr_len as usize != HDR_LEN {
            return Err(Error::BadHeaderLen(hdr_len));
        }

        let comm_bytes = &data[80..96];
        let comm_end = comm_bytes
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(COMM_LEN);
        let comm = String::from_utf8_lossy(&comm_bytes[..comm_end]).into_owned();

        Ok(Self {
            magic,
            abi_version,
            hdr_len,
            event_type: le_u16!(data, 8),
            action: le_u16!(data, 10),
            flags: le_u32!(data, 12),
            seq: le_u64!(data, 16),
            ts_ns: le_u64!(data, 24),
            cpu: le_u32!(data, 32),
            pid: le_u32!(data, 36),
            tgid: le_u32!(data, 40),
            ppid: le_u32!(data, 44),
            uid: le_u32!(data, 48),
            gid: le_u32!(data, 52),
            mnt_ns_inode: le_u32!(data, 56),
            syscall_nr: le_u32!(data, 60),
            ret: le_u32!(data, 64) as i32,
            syscall_seq: le_u32!(data, 68),
            tail_len: le_u32!(data, 72),
            tail_kind: le_u16!(data, 76),
            tail_flags: le_u16!(data, 78),
            comm,
        })
    }
}

pub fn payload_size(action: u16, flags: u32) -> Option<usize> {
    if flags & EVF_SEMANTIC != 0 {
        return match action {
            0x0100..=0x0103 | 0x0106..=0x0108 | 0x0a0a => Some(8),
            0x0202 => Some(40),
            0x0214 => Some(48),
            0x040b => Some(32),
            0x0410 => Some(16),
            0x0504 => Some(16),
            0x0601 | 0x0602 => Some(32),
            _ => None,
        };
    }
    match action {
        0x0100..=0x01ff => Some(8),
        0x0a0a => Some(8),
        0x0c01 => Some(56),
        0x0200..=0x0bff => Some(56),
        _ => None,
    }
}

pub fn category_name(event_type: u16) -> &'static str {
    match event_type {
        0x01 => "EXEC",
        0x02 => "FILE",
        0x03 => "REG",
        0x04 => "PROC",
        0x05 => "NET",
        0x06 => "IPC",
        0x07 => "MEM",
        0x08 => "KERNEL",
        0x09 => "SEC",
        0x0a => "BEHAVIOR",
        0x0b => "MOUNT",
        0x0c => "SYSCALL",
        _ => "UNKNOWN",
    }
}

pub fn action_name(action: u16) -> &'static str {
    ACTIONS
        .iter()
        .find_map(|(id, name)| (*id == action).then_some(*name))
        .unwrap_or("UNKNOWN")
}

pub fn lookup_action(name: &str) -> Option<u16> {
    ACTIONS
        .iter()
        .find_map(|(id, candidate)| candidate.eq_ignore_ascii_case(name).then_some(*id))
}

pub fn tlv_name(tlv_type: u16) -> &'static str {
    match tlv_type {
        TLV_PATH => "PATH",
        TLV_ARGV => "ARGV",
        TLV_SOCKADDR => "SOCKADDR",
        TLV_STACK => "STACK",
        TLV_EXE => "EXE",
        TLV_BUF => "BUF",
        TLV_ENV => "ENV",
        TLV_PARCEL => "PARCEL",
        TLV_KEYVAL => "KEYVAL",
        _ => "UNKNOWN",
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Tlv<'a> {
    pub tlv_type: u16,
    pub data: &'a [u8],
}

impl<'a> Tlv<'a> {
    pub fn as_string(&self) -> Option<String> {
        let end = self
            .data
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(self.data.len());
        let value = String::from_utf8_lossy(&self.data[..end]).into_owned();
        (!value.is_empty()).then_some(value)
    }
}

pub fn parse_tlvs(mut data: &[u8]) -> Result<Vec<Tlv<'_>>, Error> {
    let mut tlvs = Vec::new();

    while !data.is_empty() {
        if data.len() < 4 {
            return Err(Error::BadTlv);
        }
        let tlv_type = le_u16!(data, 0);
        let len = le_u16!(data, 2) as usize;
        if len < 4 || (len & 3) != 0 || len > data.len() {
            return Err(Error::BadTlv);
        }
        tlvs.push(Tlv {
            tlv_type,
            data: &data[4..len],
        });
        data = &data[len..];
    }

    Ok(tlvs)
}

#[derive(Debug, Clone)]
pub struct Event<'a> {
    pub header: Header,
    pub payload: &'a [u8],
    pub tlvs: Vec<Tlv<'a>>,
    pub consumed: usize,
}

impl<'a> Event<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        let header = Header::parse(data)?;
        let payload_len =
            payload_size(header.action, header.flags).ok_or(Error::UnknownAction(header.action))?;
        match header.tail_kind {
            0 if header.tail_len == 0 => {}
            1 => {}
            kind => return Err(Error::BadTail(header.tail_len, kind)),
        }

        let consumed = HDR_LEN
            .checked_add(payload_len)
            .and_then(|value| value.checked_add(header.tail_len as usize))
            .ok_or(Error::BadTlv)?;
        if consumed > MAX_RECORD {
            return Err(Error::BadTlv);
        }
        if data.len() < consumed {
            return Err(Error::ShortRecord {
                needed: consumed,
                have: data.len(),
            });
        }

        let tail = &data[HDR_LEN + payload_len..consumed];
        let tlvs = if header.tail_kind == 1 {
            parse_tlvs(tail)?
        } else {
            Vec::new()
        };

        Ok(Self {
            header,
            payload: &data[HDR_LEN..HDR_LEN + payload_len],
            tlvs,
            consumed,
        })
    }

    pub fn first_path(&self) -> Option<String> {
        self.tlvs
            .iter()
            .find(|tlv| tlv.tlv_type == TLV_PATH || tlv.tlv_type == TLV_EXE)
            .and_then(Tlv::as_string)
    }

    pub fn syscall_args(&self) -> Option<[u64; 6]> {
        if self.header.flags & EVF_SEMANTIC != 0 || self.payload.len() < 48 {
            return None;
        }
        Some(std::array::from_fn(|index| {
            le_u64!(self.payload, index * 8)
        }))
    }

    pub fn semantic_mnt_id(&self) -> Option<u64> {
        if self.header.flags & EVF_SEMANTIC == 0
            || self.header.action != 0x0202
            || self.payload.len() < 24
        {
            return None;
        }
        Some(le_u64!(self.payload, 16))
    }

    pub fn semantic_file_identity(&self) -> Option<(u64, u64, u64)> {
        if self.header.flags & EVF_SEMANTIC == 0 {
            return None;
        }
        match self.header.action {
            0x0202 if self.payload.len() >= 24 => Some((
                le_u64!(self.payload, 0),
                le_u64!(self.payload, 8),
                le_u64!(self.payload, 16),
            )),
            0x0214 if self.payload.len() >= 24 => {
                Some((le_u64!(self.payload, 0), le_u64!(self.payload, 8), 0))
            }
            _ => None,
        }
    }

    pub fn to_json_with_extra(&self, extra: &str) -> String {
        let mut output = self.to_json();
        if extra.is_empty() || !output.ends_with('}') {
            return output;
        }
        output.pop();
        output.push(',');
        output.push_str(extra);
        output.push('}');
        output
    }

    #[allow(clippy::collapsible_match)]
    pub fn to_json(&self) -> String {
        let header = &self.header;
        let mut out = String::with_capacity(384);

        let _ = write!(
            out,
            "{{\"seq\":{},\"ts_ns\":{},\"cpu\":{},\"type\":{},\"type_name\":\"{}\",\
             \"action\":{},\"action_name\":\"{}\",\"flags\":{},\"semantic\":{},\"pid\":{},\"tgid\":{},\
             \"ppid\":{},\"uid\":{},\"gid\":{},\"mnt_ns_inode\":{},\"syscall_nr\":{},\
             \"syscall_seq\":{},\"ret\":{},\"comm\":\"{}\"",
            header.seq,
            header.ts_ns,
            header.cpu,
            header.event_type,
            category_name(header.event_type),
            header.action,
            action_name(header.action),
            header.flags,
            header.flags & EVF_SEMANTIC != 0,
            header.pid,
            header.tgid,
            header.ppid,
            header.uid,
            header.gid,
            header.mnt_ns_inode,
            header.syscall_nr,
            header.syscall_seq,
            header.ret,
            json_escape(&header.comm)
        );

        if header.flags & EVF_SEMANTIC != 0 {
            match header.action {
                0x0100..=0x0103 | 0x0106..=0x0108 | 0x0a0a => {
                    if self.payload.len() >= 4 {
                        let old_pid = le_u32!(self.payload, 0);
                        let _ = write!(out, ",\"payload\":{{\"old_pid\":{old_pid}}}");
                    } else {
                        let _ = write!(out, ",\"payload\":{{\"hex\":\"{}\"}}", hex(self.payload));
                    }
                }
                0x0202 => {
                    if self.payload.len() >= 40 {
                        let _ = write!(
                            out,
                            ",\"payload\":{{\"dev\":{},\"ino\":{},\"mnt_id\":{},\"op\":{},\
                             \"file_flags\":{},\"mode\":{}}}",
                            le_u64!(self.payload, 0),
                            le_u64!(self.payload, 8),
                            le_u64!(self.payload, 16),
                            le_u32!(self.payload, 24),
                            le_u32!(self.payload, 28),
                            le_u32!(self.payload, 32)
                        );
                    } else {
                        let _ = write!(out, ",\"payload\":{{\"hex\":\"{}\"}}", hex(self.payload));
                    }
                }
                0x0214 => {
                    if self.payload.len() >= 48 {
                        let _ = write!(
                            out,
                            ",\"payload\":{{\"dev\":{},\"ino\":{},\"len\":{},\"offset\":{},\
                             \"prot\":{},\"map_flags\":{},\"fd\":{}}}",
                            le_u64!(self.payload, 0),
                            le_u64!(self.payload, 8),
                            le_u64!(self.payload, 16),
                            le_u64!(self.payload, 24),
                            le_u32!(self.payload, 32),
                            le_u32!(self.payload, 36),
                            le_u32!(self.payload, 40) as i32
                        );
                    } else {
                        let _ = write!(out, ",\"payload\":{{\"hex\":\"{}\"}}", hex(self.payload));
                    }
                }
                0x040b => {
                    if self.payload.len() >= 32 {
                        let _ = write!(
                            out,
                            ",\"payload\":{{\"target_pid\":{},\"target_tgid\":{},\
                             \"request\":{},\"addr\":{},\"data\":{}}}",
                            le_u32!(self.payload, 0),
                            le_u32!(self.payload, 4),
                            le_u32!(self.payload, 8),
                            le_u64!(self.payload, 16),
                            le_u64!(self.payload, 24)
                        );
                    } else {
                        let _ = write!(out, ",\"payload\":{{\"hex\":\"{}\"}}", hex(self.payload));
                    }
                }
                0x0410 => {
                    if self.payload.len() >= 16 {
                        let _ = write!(
                            out,
                            ",\"payload\":{{\"target_pid\":{},\"target_tgid\":{},\"sig\":{}}}",
                            le_u32!(self.payload, 0),
                            le_u32!(self.payload, 4),
                            le_u32!(self.payload, 8) as i32
                        );
                    } else {
                        let _ = write!(out, ",\"payload\":{{\"hex\":\"{}\"}}", hex(self.payload));
                    }
                }
                0x0504 => {
                    if self.payload.len() >= 16 {
                        let _ = write!(
                            out,
                            ",\"payload\":{{\"family\":{},\"sock_type\":{},\
                             \"protocol\":{},\"addr_len\":{}}}",
                            le_u32!(self.payload, 0),
                            le_u32!(self.payload, 4),
                            le_u32!(self.payload, 8),
                            le_u32!(self.payload, 12)
                        );
                    } else {
                        let _ = write!(out, ",\"payload\":{{\"hex\":\"{}\"}}", hex(self.payload));
                    }
                }
                0x0601 | 0x0602 => {
                    if self.payload.len() >= 32 {
                        let _ = write!(
                            out,
                            ",\"payload\":{{\"debug_id\":{},\"code\":{},\"flags\":{},\
                             \"target_handle\":{},\"to_proc\":{},\"to_thread\":{},\
                             \"reply\":{}}}",
                            le_u32!(self.payload, 0),
                            le_u32!(self.payload, 4),
                            le_u32!(self.payload, 8),
                            le_u32!(self.payload, 12),
                            le_u32!(self.payload, 16),
                            le_u32!(self.payload, 20),
                            le_u32!(self.payload, 24)
                        );
                    } else {
                        let _ = write!(out, ",\"payload\":{{\"hex\":\"{}\"}}", hex(self.payload));
                    }
                }
                _ => {
                    let _ = write!(out, ",\"payload\":{{\"hex\":\"{}\"}}", hex(self.payload));
                }
            }
        } else if header.action & 0xff00 == 0x0100 || header.action == 0x0a0a {
            if self.payload.len() >= 4 {
                let old_pid = le_u32!(self.payload, 0);
                let _ = write!(out, ",\"payload\":{{\"old_pid\":{old_pid}}}");
            }
        } else if self.payload.len() >= 48 {
            let args: [u64; 6] = std::array::from_fn(|i| le_u64!(self.payload, i * 8));
            let state_flags = le_u32!(self.payload, 48);
            let _ = write!(
                out,
                ",\"payload\":{{\"args\":[{},{},{},{},{},{}],\"state_flags\":{}}}",
                args[0], args[1], args[2], args[3], args[4], args[5], state_flags
            );
        } else {
            let _ = write!(out, ",\"payload\":{{\"hex\":\"{}\"}}", hex(self.payload));
        }

        out.push_str(",\"tlv\":[");
        for (index, tlv) in self.tlvs.iter().enumerate() {
            if index != 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"type\":{},\"name\":\"{}\"",
                tlv.tlv_type,
                tlv_name(tlv.tlv_type)
            );
            match tlv.tlv_type {
                TLV_PATH | TLV_EXE | TLV_ARGV | TLV_ENV | TLV_KEYVAL => {
                    if let Some(value) = tlv.as_string() {
                        let _ = write!(out, ",\"value\":\"{}\"", json_escape(&value));
                    } else {
                        out.push_str(",\"value\":\"\"");
                    }
                }
                TLV_BUF | TLV_PARCEL => {
                    let _ = write!(
                        out,
                        ",\"encoding\":\"base64\",\"value\":\"{}\"",
                        base64(tlv.data)
                    );
                }
                _ => {
                    let _ = write!(out, ",\"hex\":\"{}\"", hex(tlv.data));
                }
            }
            out.push('}');
        }
        out.push_str("]}");
        out
    }
}

pub fn hex(data: &[u8]) -> String {
    let mut output = String::with_capacity(data.len() * 2);
    for byte in data {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

pub fn base64(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(data.len().div_ceil(3) * 4);

    for chunk in data.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        output.push(TABLE[(first >> 2) as usize] as char);
        output.push(TABLE[((first & 0x03) << 4 | second >> 4) as usize] as char);
        if chunk.len() > 1 {
            output.push(TABLE[((second & 0x0f) << 2 | third >> 6) as usize] as char);
        } else {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(TABLE[(third & 0x3f) as usize] as char);
        } else {
            output.push('=');
        }
    }
    output
}

pub fn json_escape(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            ch if ch.is_control() => {
                let _ = write!(output, "\\u{:04x}", ch as u32);
            }
            ch => output.push(ch),
        }
    }
    output
}

pub const EVENTS: &[(&str, u32)] = &[
    ("exec", 1 << 0),
    ("file", 1 << 1),
    ("reg", 1 << 2),
    ("proc", 1 << 3),
    ("net", 1 << 4),
    ("ipc", 1 << 5),
    ("mem", 1 << 6),
    ("kernel", 1 << 7),
    ("sec", 1 << 8),
    ("behavior", 1 << 9),
    ("mount", 1 << 10),
    ("syscall", 1 << 11),
];

pub fn event_mask(names: &[&str]) -> Option<u32> {
    let mut mask = 0;
    for name in names {
        let bit = EVENTS
            .iter()
            .find_map(|(candidate, bit)| candidate.eq_ignore_ascii_case(name).then_some(*bit))?;
        mask |= bit;
    }
    Some(mask)
}

pub const DEFAULT_ACTIONS: &[&str] = &[
    "EXEC_CREATE",
    "EXEC_DESTROY",
    "EXEC_IMAGE",
    "EXEC_THREAD_CREATE",
    "EXEC_THREAD_EXIT",
    "FILE_TOUCH",
    "FILE_OPEN",
    "FILE_READ",
    "FILE_WRITE",
    "FILE_READDIR",
    "FILE_REMOVE",
    "FILE_RENAME",
    "FILE_TRUNCATE",
    "FILE_STAT",
    "FILE_ACCESS",
    "FILE_MMAP",
    "FILE_FSYNC",
    "FILE_FALLOCATE",
    "FILE_COPY_RANGE",
    "FILE_UTIMES",
    "FILE_FLOCK",
    "FILE_FCNTL",
    "FILE_IOCTL",
    "FILE_CLOSE",
    "FILE_DUP",
    "FILE_CHMOD",
    "FILE_CHOWN",
    "FILE_LINK",
    "FILE_SYMLINK",
    "FILE_MKDIR",
    "FILE_RMDIR",
    "FILE_MKNOD",
    "FILE_SETXATTR",
    "FILE_GETXATTR",
    "FILE_LISTXATTR",
    "FILE_REMOVEXATTR",
    "FILE_OPEN_BY_HANDLE",
    "FILE_WATCH",
    "PROC_SETUID",
    "PROC_SETGID",
    "PROC_SETRESUID",
    "PROC_SETRESGID",
    "PROC_SETFSUID",
    "PROC_SETFSGID",
    "PROC_CAPSET",
    "PROC_PRCTL",
    "PROC_SECCOMP",
    "PROC_PERSONALITY",
    "PROC_PTRACE",
    "PROC_VM_READ",
    "PROC_VM_WRITE",
    "PROC_PIDFD_OPEN",
    "PROC_PIDFD_GETFD",
    "PROC_KILL",
    "PROC_WAIT",
    "PROC_SETPRIORITY",
    "PROC_SCHED",
    "PROC_UNSHARE",
    "PROC_SETNS",
    "PROC_KCMP",
    "PROC_PROC_MEM_OPEN",
    "NET_SOCKET",
    "NET_BIND",
    "NET_LISTEN",
    "NET_CONNECT",
    "NET_ACCEPT",
    "NET_SENDTO",
    "NET_RECVFROM",
    "NET_SENDMSG",
    "NET_RECVMSG",
    "NET_SHUTDOWN",
    "NET_SETSOCKOPT",
    "NET_GETSOCKOPT",
    "NET_GETPEERNAME",
    "NET_GETSOCKNAME",
    "IPC_PIPE",
    "IPC_BINDER_TX",
    "IPC_BINDER_REPLY",
    "IPC_SHM",
    "IPC_EVENTFD",
    "IPC_TIMERFD",
    "IPC_SIGNALFD",
    "MEM_MMAP",
    "MEM_MUNMAP",
    "MEM_MPROTECT",
    "MEM_MREMAP",
    "MEM_BRK",
    "MEM_MADVISE",
    "MEM_MEMFD_CREATE",
    "MEM_USERFAULTFD",
    "MEM_MLOCK",
    "KERNEL_MODULE_LOAD",
    "KERNEL_MODULE_UNLOAD",
    "SEC_KEYCTL",
    "BEH_SHELL_SPAWN",
    "SYSCALL_RAW",
];

pub const DEFAULT_SYSCALLS: &[&str] = &[
    "openat",
    "openat2",
    "newfstatat",
    "statx",
    "faccessat",
    "faccessat2",
    "readlinkat",
    "getdents64",
    "execve",
    "execveat",
    "mmap",
    "mprotect",
    "munmap",
    "mremap",
    "brk",
    "madvise",
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "kill",
    "tgkill",
    "prctl",
    "seccomp",
    "capset",
    "setuid",
    "setgid",
    "setresuid",
    "setresgid",
    "setfsuid",
    "setfsgid",
    "unshare",
    "setns",
    "socket",
    "socketpair",
    "bind",
    "listen",
    "connect",
    "accept",
    "accept4",
    "sendto",
    "recvfrom",
    "sendmsg",
    "recvmsg",
    "shutdown",
    "setsockopt",
    "getsockopt",
    "getpeername",
    "getsockname",
    "read",
    "readv",
    "pread64",
    "preadv",
    "preadv2",
    "write",
    "writev",
    "pwrite64",
    "pwritev",
    "pwritev2",
    "close",
    "dup",
    "dup3",
    "fcntl",
    "ioctl",
    "fsync",
    "fdatasync",
    "sync_file_range",
    "fallocate",
    "copy_file_range",
    "sendfile",
    "splice",
    "utimensat",
    "flock",
    "unlinkat",
    "renameat",
    "renameat2",
    "truncate",
    "ftruncate",
    "fchmodat",
    "fchownat",
    "mkdirat",
    "mknodat",
    "linkat",
    "symlinkat",
    "setxattr",
    "lsetxattr",
    "fsetxattr",
    "getxattr",
    "lgetxattr",
    "fgetxattr",
    "listxattr",
    "llistxattr",
    "flistxattr",
    "removexattr",
    "lremovexattr",
    "fremovexattr",
    "pipe2",
    "eventfd2",
    "timerfd_create",
    "signalfd4",
    "memfd_create",
    "userfaultfd",
    "mlock",
    "mlock2",
    "munlock",
    "shmget",
    "shmat",
    "shmdt",
    "shmctl",
    "init_module",
    "finit_module",
    "delete_module",
    "keyctl",
    "add_key",
    "request_key",
    "statfs",
    "open_by_handle_at",
    "inotify_add_watch",
    "pidfd_open",
    "pidfd_getfd",
    "kcmp",
    "wait4",
    "waitid",
    "setpriority",
    "sched_setscheduler",
    "sched_setaffinity",
    "uname",
    "getrandom",
    "clock_gettime",
];

pub const SYSCALLS: &[(&str, u16)] = &[
    ("setxattr", 5),
    ("lsetxattr", 6),
    ("fsetxattr", 7),
    ("getxattr", 8),
    ("lgetxattr", 9),
    ("fgetxattr", 10),
    ("listxattr", 11),
    ("llistxattr", 12),
    ("flistxattr", 13),
    ("removexattr", 14),
    ("lremovexattr", 15),
    ("fremovexattr", 16),
    ("eventfd2", 19),
    ("dup", 23),
    ("dup3", 24),
    ("fcntl", 25),
    ("inotify_add_watch", 27),
    ("ioctl", 29),
    ("flock", 32),
    ("mknodat", 33),
    ("mkdirat", 34),
    ("unlinkat", 35),
    ("symlinkat", 36),
    ("linkat", 37),
    ("renameat", 38),
    ("statfs", 43),
    ("truncate", 45),
    ("ftruncate", 46),
    ("fallocate", 47),
    ("faccessat", 48),
    ("fchmod", 52),
    ("fchmodat", 53),
    ("fchownat", 54),
    ("fchown", 55),
    ("openat", 56),
    ("close", 57),
    ("pipe2", 59),
    ("getdents64", 61),
    ("read", 63),
    ("write", 64),
    ("readv", 65),
    ("writev", 66),
    ("pread64", 67),
    ("pwrite64", 68),
    ("preadv", 69),
    ("pwritev", 70),
    ("sendfile", 71),
    ("signalfd4", 74),
    ("splice", 76),
    ("readlinkat", 78),
    ("newfstatat", 79),
    ("fstat", 80),
    ("fsync", 82),
    ("fdatasync", 83),
    ("sync_file_range", 84),
    ("timerfd_create", 85),
    ("utimensat", 88),
    ("capset", 91),
    ("personality", 92),
    ("waitid", 95),
    ("unshare", 97),
    ("init_module", 105),
    ("delete_module", 106),
    ("clock_gettime", 113),
    ("ptrace", 117),
    ("sched_setscheduler", 119),
    ("sched_setaffinity", 122),
    ("kill", 129),
    ("tkill", 130),
    ("tgkill", 131),
    ("setpriority", 140),
    ("setregid", 143),
    ("setgid", 144),
    ("setreuid", 145),
    ("setuid", 146),
    ("setresuid", 147),
    ("setresgid", 149),
    ("setfsuid", 151),
    ("setfsgid", 152),
    ("uname", 160),
    ("prctl", 167),
    ("socket", 198),
    ("socketpair", 199),
    ("bind", 200),
    ("listen", 201),
    ("accept", 202),
    ("connect", 203),
    ("getsockname", 204),
    ("getpeername", 205),
    ("sendto", 206),
    ("recvfrom", 207),
    ("setsockopt", 208),
    ("getsockopt", 209),
    ("shutdown", 210),
    ("sendmsg", 211),
    ("recvmsg", 212),
    ("brk", 214),
    ("munmap", 215),
    ("mremap", 216),
    ("add_key", 217),
    ("request_key", 218),
    ("keyctl", 219),
    ("execve", 221),
    ("mmap", 222),
    ("mprotect", 226),
    ("mlock", 228),
    ("munlock", 229),
    ("madvise", 233),
    ("accept4", 242),
    ("wait4", 260),
    ("name_to_handle_at", 264),
    ("open_by_handle_at", 265),
    ("setns", 268),
    ("sendmmsg", 269),
    ("process_vm_readv", 270),
    ("process_vm_writev", 271),
    ("kcmp", 272),
    ("finit_module", 273),
    ("renameat2", 276),
    ("seccomp", 277),
    ("getrandom", 278),
    ("memfd_create", 279),
    ("execveat", 281),
    ("userfaultfd", 282),
    ("mlock2", 284),
    ("copy_file_range", 285),
    ("preadv2", 286),
    ("pwritev2", 287),
    ("statx", 291),
    ("pidfd_open", 434),
    ("openat2", 437),
    ("pidfd_getfd", 438),
    ("faccessat2", 439),
    ("shmget", 194),
    ("shmat", 196),
    ("shmdt", 197),
    ("shmctl", 195),
];

pub fn lookup_syscall(name: &str) -> Option<u16> {
    if let Some(number) = name.strip_prefix("nr:") {
        return number.parse().ok();
    }
    SYSCALLS
        .iter()
        .find_map(|(candidate, number)| candidate.eq_ignore_ascii_case(name).then_some(*number))
}

pub fn syscall_mask_hex(names: &[&str]) -> Result<String, String> {
    let mut words = [0u64; 8];
    for name in names {
        let number = lookup_syscall(name).ok_or_else(|| format!("unknown syscall: {name}"))?;
        if number >= 512 {
            return Err(format!("syscall number out of range: {name}"));
        }
        words[(number / 64) as usize] |= 1u64 << (number % 64);
    }

    let mut output = String::with_capacity(128);
    for word in words.iter().rev() {
        let _ = write!(output, "{word:016x}");
    }
    Ok(output)
}

pub const ACTIONS: &[(u16, &str)] = &[
    (0x0101, "EXEC_CREATE"),
    (0x0102, "EXEC_DESTROY"),
    (0x0103, "EXEC_IMAGE"),
    (0x0104, "EXEC_MODULE_LOAD"),
    (0x0105, "EXEC_MODULE_UNLOAD"),
    (0x0106, "EXEC_THREAD_CREATE"),
    (0x0107, "EXEC_THREAD_EXIT"),
    (0x0108, "EXEC_SCRIPT"),
    (0x0201, "FILE_TOUCH"),
    (0x0202, "FILE_OPEN"),
    (0x0203, "FILE_READ"),
    (0x0204, "FILE_WRITE"),
    (0x0205, "FILE_MODIFIED"),
    (0x0206, "FILE_READDIR"),
    (0x0207, "FILE_REMOVE"),
    (0x0208, "FILE_RENAME"),
    (0x0209, "FILE_TRUNCATE"),
    (0x020a, "FILE_CHMOD"),
    (0x020b, "FILE_CHOWN"),
    (0x020c, "FILE_SETSEC"),
    (0x020d, "FILE_LINK"),
    (0x020e, "FILE_SYMLINK"),
    (0x020f, "FILE_MKDIR"),
    (0x0210, "FILE_RMDIR"),
    (0x0211, "FILE_MKNOD"),
    (0x0212, "FILE_STAT"),
    (0x0213, "FILE_ACCESS"),
    (0x0214, "FILE_MMAP"),
    (0x0215, "FILE_FSYNC"),
    (0x0216, "FILE_FALLOCATE"),
    (0x0217, "FILE_COPY_RANGE"),
    (0x0218, "FILE_UTIMES"),
    (0x0219, "FILE_FLOCK"),
    (0x021a, "FILE_FCNTL"),
    (0x021b, "FILE_IOCTL"),
    (0x021c, "FILE_CLOSE"),
    (0x021d, "FILE_DUP"),
    (0x021e, "FILE_SETXATTR"),
    (0x021f, "FILE_GETXATTR"),
    (0x0220, "FILE_LISTXATTR"),
    (0x0221, "FILE_REMOVEXATTR"),
    (0x0222, "FILE_OPEN_BY_HANDLE"),
    (0x0223, "FILE_WATCH"),
    (0x0224, "FILE_LEASE"),
    (0x0301, "REG_PROP_SET"),
    (0x0302, "REG_PROP_DELETE"),
    (0x0303, "REG_PROP_GET"),
    (0x0304, "REG_SETTINGS_GLOBAL"),
    (0x0305, "REG_SETTINGS_SECURE"),
    (0x0306, "REG_SETTINGS_SYSTEM"),
    (0x0307, "REG_SETTINGS_DELETE"),
    (0x0308, "REG_APP_OPS"),
    (0x0309, "REG_SELINUX_BOOL"),
    (0x030a, "REG_SELINUX_POLICY"),
    (0x030b, "REG_PACKAGE_INSTALL"),
    (0x030c, "REG_PACKAGE_UNINSTALL"),
    (0x030d, "REG_PACKAGE_UPDATE"),
    (0x030e, "REG_SHARED_PREFS"),
    (0x030f, "REG_DATABASE"),
    (0x0310, "REG_SYSTEM_CONFIG"),
    (0x0311, "REG_DEVICE_CONFIG"),
    (0x0312, "REG_PROP_WAIT"),
    (0x0401, "PROC_SETUID"),
    (0x0402, "PROC_SETGID"),
    (0x0403, "PROC_SETRESUID"),
    (0x0404, "PROC_SETRESGID"),
    (0x0405, "PROC_SETFSUID"),
    (0x0406, "PROC_SETFSGID"),
    (0x0407, "PROC_CAPSET"),
    (0x0408, "PROC_PRCTL"),
    (0x0409, "PROC_SECCOMP"),
    (0x040a, "PROC_PERSONALITY"),
    (0x040b, "PROC_PTRACE"),
    (0x040c, "PROC_VM_READ"),
    (0x040d, "PROC_VM_WRITE"),
    (0x040e, "PROC_PIDFD_OPEN"),
    (0x040f, "PROC_PIDFD_GETFD"),
    (0x0410, "PROC_KILL"),
    (0x0411, "PROC_WAIT"),
    (0x0412, "PROC_SETPRIORITY"),
    (0x0413, "PROC_SCHED"),
    (0x0414, "PROC_UNSHARE"),
    (0x0415, "PROC_SETNS"),
    (0x0416, "PROC_KCMP"),
    (0x0417, "PROC_PROC_MEM_OPEN"),
    (0x0418, "PROC_CRED_COMMIT"),
    (0x0419, "PROC_NAMESPACE_CHANGE"),
    (0x041a, "PROC_COREDUMP"),
    (0x0501, "NET_SOCKET"),
    (0x0502, "NET_BIND"),
    (0x0503, "NET_LISTEN"),
    (0x0504, "NET_CONNECT"),
    (0x0505, "NET_ACCEPT"),
    (0x0506, "NET_SENDTO"),
    (0x0507, "NET_RECVFROM"),
    (0x0508, "NET_SENDMSG"),
    (0x0509, "NET_RECVMSG"),
    (0x050a, "NET_SHUTDOWN"),
    (0x050b, "NET_CLOSE"),
    (0x050c, "NET_SETSOCKOPT"),
    (0x050d, "NET_GETSOCKOPT"),
    (0x050e, "NET_GETPEERNAME"),
    (0x050f, "NET_GETSOCKNAME"),
    (0x0510, "NET_NETLINK_SEND"),
    (0x0511, "NET_NETLINK_RECV"),
    (0x0512, "NET_DNS_QUERY"),
    (0x0513, "NET_RAW_PACKET"),
    (0x0514, "NET_VSOCK"),
    (0x0601, "IPC_BINDER_TX"),
    (0x0602, "IPC_BINDER_REPLY"),
    (0x0603, "IPC_BINDER_NODE"),
    (0x0604, "IPC_PIPE"),
    (0x0605, "IPC_FIFO"),
    (0x0606, "IPC_UNIX_STREAM"),
    (0x0607, "IPC_UNIX_DGRAM"),
    (0x0608, "IPC_MEMFD"),
    (0x0609, "IPC_ASHMEM"),
    (0x060a, "IPC_SHM"),
    (0x060b, "IPC_SIGNAL"),
    (0x060c, "IPC_EVENTFD"),
    (0x060d, "IPC_TIMERFD"),
    (0x060e, "IPC_SIGNALFD"),
    (0x0701, "MEM_MMAP"),
    (0x0702, "MEM_MUNMAP"),
    (0x0703, "MEM_MPROTECT"),
    (0x0704, "MEM_MREMAP"),
    (0x0705, "MEM_BRK"),
    (0x0706, "MEM_MADVISE"),
    (0x0707, "MEM_MEMFD_CREATE"),
    (0x0708, "MEM_USERFAULTFD"),
    (0x0709, "MEM_REMAP_FILE_PAGES"),
    (0x070a, "MEM_MLOCK"),
    (0x0801, "KERNEL_MODULE_LOAD"),
    (0x0802, "KERNEL_MODULE_UNLOAD"),
    (0x0803, "KERNEL_KPROBE_REG"),
    (0x0804, "KERNEL_KPROBE_UNREG"),
    (0x0805, "KERNEL_TEXT_PATCH"),
    (0x0806, "KERNEL_KALLSYMS_LOOKUP"),
    (0x0807, "KERNEL_SET_MEMORY"),
    (0x0808, "KERNEL_DEBUGFS_ACCESS"),
    (0x0809, "KERNEL_TRACEFS_ACCESS"),
    (0x080a, "KERNEL_UEVENT"),
    (0x080b, "KERNEL_SYSCALL_TABLE_PATCH"),
    (0x080c, "KERNEL_LSM_HOOK_PATCH"),
    (0x0901, "SEC_SELINUX_DENIAL"),
    (0x0902, "SEC_SELINUX_ENFORCE"),
    (0x0903, "SEC_SELINUX_LOAD"),
    (0x0904, "SEC_CAPSET"),
    (0x0905, "SEC_KEYCTL"),
    (0x0906, "SEC_SECCOMP"),
    (0x0907, "SEC_NAMESPACE"),
    (0x0908, "SEC_LSM_HOOK"),
    (0x0909, "SEC_CRED_COMMIT"),
    (0x090a, "SEC_PTRACE_ACCESS"),
    (0x0a01, "BEH_ROOT_PROBE"),
    (0x0a02, "BEH_MOUNT_PROBE"),
    (0x0a03, "BEH_INJECTION_PROBE"),
    (0x0a04, "BEH_ANTI_DEBUG"),
    (0x0a05, "BEH_ENV_PROBE"),
    (0x0a06, "BEH_PACKAGE_ENUM"),
    (0x0a07, "BEH_PROPERTY_PROBE"),
    (0x0a08, "BEH_EMULATOR_PROBE"),
    (0x0a09, "BEH_NETWORK_PROBE"),
    (0x0a0a, "BEH_SHELL_SPAWN"),
    (0x0a0b, "BEH_DEX_MEMORY"),
    (0x0a0c, "BEH_RULE_MATCH"),
    (0x0b01, "MOUNT_MOUNT"),
    (0x0b02, "MOUNT_UMOUNT"),
    (0x0b03, "MOUNT_MOVE"),
    (0x0b04, "MOUNT_FSMOUNT"),
    (0x0b05, "MOUNT_OPEN_TREE"),
    (0x0b06, "MOUNT_SETATTR"),
    (0x0b07, "MOUNT_NAMESPACE_CREATE"),
    (0x0b08, "MOUNT_NAMESPACE_SET"),
    (0x0c01, "SYSCALL_RAW"),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_header(action: u16, tail_len: u32) -> Vec<u8> {
        sample_header_with_flags(action, tail_len, 0)
    }

    fn sample_header_with_flags(action: u16, tail_len: u32, flags: u32) -> Vec<u8> {
        let mut data = vec![0u8; HDR_LEN + 56];
        data[0..4].copy_from_slice(&ABI_MAGIC.to_le_bytes());
        data[4..6].copy_from_slice(&ABI_VERSION.to_le_bytes());
        data[6..8].copy_from_slice(&(HDR_LEN as u16).to_le_bytes());
        data[8..10].copy_from_slice(&2u16.to_le_bytes());
        data[10..12].copy_from_slice(&action.to_le_bytes());
        data[12..16].copy_from_slice(&flags.to_le_bytes());
        data[16..24].copy_from_slice(&42u64.to_le_bytes());
        data[24..32].copy_from_slice(&99u64.to_le_bytes());
        data[72..76].copy_from_slice(&tail_len.to_le_bytes());
        data[76..78].copy_from_slice(&1u16.to_le_bytes());
        data[80..83].copy_from_slice(b"app");
        data
    }

    #[test]
    fn parses_header_and_syscall_payload() {
        let data = sample_header(0x0202, 0);
        let event = Event::parse(&data).unwrap();
        assert_eq!(event.header.action, 0x0202);
        assert_eq!(event.header.comm, "app");
        assert_eq!(event.payload.len(), 56);
        assert_eq!(event.consumed, HDR_LEN + 56);
    }

    #[test]
    fn parses_path_tlv() {
        let mut data = sample_header(0x0202, 12);
        data.extend_from_slice(&[1, 0, 12, 0]);
        data.extend_from_slice(b"/su\0\0\0\0\0");
        let event = Event::parse(&data).unwrap();
        assert_eq!(event.first_path().as_deref(), Some("/su"));
    }

    #[test]
    fn accepts_unknown_tlv() {
        let mut data = sample_header(0x0202, 8);
        data.extend_from_slice(&[0x77, 0x77, 8, 0]);
        data.extend_from_slice(b"test");
        let event = Event::parse(&data).unwrap();
        assert_eq!(event.tlvs.len(), 1);
        assert_eq!(event.tlvs[0].tlv_type, 0x7777);
    }

    #[test]
    fn rejects_malformed_tlv() {
        let mut data = sample_header(0x0202, 6);
        data.extend_from_slice(&[1, 0, 6, 0, 0, 0]);
        assert!(matches!(Event::parse(&data), Err(Error::BadTlv)));
    }

    #[test]
    fn rejects_truncated_record() {
        let mut data = sample_header(0x0202, 0);
        data.truncate(HDR_LEN + 40);
        assert!(matches!(
            Event::parse(&data),
            Err(Error::ShortRecord { .. })
        ));
    }

    #[test]
    fn parses_proc_payload() {
        let mut data = sample_header(0x0101, 0);
        data.truncate(HDR_LEN + 8);
        data[HDR_LEN..HDR_LEN + 4].copy_from_slice(&77u32.to_le_bytes());
        let event = Event::parse(&data).unwrap();
        assert_eq!(event.payload.len(), 8);
        assert_eq!(event.header.action, 0x0101);
    }

    #[test]
    fn parses_semantic_file_payload() {
        let mut data = sample_header_with_flags(0x0202, 0, EVF_SEMANTIC);
        data.truncate(HDR_LEN + 40);
        data[HDR_LEN..HDR_LEN + 8].copy_from_slice(&7u64.to_le_bytes());
        let event = Event::parse(&data).unwrap();
        assert_eq!(event.payload.len(), 40);
        assert_eq!(event.header.flags & EVF_SEMANTIC, EVF_SEMANTIC);
        assert!(event.to_json().contains("\"dev\":7"));
    }

    #[test]
    fn default_syscalls_resolve() {
        syscall_mask_hex(DEFAULT_SYSCALLS).unwrap();
    }

    #[test]
    fn rejects_bad_magic() {
        let mut data = sample_header(0x0202, 0);
        data[0] = 0;
        assert!(matches!(Event::parse(&data), Err(Error::BadMagic(_))));
    }

    #[test]
    fn rejects_unknown_action_without_crashing() {
        let data = sample_header(0xffff, 0);
        assert!(matches!(
            Event::parse(&data),
            Err(Error::UnknownAction(0xffff))
        ));
    }

    #[test]
    fn encodes_base64_content() {
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"f"), "Zg==");
    }

    #[test]
    fn renders_content_tlv_as_base64() {
        let mut data = sample_header(0x0203, 8);
        data.extend_from_slice(&[6, 0, 8, 0]);
        data.extend_from_slice(b"test");
        let event = Event::parse(&data).unwrap();
        assert!(event.to_json().contains("dGVzdA=="));
    }

    #[test]
    fn builds_arm64_syscall_mask() {
        let mask = syscall_mask_hex(&["openat", "read"]).unwrap();
        assert_eq!(mask.len(), 128);
        assert!(mask.ends_with("8100000000000000"));
    }
}
