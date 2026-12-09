// SPDX-License-Identifier: GPL-2.0-only

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use argus_abi::{json_escape, Event};

const AT_FDCWD: i64 = -100;
const CACHE_TTL: Duration = Duration::from_secs(2);
const MAX_MOUNTS: usize = 256;
const MAX_CMDLINE: usize = 64;

#[derive(Debug, Clone)]
struct MountInfo {
    mnt_id: u32,
    mount_point: String,
    fs_type: String,
    source: String,
}

#[derive(Debug, Clone)]
struct ProcessInfo {
    starttime: u64,
    ppid: u32,
    uid: u32,
    gid: u32,
    comm: String,
    exe: Option<String>,
    selinux: Option<String>,
    mnt_ns: Option<String>,
    seccomp: Option<u32>,
    no_new_privs: Option<bool>,
    cmdline: Vec<String>,
    mounts: Vec<MountInfo>,
    refreshed_at: Instant,
}

pub struct Enricher {
    cache: HashMap<u32, ProcessInfo>,
    packages: HashMap<u32, Vec<String>>,
    package_path: PathBuf,
    packages_refreshed_at: Instant,
}

#[derive(Debug, Clone)]
pub struct ProcessSnapshot {
    pub starttime: u64,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub comm: String,
    pub exe: Option<String>,
    pub selinux: Option<String>,
}

impl Enricher {
    pub fn new(package_path: Option<PathBuf>) -> Self {
        let package_path =
            package_path.unwrap_or_else(|| PathBuf::from("/data/system/packages.list"));
        let packages = load_packages(&package_path);
        Self {
            cache: HashMap::new(),
            packages,
            package_path,
            packages_refreshed_at: Instant::now(),
        }
    }

    pub fn enrich(&mut self, event: &Event<'_>) -> String {
        if self.packages_refreshed_at.elapsed() >= Duration::from_secs(60) {
            self.packages = load_packages(&self.package_path);
            self.packages_refreshed_at = Instant::now();
        }

        let force = matches!(event.header.action, 0x0101 | 0x0103 | 0x0106);
        self.refresh_process(event.header.tgid, force);

        let process = self.cache.get(&event.header.tgid);
        let packages = self
            .packages
            .get(&event.header.uid)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut extras = Vec::new();

        if let Some(process) = process {
            extras.push(format!("\"process\":{}", process_to_json(process)));
            if !packages.is_empty() {
                extras.push(format!(
                    "\"packages\":[{}]",
                    packages
                        .iter()
                        .map(|name| format!("\"{}\"", json_escape(name)))
                        .collect::<Vec<_>>()
                        .join(",")
                ));
            }
            if let Some(path) = resolve_path(event) {
                extras.push(format!("\"resolved_path\":\"{}\"", json_escape(&path)));
            }
            if let Some(mnt_id) = event.semantic_mnt_id() {
                if let Some(mount) = process.mounts.iter().find(|m| m.mnt_id as u64 == mnt_id) {
                    extras.push(format!("\"mount\":{}", mount_to_json(mount)));
                }
            }
        }

        if matches!(event.header.action, 0x0102 | 0x0107) {
            self.cache.remove(&event.header.tgid);
        }

        extras.join(",")
    }

    pub fn snapshot(&self, tgid: u32) -> Option<ProcessSnapshot> {
        self.cache.get(&tgid).map(|process| ProcessSnapshot {
            starttime: process.starttime,
            ppid: process.ppid,
            uid: process.uid,
            gid: process.gid,
            comm: process.comm.clone(),
            exe: process.exe.clone(),
            selinux: process.selinux.clone(),
        })
    }

    fn refresh_process(&mut self, tgid: u32, force: bool) {
        if self.cache.len() > 1024 {
            self.cache.clear();
        }
        let refresh = force
            || self
                .cache
                .get(&tgid)
                .map(|process| process.refreshed_at.elapsed() >= CACHE_TTL)
                .unwrap_or(true);
        if !refresh {
            return;
        }
        if let Some(process) = read_process(tgid) {
            self.cache.insert(tgid, process);
        }
    }
}

fn process_to_json(process: &ProcessInfo) -> String {
    let mut output = String::with_capacity(512);
    output.push('{');
    output.push_str(&format!("\"starttime\":{}", process.starttime));
    output.push_str(&format!(",\"ppid\":{}", process.ppid));
    output.push_str(&format!(",\"uid\":{}", process.uid));
    output.push_str(&format!(",\"gid\":{}", process.gid));
    output.push_str(&format!(",\"comm\":\"{}\"", json_escape(&process.comm)));
    if let Some(exe) = &process.exe {
        output.push_str(&format!(",\"exe\":\"{}\"", json_escape(exe)));
    }
    if let Some(selinux) = &process.selinux {
        output.push_str(&format!(",\"selinux\":\"{}\"", json_escape(selinux)));
    }
    if let Some(mnt_ns) = &process.mnt_ns {
        output.push_str(&format!(",\"mnt_ns\":\"{}\"", json_escape(mnt_ns)));
    }
    if let Some(seccomp) = process.seccomp {
        output.push_str(&format!(",\"seccomp\":{seccomp}"));
    }
    if let Some(no_new_privs) = process.no_new_privs {
        output.push_str(&format!(",\"no_new_privs\":{no_new_privs}"));
    }
    output.push_str(",\"cmdline\":[");
    output.push_str(
        &process
            .cmdline
            .iter()
            .map(|arg| format!("\"{}\"", json_escape(arg)))
            .collect::<Vec<_>>()
            .join(","),
    );
    output.push(']');
    output.push_str(&format!(",\"mount_count\":{}", process.mounts.len()));
    output.push('}');
    output
}

fn mount_to_json(mount: &MountInfo) -> String {
    format!(
        "{{\"mnt_id\":{},\"mount_point\":\"{}\",\"fs_type\":\"{}\",\"source\":\"{}\"}}",
        mount.mnt_id,
        json_escape(&mount.mount_point),
        json_escape(&mount.fs_type),
        json_escape(&mount.source)
    )
}

fn read_process(tgid: u32) -> Option<ProcessInfo> {
    let stat = fs::read_to_string(format!("/proc/{tgid}/stat")).ok()?;
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    if close <= open {
        return None;
    }
    let comm = stat[open + 1..close].to_string();
    let fields = stat[close + 1..].split_whitespace().collect::<Vec<_>>();
    let ppid = fields.get(1)?.parse().ok()?;
    let starttime = fields.get(19)?.parse().ok()?;

    let status = fs::read_to_string(format!("/proc/{tgid}/status")).ok()?;
    let uid = status_value(&status, "Uid:").and_then(|value| value.parse().ok())?;
    let gid = status_value(&status, "Gid:").and_then(|value| value.parse().ok())?;
    let seccomp = status_value(&status, "Seccomp:").and_then(|value| value.parse().ok());
    let no_new_privs = status_value(&status, "NoNewPrivs:")
        .and_then(|value| value.parse::<u8>().ok())
        .map(|value| value != 0);

    let exe = fs::read_link(format!("/proc/{tgid}/exe"))
        .ok()
        .map(|path| path.to_string_lossy().into_owned());
    let selinux = fs::read_to_string(format!("/proc/{tgid}/attr/current"))
        .ok()
        .map(|value| value.trim_end_matches('\n').to_string());
    let mnt_ns = fs::read_link(format!("/proc/{tgid}/ns/mnt"))
        .ok()
        .map(|path| path.to_string_lossy().into_owned());

    let cmdline = fs::read(format!("/proc/{tgid}/cmdline"))
        .ok()
        .map(|data| {
            data.split(|byte| *byte == 0)
                .filter(|part| !part.is_empty())
                .take(MAX_CMDLINE)
                .map(|part| String::from_utf8_lossy(part).into_owned())
                .collect()
        })
        .unwrap_or_default();
    let mounts = read_mounts(tgid);

    Some(ProcessInfo {
        starttime,
        ppid,
        uid,
        gid,
        comm,
        exe,
        selinux,
        mnt_ns,
        seccomp,
        no_new_privs,
        cmdline,
        mounts,
        refreshed_at: Instant::now(),
    })
}

fn status_value<'a>(status: &'a str, key: &str) -> Option<&'a str> {
    status
        .lines()
        .find_map(|line| line.strip_prefix(key))
        .and_then(|rest| rest.split_whitespace().next())
}

fn read_mounts(tgid: u32) -> Vec<MountInfo> {
    let Ok(data) = fs::read_to_string(format!("/proc/{tgid}/mountinfo")) else {
        return Vec::new();
    };
    let mut mounts = Vec::new();

    for line in data.lines().take(MAX_MOUNTS) {
        let parts = line.split_whitespace().collect::<Vec<_>>();
        if parts.len() < 7 {
            continue;
        }
        let Some(separator) = parts.iter().position(|part| *part == "-") else {
            continue;
        };
        if separator + 2 >= parts.len() {
            continue;
        }
        let Ok(mnt_id) = parts[0].parse() else {
            continue;
        };
        mounts.push(MountInfo {
            mnt_id,
            mount_point: unescape_mountinfo(parts[4]),
            fs_type: parts[separator + 1].to_string(),
            source: unescape_mountinfo(parts[separator + 2]),
        });
    }
    mounts
}

fn unescape_mountinfo(value: &str) -> String {
    value
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

fn load_packages(path: &Path) -> HashMap<u32, Vec<String>> {
    let mut packages: HashMap<u32, Vec<String>> = HashMap::new();
    let Ok(data) = fs::read_to_string(path) else {
        return packages;
    };

    for line in data.lines() {
        let mut fields = line.split_whitespace();
        let Some(name) = fields.next() else {
            continue;
        };
        let Some(uid) = fields.next().and_then(|value| value.parse().ok()) else {
            continue;
        };
        packages.entry(uid).or_default().push(name.to_string());
    }
    packages
}

fn resolve_path(event: &Event<'_>) -> Option<String> {
    let path = event.first_path()?;
    if path.starts_with('/') {
        return Some(normalize_path("/", &path));
    }
    if path.is_empty() {
        return None;
    }

    let args = event.syscall_args();
    let dirfd =
        args.and_then(|args| dirfd_index(event.header.syscall_nr).map(|index| args[index] as i64));
    let base = match dirfd {
        Some(fd) if fd == AT_FDCWD => {
            fs::read_link(format!("/proc/{}/cwd", event.header.tgid)).ok()
        }
        Some(fd) if fd >= 0 => fs::read_link(format!("/proc/{}/fd/{fd}", event.header.tgid)).ok(),
        _ => fs::read_link(format!("/proc/{}/cwd", event.header.tgid)).ok(),
    }?;
    Some(normalize_path(&base.to_string_lossy(), &path))
}

fn dirfd_index(syscall_nr: u32) -> Option<usize> {
    match syscall_nr {
        56 | 437 | 79 | 291 | 48 | 439 | 78 | 35 | 34 | 33 | 53 | 54 | 88 | 281 | 38 | 276 | 37 => {
            Some(0)
        }
        36 => Some(1),
        _ => None,
    }
}

fn normalize_path(base: &str, path: &str) -> String {
    let combined = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("{base}/{path}")
    };
    let mut parts = Vec::new();

    for part in combined.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    format!("/{}", parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::normalize_path;

    #[test]
    fn normalizes_paths_without_following_symlinks() {
        assert_eq!(
            normalize_path("/data/app", "../data/local/tmp"),
            "/data/data/local/tmp"
        );
        assert_eq!(
            normalize_path("/", "/system/bin/../lib/libc.so"),
            "/system/lib/libc.so"
        );
        assert_eq!(normalize_path("/data", "./x//y"), "/data/x/y");
    }
}
