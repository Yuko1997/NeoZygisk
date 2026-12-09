// SPDX-License-Identifier: GPL-2.0-only

use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use argus_abi::{lookup_action, ACTIONS, DEFAULT_ACTIONS, DEFAULT_SYSCALLS, EVENTS, SYSCALLS};

const DEFAULT_CTL: &str = "/proc/argusdroid_ctl";

fn usage(program: &str) -> String {
    format!(
        "Usage: {program} [--ctl PATH] <command> [args]\n\
         \n\
         Commands:\n\
           status | stats              show control state and counters\n\
           start [options]             configure and start capture\n\
           stop                        stop capture\n\
           reset                       reset configuration (must be stopped)\n\
           clear                       clear rings, counters and syscall state\n\
           uid add|del <uid>|clear\n\
           pid add|del <pid>|clear\n\
           event mask <names|hex>\n\
           syscall mask <names|hex> [compat <names|hex>]\n\
           action on|off <name|id>|clear\n\
           path add|del <prefix>|clear\n\
           flags <names|hex>\n\
           rate <events_per_sec>\n\
           sample <1..1024>\n\
           raw <control text>\n\
           list-actions | list-events | list-syscalls\n\
         \n\
         start options:\n\
           --uids 10123[,8888]         target UIDs\n\
           --pids 1234[,5678]          optional target PIDs/TGIDs\n\
           --events exec,file,...      default: exec,file,proc,net,ipc,mem,kernel,sec,behavior,syscall\n\
           --actions default|p0|all|csv\n\
           --syscalls default|csv      arm64 syscall names or nr:123\n\
           --compat-syscalls csv\n\
           --path /prefix              repeatable\n\
           --profile metadata|full\n\
           --flags path,sockaddr       explicit capture flags\n\
           --rate N --sample N\n\
           --no-reset                  keep existing configuration first"
    )
}

fn ctl_write(ctl: &Path, command: &str) -> Result<(), String> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(ctl)
        .map_err(|error| format!("open {}: {error}", ctl.display()))?;
    file.write_all(format!("{command}\n").as_bytes())
        .map_err(|error| format!("write `{command}`: {error}"))
}

fn ctl_read(ctl: &Path) -> Result<String, String> {
    fs::read_to_string(ctl).map_err(|error| format!("read {}: {error}", ctl.display()))
}

fn parse_u32(value: &str, what: &str) -> Result<u32, String> {
    value
        .parse()
        .map_err(|_| format!("invalid {what}: {value}"))
}

fn parse_action(value: &str) -> Result<u16, String> {
    if let Some(action) = lookup_action(value) {
        return Ok(action);
    }
    if let Some(hex) = value.strip_prefix("0x") {
        return u16::from_str_radix(hex, 16).map_err(|_| format!("invalid action: {value}"));
    }
    value
        .parse()
        .map_err(|_| format!("invalid action: {value}"))
}

fn parse_event_mask(value: &str) -> Result<u32, String> {
    if let Some(hex) = value.strip_prefix("0x") {
        return u32::from_str_radix(hex, 16).map_err(|_| format!("invalid event mask: {value}"));
    }
    if value.chars().all(|ch| ch.is_ascii_hexdigit()) && value.len() <= 8 {
        return u32::from_str_radix(value, 16).map_err(|_| format!("invalid event mask: {value}"));
    }
    let names: Vec<&str> = value.split(',').filter(|part| !part.is_empty()).collect();
    argus_abi::event_mask(&names).ok_or_else(|| format!("unknown event name in {value}"))
}

fn parse_flags(value: &str) -> Result<u32, String> {
    if let Some(hex) = value.strip_prefix("0x") {
        return u32::from_str_radix(hex, 16).map_err(|_| format!("invalid flags: {value}"));
    }
    let mut flags = 0u32;
    for name in value.split(',').filter(|part| !part.is_empty()) {
        flags |= match name.to_ascii_lowercase().as_str() {
            "path" => 1 << 0,
            "argv" => 1 << 1,
            "stack" => 1 << 2,
            "sockaddr" => 1 << 3,
            "buf" => 1 << 4,
            "env" => 1 << 5,
            "binder" => 1 << 6,
            other => return Err(format!("unknown capture flag: {other}")),
        };
    }
    Ok(flags)
}

fn parse_syscall_mask(value: &str) -> Result<String, String> {
    if value.len() == 128 && value.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Ok(value.to_ascii_lowercase());
    }
    if let Some(hex) = value.strip_prefix("0x") {
        if hex.len() <= 128 && hex.chars().all(|ch| ch.is_ascii_hexdigit()) {
            return Ok(format!("{hex:0>128}").to_ascii_lowercase());
        }
    }
    let names: Vec<&str> = value.split(',').filter(|part| !part.is_empty()).collect();
    argus_abi::syscall_mask_hex(&names)
}

fn split_csv(value: &str) -> Vec<&str> {
    value.split(',').filter(|part| !part.is_empty()).collect()
}

#[derive(Debug)]
struct StartOptions {
    uids: Vec<u32>,
    pids: Vec<u32>,
    events: String,
    actions: String,
    syscalls: String,
    compat_syscalls: Option<String>,
    paths: Vec<String>,
    flags: u32,
    rate: Option<u32>,
    sample: Option<u32>,
    reset: bool,
}

fn parse_start(args: &[String]) -> Result<StartOptions, String> {
    let mut options = StartOptions {
        uids: Vec::new(),
        pids: Vec::new(),
        events: "exec,file,proc,net,ipc,mem,kernel,sec,behavior,syscall".to_string(),
        actions: "default".to_string(),
        syscalls: "default".to_string(),
        compat_syscalls: None,
        paths: Vec::new(),
        flags: 0x9,
        rate: None,
        sample: None,
        reset: true,
    };

    let mut index = 0;
    while index < args.len() {
        if args[index] == "--no-reset" {
            options.reset = false;
            index += 1;
            continue;
        }
        let value = || {
            args.get(index + 1)
                .ok_or_else(|| format!("{} requires a value", args[index]))
        };
        match args[index].as_str() {
            "--uids" => {
                let raw = value()?;
                for uid in split_csv(raw) {
                    options.uids.push(parse_u32(uid, "uid")?);
                }
            }
            "--pids" => {
                let raw = value()?;
                for pid in split_csv(raw) {
                    options.pids.push(parse_u32(pid, "pid")?);
                }
            }
            "--events" => options.events = value()?.clone(),
            "--actions" => options.actions = value()?.clone(),
            "--syscalls" => options.syscalls = value()?.clone(),
            "--compat-syscalls" => options.compat_syscalls = Some(value()?.clone()),
            "--path" => options.paths.push(value()?.clone()),
            "--paths" => {
                for path in split_csv(value()?) {
                    options.paths.push(path.to_string());
                }
            }
            "--profile" => {
                let profile = value()?.to_ascii_lowercase();
                options.flags = match profile.as_str() {
                    "metadata" => 0x9,
                    "full" => 0x19,
                    other => return Err(format!("unknown profile: {other}")),
                };
            }
            "--flags" => options.flags = parse_flags(value()?)?,
            "--rate" => options.rate = Some(parse_u32(value()?, "rate")?),
            "--sample" => options.sample = Some(parse_u32(value()?, "sample")?),
            other => return Err(format!("unknown start option: {other}")),
        }
        index += 2;
    }

    if options.uids.is_empty() && options.pids.is_empty() {
        return Err("start requires --uids or --pids".to_string());
    }
    Ok(options)
}

fn action_names(selection: &str) -> Result<Vec<&'static str>, String> {
    match selection.to_ascii_lowercase().as_str() {
        "default" | "p0" => Ok(DEFAULT_ACTIONS.to_vec()),
        "all" => Ok(ACTIONS.iter().map(|(_, name)| *name).collect()),
        _ => {
            let mut names = Vec::new();
            for part in split_csv(selection) {
                let id = parse_action(part)?;
                let name = ACTIONS
                    .iter()
                    .find_map(|(candidate, name)| (*candidate == id).then_some(*name))
                    .ok_or_else(|| format!("unknown action id: {part}"))?;
                names.push(name);
            }
            Ok(names)
        }
    }
}

fn start(ctl: &Path, args: &[String]) -> Result<(), String> {
    let options = parse_start(args)?;

    if options.reset {
        ctl_write(ctl, "reset")?;
    }
    for uid in &options.uids {
        ctl_write(ctl, &format!("uid add {uid}"))?;
    }
    for pid in &options.pids {
        ctl_write(ctl, &format!("pid add {pid}"))?;
    }

    let events = parse_event_mask(&options.events)?;
    ctl_write(ctl, &format!("event mask 0x{events:08x}"))?;

    for action in action_names(&options.actions)? {
        let id = lookup_action(action).ok_or_else(|| format!("unknown action: {action}"))?;
        ctl_write(ctl, &format!("action on 0x{id:04x}"))?;
    }

    let syscalls = args_to_mask(&options.syscalls)?;
    let compat = options
        .compat_syscalls
        .as_deref()
        .map(args_to_mask)
        .transpose()?;
    let mut command = format!("syscall mask {syscalls}");
    if let Some(compat) = compat {
        command.push_str(" compat ");
        command.push_str(&compat);
    }
    ctl_write(ctl, &command)?;

    for path in &options.paths {
        ctl_write(ctl, &format!("path add {path}"))?;
    }
    ctl_write(ctl, &format!("flags 0x{:x}", options.flags))?;
    if let Some(rate) = options.rate {
        ctl_write(ctl, &format!("rate {rate}"))?;
    }
    if let Some(sample) = options.sample {
        ctl_write(ctl, &format!("sample {sample}"))?;
    }

    ctl_write(ctl, "start")?;
    print!("{}", ctl_read(ctl)?);
    Ok(())
}

fn args_to_mask(value: &str) -> Result<String, String> {
    if value.eq_ignore_ascii_case("default") || value.eq_ignore_ascii_case("p0") {
        return argus_abi::syscall_mask_hex(DEFAULT_SYSCALLS);
    }
    if value.eq_ignore_ascii_case("all") {
        let names: Vec<&str> = SYSCALLS.iter().map(|(name, _)| *name).collect();
        return argus_abi::syscall_mask_hex(&names);
    }
    parse_syscall_mask(value)
}

fn run_command(ctl: &Path, args: &[String]) -> Result<(), String> {
    let command = args.first().map(String::as_str).ok_or("missing command")?;
    match command {
        "status" | "stats" => print!("{}", ctl_read(ctl)?),
        "start" => start(ctl, &args[1..])?,
        "stop" | "reset" | "clear" => {
            ctl_write(ctl, command)?;
        }
        "uid" | "pid" => {
            let rest = args.get(1..).ok_or("missing id operation")?.join(" ");
            if rest.is_empty() {
                return Err(format!("{command} requires add|del|clear"));
            }
            ctl_write(ctl, &format!("{command} {rest}"))?;
        }
        "event" => {
            let rest = args.get(1..).ok_or("event requires mask")?;
            if rest.first().map(String::as_str) == Some("mask") {
                let value = rest.get(1).ok_or("event mask requires a value")?;
                let mask = parse_event_mask(value)?;
                ctl_write(ctl, &format!("event mask 0x{mask:08x}"))?;
            } else {
                let mask = parse_event_mask(&rest.join(","))?;
                ctl_write(ctl, &format!("event mask 0x{mask:08x}"))?;
            }
        }
        "syscall" => {
            if args.get(1).map(String::as_str) != Some("mask") {
                return Err("syscall requires mask".to_string());
            }
            let value = args.get(2).ok_or("syscall mask requires a value")?;
            let mask = args_to_mask(value)?;
            let mut text = format!("syscall mask {mask}");
            if args.get(3).map(String::as_str) == Some("compat") {
                let compat = args.get(4).ok_or("compat mask requires a value")?;
                text.push_str(" compat ");
                text.push_str(&args_to_mask(compat)?);
            }
            ctl_write(ctl, &text)?;
        }
        "action" => {
            let op = args.get(1).ok_or("action requires on|off|clear")?;
            if op == "clear" {
                ctl_write(ctl, "action clear")?;
            } else {
                let value = args.get(2).ok_or("action requires an id or name")?;
                let id = parse_action(value)?;
                ctl_write(ctl, &format!("action {op} 0x{id:04x}"))?;
            }
        }
        "path" => {
            let rest = args
                .get(1..)
                .ok_or("path requires add|del|clear")?
                .join(" ");
            if rest.is_empty() {
                return Err("path requires add|del|clear".to_string());
            }
            ctl_write(ctl, &format!("path {rest}"))?;
        }
        "flags" => {
            let value = args.get(1).ok_or("flags requires a value")?;
            let flags = parse_flags(value)?;
            ctl_write(ctl, &format!("flags 0x{flags:x}"))?;
        }
        "rate" | "sample" => {
            let value = args.get(1).ok_or("missing numeric value")?;
            let parsed = parse_u32(value, command)?;
            ctl_write(ctl, &format!("{command} {parsed}"))?;
        }
        "raw" => {
            let text = args.get(1..).ok_or("raw requires text")?.join(" ");
            ctl_write(ctl, &text)?;
        }
        "list-actions" => {
            for (id, name) in ACTIONS {
                println!("0x{id:04x} {name}");
            }
        }
        "list-events" => {
            for (name, bit) in EVENTS {
                println!("{name:10} 0x{bit:08x}");
            }
        }
        "list-syscalls" => {
            for (name, number) in SYSCALLS {
                println!("{name:24} {number}");
            }
        }
        other => return Err(format!("unknown command: {other}\n{}", usage("argusctl"))),
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let program = args.first().map(String::as_str).unwrap_or("argusctl");
    let mut ctl = PathBuf::from(DEFAULT_CTL);
    let mut index = 1;

    if args.get(index).map(String::as_str) == Some("--ctl") {
        let Some(value) = args.get(index + 1) else {
            eprintln!("--ctl requires a path");
            return ExitCode::from(2);
        };
        ctl = PathBuf::from(value);
        index += 2;
    }

    if args.get(index).map(String::as_str) == Some("-h")
        || args.get(index).map(String::as_str) == Some("--help")
    {
        print!("{}", usage(program));
        return ExitCode::SUCCESS;
    }

    match run_command(&ctl, &args[index..]) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("argusctl: {error}");
            ExitCode::FAILURE
        }
    }
}
