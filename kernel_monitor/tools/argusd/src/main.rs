// SPDX-License-Identifier: GPL-2.0-only

use std::env;
use std::fs::OpenOptions;
use std::io::{self, BufWriter, Read, Write};
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use argus_abi::Event;

mod enrich;
mod storage;
use enrich::Enricher;
use storage::SqliteStore;

const READ_BUFFER: usize = 256 * 1024;

struct Config {
    stream: PathBuf,
    ctl: PathBuf,
    out: Option<PathBuf>,
    socket: Option<PathBuf>,
    packages: Option<PathBuf>,
    sqlite: Option<PathBuf>,
    append: bool,
}

fn usage(program: &str) -> String {
    format!(
        "Usage: {program} [options]\n\
         \n\
         Options:\n\
           --stream <path>   binary event stream (default /proc/argusdroid)\n\
           --ctl <path>      control file (default /proc/argusdroid_ctl)\n\
           --out <path>      NDJSON output (default stdout)\n\
           --socket <path>   optional Unix control socket\n\
           --packages <path> packages.list path (default /data/system/packages.list)\n\
           --sqlite <path>   write session/events into SQLite\n\
           --append          append to --out instead of truncating it\n\
           -h, --help        show this help"
    )
}

fn parse_args() -> Result<Config, String> {
    let args: Vec<String> = env::args().collect();
    let program = args.first().map(String::as_str).unwrap_or("argusd");
    let mut config = Config {
        stream: PathBuf::from("/proc/argusdroid"),
        ctl: PathBuf::from("/proc/argusdroid_ctl"),
        out: None,
        socket: None,
        packages: None,
        sqlite: None,
        append: false,
    };

    let mut index = 1;
    while index < args.len() {
        match args[index].as_str() {
            "-h" | "--help" => {
                print!("{}", usage(program));
                std::process::exit(0);
            }
            "--stream" => {
                index += 1;
                config.stream = PathBuf::from(args.get(index).ok_or("--stream requires a path")?);
            }
            "--ctl" => {
                index += 1;
                config.ctl = PathBuf::from(args.get(index).ok_or("--ctl requires a path")?);
            }
            "--out" => {
                index += 1;
                config.out = Some(PathBuf::from(
                    args.get(index).ok_or("--out requires a path")?,
                ));
            }
            "--socket" => {
                index += 1;
                config.socket = Some(PathBuf::from(
                    args.get(index).ok_or("--socket requires a path")?,
                ));
            }
            "--packages" => {
                index += 1;
                config.packages = Some(PathBuf::from(
                    args.get(index).ok_or("--packages requires a path")?,
                ));
            }
            "--sqlite" => {
                index += 1;
                config.sqlite = Some(PathBuf::from(
                    args.get(index).ok_or("--sqlite requires a path")?,
                ));
            }
            "--append" => config.append = true,
            other => return Err(format!("unknown option: {other}\n{}", usage(program))),
        }
        index += 1;
    }
    Ok(config)
}

fn open_output(config: &Config) -> io::Result<Box<dyn Write>> {
    if let Some(path) = &config.out {
        let mut options = OpenOptions::new();
        options.create(true).write(true);
        if config.append {
            options.append(true);
        } else {
            options.truncate(true);
        }
        Ok(Box::new(options.open(path)?))
    } else {
        Ok(Box::new(io::stdout().lock()))
    }
}

#[cfg(unix)]
fn read_ctl(ctl: &Path) -> io::Result<String> {
    std::fs::read_to_string(ctl)
}

#[cfg(unix)]
fn write_ctl(ctl: &Path, command: &str) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).open(ctl)?;
    file.write_all(format!("{command}\n").as_bytes())
}

#[cfg(unix)]
fn start_control_server(path: PathBuf, ctl: PathBuf) {
    use std::fs;
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::os::unix::net::UnixListener;

    if path.exists() {
        match fs::metadata(&path) {
            Ok(metadata) if metadata.file_type().is_socket() => {
                if let Err(error) = fs::remove_file(&path) {
                    eprintln!(
                        "argusd: cannot remove stale socket {}: {error}",
                        path.display()
                    );
                    return;
                }
            }
            Ok(_) => {
                eprintln!("argusd: refusing to replace non-socket {}", path.display());
                return;
            }
            Err(error) => {
                eprintln!("argusd: cannot inspect {}: {error}", path.display());
                return;
            }
        }
    }

    let listener = match UnixListener::bind(&path) {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("argusd: cannot bind {}: {error}", path.display());
            return;
        }
    };
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));

    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else {
                continue;
            };
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            if reader.read_line(&mut line).is_err() {
                continue;
            }
            let command = line.trim();
            let response = match command {
                "ping" => "ok\n".to_string(),
                "status" | "stats" => match read_ctl(&ctl) {
                    Ok(status) => status,
                    Err(error) => format!("error: {error}\n"),
                },
                "stop" => match write_ctl(&ctl, "stop") {
                    Ok(()) => "ok\n".to_string(),
                    Err(error) => format!("error: {error}\n"),
                },
                "start" => match write_ctl(&ctl, "start") {
                    Ok(()) => "ok\n".to_string(),
                    Err(error) => format!("error: {error}\n"),
                },
                "clear" => match write_ctl(&ctl, "clear") {
                    Ok(()) => "ok\n".to_string(),
                    Err(error) => format!("error: {error}\n"),
                },
                "" => "error: empty command\n".to_string(),
                other => format!("error: unsupported command: {other}\n"),
            };
            let mut writer = reader.into_inner();
            let _ = writer.write_all(response.as_bytes());
        }
    });
}

#[cfg(not(unix))]
fn start_control_server(_path: PathBuf, _ctl: PathBuf) {
    eprintln!("argusd: control socket is only supported on Unix");
}

fn run(config: Config) -> io::Result<()> {
    let mut stream = OpenOptions::new().read(true).open(&config.stream)?;
    let mut output = BufWriter::new(open_output(&config)?);
    let mut enricher = Enricher::new(config.packages.clone());
    let mut sqlite = config
        .sqlite
        .as_deref()
        .map(SqliteStore::open)
        .transpose()
        .map_err(|error| io::Error::other(error.to_string()))?;
    let mut carry: Vec<u8> = Vec::with_capacity(READ_BUFFER * 2);
    let mut buffer = vec![0u8; READ_BUFFER];
    let mut pending_lines = 0u32;

    if let Some(socket) = config.socket.clone() {
        start_control_server(socket, config.ctl.clone());
    }

    loop {
        let read = match stream.read(&mut buffer) {
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if read == 0 {
            output.flush()?;
            if let Some(store) = sqlite.as_mut() {
                store
                    .flush()
                    .map_err(|error| io::Error::other(error.to_string()))?;
            }
            pending_lines = 0;
            thread::sleep(Duration::from_millis(200));
            continue;
        }
        carry.extend_from_slice(&buffer[..read]);

        let mut offset = 0;
        loop {
            let remaining = &carry[offset..];
            if remaining.is_empty() {
                break;
            }
            match Event::parse(remaining) {
                Ok(event) => {
                    let extra = enricher.enrich(&event);
                    if let Some(store) = sqlite.as_mut() {
                        let process = enricher.snapshot(event.header.tgid);
                        store
                            .insert_event(&event, &extra, process.as_ref())
                            .map_err(|error| io::Error::other(error.to_string()))?;
                    }
                    writeln!(output, "{}", event.to_json_with_extra(&extra))?;
                    pending_lines += 1;
                    if pending_lines >= 128 {
                        output.flush()?;
                        pending_lines = 0;
                    }
                    offset += event.consumed;
                }
                Err(argus_abi::Error::ShortHeader) | Err(argus_abi::Error::ShortRecord { .. }) => {
                    break
                }
                Err(error) => {
                    eprintln!(
                        "argusd: decode error after {} bytes: {error}; dropping buffered data",
                        offset
                    );
                    offset = carry.len();
                    break;
                }
            }
        }
        if offset != 0 {
            carry.drain(..offset);
        }
    }
}

fn main() -> ExitCode {
    let config = match parse_args() {
        Ok(config) => config,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };

    match run(config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("argusd: {error}");
            ExitCode::FAILURE
        }
    }
}
