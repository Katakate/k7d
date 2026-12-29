#![deny(unsafe_op_in_unsafe_fn)]
#![warn(clippy::undocumented_unsafe_blocks)]
#![warn(clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]
#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_sign_loss)]
#![allow(clippy::missing_errors_doc)]
#![allow(clippy::missing_panics_doc)]
#![allow(clippy::cast_lossless)]

mod container;
mod exec;
mod fixup;
mod health;
mod service;

use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader};
use std::os::unix::io::FromRawFd;
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;

use container::ContainerManager;
use k7d_proto::agent::{Request, Response, ServiceInfo};
use k7d_proto::AGENT_VSOCK_PORT as VSOCK_PORT;
use service::{ServiceStatus, Supervisor};

const AGENT_VERSION: &str = "0.1.0";
const SERIAL_DEVICE: &str = "/dev/ttyS1";
const DEFAULT_OUTPUT_LIMIT: usize = 1024 * 1024; // 1 MiB

impl From<ServiceStatus> for ServiceInfo {
    fn from(s: ServiceStatus) -> Self {
        Self {
            name: s.name,
            pid: s.pid,
            ready: s.ready,
            restarts: s.restarts,
        }
    }
}

pub(crate) fn base64_encode(data: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(CHARS[((triple >> 18) & 0x3F) as usize] as char);
        out.push(CHARS[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(CHARS[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(CHARS[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[allow(clippy::many_single_char_names)]
pub(crate) fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    fn val(c: u8) -> Result<u32, String> {
        match c {
            b'A'..=b'Z' => Ok((c - b'A') as u32),
            b'a'..=b'z' => Ok((c - b'a' + 26) as u32),
            b'0'..=b'9' => Ok((c - b'0' + 52) as u32),
            b'+' => Ok(62),
            b'/' => Ok(63),
            b'=' => Ok(0),
            _ => Err(format!("invalid base64 char: {c}")),
        }
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        if chunk.len() < 4 {
            break;
        }
        let b0 = val(chunk[0])?;
        let b1 = val(chunk[1])?;
        let b2 = val(chunk[2])?;
        let b3 = val(chunk[3])?;
        let triple = (b0 << 18) | (b1 << 12) | (b2 << 6) | b3;
        out.push(((triple >> 16) & 0xFF) as u8);
        if chunk[2] != b'=' {
            out.push(((triple >> 8) & 0xFF) as u8);
        }
        if chunk[3] != b'=' {
            out.push((triple & 0xFF) as u8);
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_lines)]
fn handle_request(
    req: Request,
    containers: &ContainerManager,
    supervisor: &Supervisor,
) -> Response {
    match req {
        Request::Ping => Response::Pong {
            version: AGENT_VERSION.to_string(),
            services: supervisor
                .status()
                .into_iter()
                .map(ServiceInfo::from)
                .collect(),
            proto_version: k7d_proto::AGENT_PROTO_VERSION,
        },
        Request::Exec { id, args } => {
            if args.is_empty() {
                return Response::ExecResult {
                    id,
                    exit_code: -1,
                    stdout: String::new(),
                    stderr: "empty command".to_string(),
                };
            }
            match Command::new(&args[0]).args(&args[1..]).output() {
                Ok(output) => Response::ExecResult {
                    id,
                    exit_code: output.status.code().unwrap_or(-1),
                    stdout: String::from_utf8_lossy(&output.stdout).to_string(),
                    stderr: String::from_utf8_lossy(&output.stderr).to_string(),
                },
                Err(e) => Response::ExecResult {
                    id,
                    exit_code: -1,
                    stdout: String::new(),
                    stderr: format!("exec failed: {e}"),
                },
            }
        }
        Request::WriteFile { path, data } => match base64_decode(&data) {
            Ok(bytes) => {
                if let Some(parent) = std::path::Path::new(&path).parent() {
                    let _ = fs::create_dir_all(parent);
                }
                match fs::write(&path, &bytes) {
                    Ok(()) => Response::WriteFileResult {
                        ok: true,
                        error: String::new(),
                    },
                    Err(e) => Response::WriteFileResult {
                        ok: false,
                        error: format!("{e}"),
                    },
                }
            }
            Err(e) => Response::WriteFileResult {
                ok: false,
                error: format!("base64 decode: {e}"),
            },
        },
        Request::ReadFile { path } => match fs::read(&path) {
            Ok(bytes) => Response::ReadFileResult {
                ok: true,
                data: base64_encode(&bytes),
                error: String::new(),
            },
            Err(e) => Response::ReadFileResult {
                ok: false,
                data: String::new(),
                error: format!("{e}"),
            },
        },
        Request::ContainerStart { name, bundle } => {
            if supervisor.watches_docker() {
                if let Err(e) = supervisor.wait_ready(std::time::Duration::from_secs(60)) {
                    return Response::ContainerStartResult {
                        ok: false,
                        error: format!("docker not ready: {e}"),
                    };
                }
            }
            match containers.start(&name, &bundle) {
                Ok(()) => Response::ContainerStartResult {
                    ok: true,
                    error: String::new(),
                },
                Err(e) => Response::ContainerStartResult {
                    ok: false,
                    error: e,
                },
            }
        }
        Request::ContainerExecPty { .. } => {
            unreachable!("container_exec_pty is handled by the connection loop")
        }
        Request::ContainerExec { name, id, args } => match containers.exec(&name, &id, &args) {
            Ok(()) => Response::ContainerExecResult {
                ok: true,
                id,
                error: String::new(),
            },
            Err(e) => Response::ContainerExecResult {
                ok: false,
                id,
                error: e,
            },
        },
        Request::ContainerWaitExec { id } => match containers.wait_exec(&id) {
            Some(output) => Response::ContainerWaitExecResult {
                id,
                done: true,
                exit_code: output.exit_code,
                stdout: output.stdout,
                stderr: output.stderr,
            },
            None => Response::ContainerWaitExecResult {
                id,
                done: false,
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            },
        },
        Request::ContainerStop { name } => match containers.stop(&name) {
            Ok(()) => Response::ContainerStopResult {
                ok: true,
                error: String::new(),
            },
            Err(e) => Response::ContainerStopResult {
                ok: false,
                error: e,
            },
        },
        Request::ContainerList => Response::ContainerListResult {
            containers: containers.list(),
        },
        Request::ContainerOutput {
            name,
            offset,
            limit,
        } => {
            let limit = if limit == 0 {
                DEFAULT_OUTPUT_LIMIT
            } else {
                limit
            };
            match containers.output(&name, offset, limit) {
                Ok(output) => Response::ContainerOutputResult {
                    ok: true,
                    stdout: output.stdout,
                    stderr: output.stderr,
                    error: String::new(),
                },
                Err(e) => Response::ContainerOutputResult {
                    ok: false,
                    stdout: String::new(),
                    stderr: String::new(),
                    error: e,
                },
            }
        }
        Request::ContainerWait { name } => match containers.wait(&name) {
            Ok(exit_code) => Response::ContainerWaitResult {
                ok: true,
                exit_code,
                error: String::new(),
            },
            Err(e) => Response::ContainerWaitResult {
                ok: false,
                exit_code: -1,
                error: e,
            },
        },
        Request::ContainerWaitPoll { name } => match containers.poll_exit(&name) {
            Ok(Some(code)) => Response::ContainerWaitPollResult {
                ok: true,
                done: true,
                exit_code: code,
                error: String::new(),
            },
            Ok(None) => Response::ContainerWaitPollResult {
                ok: true,
                done: false,
                exit_code: 0,
                error: String::new(),
            },
            Err(e) => Response::ContainerWaitPollResult {
                ok: false,
                done: false,
                exit_code: -1,
                error: e,
            },
        },
        Request::ContainerSignal { name, signal } => match containers.signal(&name, signal) {
            Ok(()) => Response::ContainerSignalResult {
                ok: true,
                error: String::new(),
            },
            Err(e) => Response::ContainerSignalResult {
                ok: false,
                error: e,
            },
        },
        Request::ContainerUsage { name } => match containers.usage(&name) {
            Ok(u) => Response::ContainerUsageResult {
                ok: true,
                used_bytes: u.used_bytes,
                capacity_bytes: u.capacity_bytes,
                dedicated: u.dedicated,
                error: String::new(),
            },
            Err(e) => Response::ContainerUsageResult {
                ok: false,
                used_bytes: 0,
                capacity_bytes: 0,
                dedicated: false,
                error: e,
            },
        },
        Request::MountBlk {
            device,
            fstype,
            mountpoint,
            ro,
        } => match mount_blk_request(&device, &fstype, &mountpoint, ro) {
            Ok(()) => Response::MountBlkResult {
                ok: true,
                error: String::new(),
            },
            Err(e) => Response::MountBlkResult {
                ok: false,
                error: e,
            },
        },
        Request::Auth { .. } => Response::AuthResult {
            ok: false,
            error: match agent_token() {
                AgentToken::Open => "this agent was booted without k7d.agent_token; \
                                     a token means nothing to it"
                    .to_string(),
                _ => "auth is only accepted as the first line of a connection".to_string(),
            },
        },
        Request::RotateToken { mut token } => {
            let result = install_rotated_token(&token);
            zero_string(&mut token);
            match result {
                Ok(()) => Response::RotateTokenResult {
                    ok: true,
                    error: String::new(),
                },
                Err(e) => Response::RotateTokenResult {
                    ok: false,
                    error: e,
                },
            }
        }
        Request::PostFork {
            entropy,
            hostname,
            machine_id,
            ssh_host_keys,
        } => {
            let req = fixup::PostForkRequest {
                entropy,
                hostname,
                machine_id,
                ssh_host_keys,
            };
            let report = fixup::post_fork(&req);
            eprintln!(
                "k7-agent: post_fork ok={} reseeded={} hostname={:?} machine_id={} \
                 ssh_host_keys={} hooks={} garp={:?} {}",
                report.ok,
                report.reseeded,
                report.hostname,
                !report.machine_id.is_empty(),
                report.ssh_host_keys.len(),
                report.hooks.len(),
                report.garp,
                report.error
            );
            Response::PostForkResult {
                ok: report.ok,
                error: report.error,
                reseeded: report.reseeded,
                hostname: report.hostname,
                machine_id: report.machine_id,
                ssh_host_keys: report.ssh_host_keys,
                hooks: report.hooks,
                garp: report.garp,
            }
        }
    }
}

/// Whether vsock connections must present a token.
///
/// vhost-vsock lets any host process connect to any guest CID — the
/// boundary is the host's uid table, not the VMM. A host that boots the
/// guest with `k7d.agent_token=<hex>` closes that: every vsock
/// connection must open with `{"type":"auth","token":…}`. The secret is
/// raw bytes, not the hex ASCII, so a later scan of guest RAM for the
/// cmdline spelling does not wipe the copy the agent checks.
#[derive(Debug, Clone, PartialEq, Eq)]
enum AgentToken {
    /// No `k7d.agent_token=` on the cmdline. Logged at startup.
    Open,
    Required(Vec<u8>),
    /// Present but not 32–128 even hex digits: every connection is refused
    /// rather than guessing what the host meant.
    Malformed,
}

fn parse_agent_token(cmdline: &str) -> AgentToken {
    let Some(raw) = cmdline
        .split_ascii_whitespace()
        .find_map(|tok| tok.strip_prefix("k7d.agent_token="))
    else {
        return AgentToken::Open;
    };
    let mut lower = raw.to_ascii_lowercase();
    let token = if (32..=128).contains(&lower.len())
        && lower.len() % 2 == 0
        && lower.bytes().all(|b| b.is_ascii_hexdigit())
    {
        match decode_token_hex(&lower) {
            Ok(bytes) => AgentToken::Required(bytes),
            Err(_) => AgentToken::Malformed,
        }
    } else {
        AgentToken::Malformed
    };
    zero_string(&mut lower);
    token
}

fn token_slot() -> &'static Mutex<AgentToken> {
    static TOKEN: OnceLock<Mutex<AgentToken>> = OnceLock::new();
    TOKEN.get_or_init(|| Mutex::new(load_agent_token()))
}

fn load_agent_token() -> AgentToken {
    let mut cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();
    let token = parse_agent_token(&cmdline);
    zero_string(&mut cmdline);
    token
}

fn agent_token() -> AgentToken {
    token_slot().lock().unwrap().clone()
}

/// Overwrite `s` before it is freed. The hex form of the token must not
/// sit in a freed guest buffer a later snapshot copies to a fork.
fn zero_string(s: &mut String) {
    // SAFETY: `as_mut_vec` requires the bytes stay valid UTF-8. Writing
    // zeroes keeps that, and `clear` drops the length afterwards.
    unsafe {
        for b in s.as_mut_vec() {
            *b = 0;
        }
    }
    s.clear();
}

fn decode_token_hex(hex: &str) -> Result<Vec<u8>, String> {
    let hex = hex.trim();
    if !(32..=128).contains(&hex.len())
        || hex.len() % 2 != 0
        || !hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("token must be 32-128 even hex digits".to_string());
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let h = |c: u8| match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => 0,
        };
        out.push((h(bytes[i]) << 4) | h(bytes[i + 1]));
        i += 2;
    }
    Ok(out)
}

fn install_rotated_token(hex: &str) -> Result<(), String> {
    let raw = decode_token_hex(hex)?;
    *token_slot().lock().unwrap() = AgentToken::Required(raw);
    eprintln!("k7-agent: agent token rotated");
    Ok(())
}

/// `k7d.agent_token=<hex>` with the same number of `x`s, so
/// `/proc/cmdline` no longer holds the secret and the other `k7d.*`
/// parameters stay where the mount parsers look for them.
pub(crate) fn sanitize_cmdline(cmdline: &str) -> String {
    let mut parts = Vec::new();
    for tok in cmdline.split_ascii_whitespace() {
        if let Some(val) = tok.strip_prefix("k7d.agent_token=") {
            parts.push(format!("k7d.agent_token={}", "x".repeat(val.len())));
        } else {
            parts.push(tok.to_string());
        }
    }
    let mut s = parts.join(" ");
    if cmdline.ends_with('\n') {
        s.push('\n');
    }
    s
}

/// Bind-mount a placeholder over `/proc/cmdline` and clear the printk
/// ring. The kernel's own `saved_command_line` is still in RAM; the host
/// scrubs that when it snapshots, after this process has read the token.
fn conceal_agent_token() -> Result<(), String> {
    if matches!(agent_token(), AgentToken::Open) {
        return Ok(());
    }
    let mut cmdline =
        fs::read_to_string("/proc/cmdline").map_err(|e| format!("read /proc/cmdline: {e}"))?;
    let sanitized = sanitize_cmdline(&cmdline);
    zero_string(&mut cmdline);
    let path = "/run/k7d.cmdline";
    fs::write(path, &sanitized).map_err(|e| format!("write {path}: {e}"))?;
    let src = CString::new(path).map_err(|e| e.to_string())?;
    let dst = CString::new("/proc/cmdline").map_err(|e| e.to_string())?;
    // SAFETY: both pointers are NUL-terminated paths that outlive the
    // call. `MS_BIND` takes no data pointer.
    let rc = unsafe {
        libc::mount(
            src.as_ptr(),
            dst.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        )
    };
    if rc < 0 {
        return Err(format!(
            "bind-mount over /proc/cmdline: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: action 5 is `SYSLOG_ACTION_CLEAR`. A null buffer and a
    // zero length are what that action takes.
    let cleared = unsafe { libc::klogctl(5, std::ptr::null_mut(), 0) };
    if cleared < 0 {
        eprintln!(
            "k7-agent: klogctl clear failed: {}",
            std::io::Error::last_os_error()
        );
    }
    eprintln!("k7-agent: token consumed");
    Ok(())
}

/// Constant-time in the token's length, which is not secret.
fn token_matches(expected: &[u8], got: &str) -> bool {
    let Ok(got) = decode_token_hex(got) else {
        return false;
    };
    if expected.len() != got.len() {
        return false;
    }
    let mut acc = 0u8;
    for (a, b) in expected.iter().zip(got.iter()) {
        acc |= a ^ b;
    }
    acc == 0
}

/// Check a connection's first request against `token`. `Ok(true)` when
/// that request was the `auth` itself and has been consumed.
fn authenticate(token: &AgentToken, first: &Request) -> Result<bool, String> {
    match (token, first) {
        (AgentToken::Open, _) => Ok(false),
        (AgentToken::Malformed, _) => Err(
            "k7d.agent_token on the kernel cmdline is not 32-128 hex digits; \
             refusing every connection"
                .to_string(),
        ),
        (AgentToken::Required(want), Request::Auth { token })
            if token_matches(want.as_slice(), token.as_str()) =>
        {
            Ok(true)
        }
        (AgentToken::Required(_), Request::Auth { .. }) => Err("wrong agent token".to_string()),
        (AgentToken::Required(_), _) => Err("authentication required".to_string()),
    }
}

/// `_IO(0x12, 97)` — flush the block-layer buffer cache for a device.
const BLKFLSBUF: u64 = 0x1261;

/// Handle a `mount_blk` request: validate, flush the
/// device's stale cache with `BLKFLSBUF` (the host rewrote the backing
/// file after the boot-time probe), then mount. Fail-loud: every error
/// travels back to the shim verbatim.
fn mount_blk_request(device: &str, fstype: &str, mountpoint: &str, ro: bool) -> Result<(), String> {
    if device.is_empty() || device.contains('/') {
        return Err(format!("invalid device name {device:?}"));
    }
    if !mountpoint.starts_with('/') {
        return Err(format!("mountpoint {mountpoint:?} must be absolute"));
    }
    let dev_path = format!("/dev/{device}");
    if !std::path::Path::new(&dev_path).exists() {
        return Err(format!(
            "{dev_path} does not exist — image slots are boot-time declarations; \
             is the slot index right?"
        ));
    }
    {
        use std::os::unix::io::AsRawFd;
        let dev = fs::File::open(&dev_path).map_err(|e| format!("open {dev_path}: {e}"))?;
        // SAFETY: dev is a valid open fd for the duration of the call;
        // BLKFLSBUF takes no argument.
        let rc = unsafe { libc::ioctl(dev.as_raw_fd(), BLKFLSBUF as _) };
        if rc < 0 {
            return Err(format!(
                "BLKFLSBUF {dev_path}: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    fs::create_dir_all(mountpoint).map_err(|e| format!("create {mountpoint}: {e}"))?;
    let mut args: Vec<&str> = vec!["-t", fstype];
    if ro {
        args.extend(["-o", "ro"]);
    }
    args.extend([dev_path.as_str(), mountpoint]);
    let output = Command::new("mount")
        .args(&args)
        .output()
        .map_err(|e| format!("mount command failed: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "mount {dev_path} ({fstype}) at {mountpoint}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    eprintln!(
        "k7-agent: mount_blk {dev_path} ({fstype}) at {mountpoint} ({})",
        if ro { "ro" } else { "rw" }
    );
    Ok(())
}

fn handle_connection<R, W>(
    read: R,
    mut write: W,
    containers: &ContainerManager,
    supervisor: &Supervisor,
    token: &AgentToken,
) where
    R: std::io::Read,
    W: std::io::Write + Send + 'static,
{
    let mut reader = BufReader::new(read);
    let mut line = String::new();
    let mut authenticated = false;
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) => {
                eprintln!("k7-agent: read error: {e}");
                break;
            }
        }
        if line.trim().is_empty() {
            continue;
        }
        let mut req: Request = match serde_json::from_str(line.trim()) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("k7-agent: bad request: {e}");
                if !authenticated && *token != AgentToken::Open {
                    break;
                }
                continue;
            }
        };
        // The request owns its own copy. Wipe the line so the hex does
        // not sit in this buffer after `clear` keeps the allocation.
        if line.contains("\"token\"") {
            zero_string(&mut line);
        }
        if !authenticated {
            let auth_result = authenticate(token, &req);
            if let Request::Auth { token } = &mut req {
                zero_string(token);
            }
            match auth_result {
                Ok(consumed) => {
                    authenticated = true;
                    if consumed {
                        let ok = Response::AuthResult {
                            ok: true,
                            error: String::new(),
                        };
                        let mut json = serde_json::to_string(&ok).unwrap();
                        json.push('\n');
                        if write.write_all(json.as_bytes()).is_err() {
                            break;
                        }
                        continue;
                    }
                }
                Err(error) => {
                    eprintln!("k7-agent: refused a connection: {error}");
                    let refusal = Response::AuthResult { ok: false, error };
                    let mut json = serde_json::to_string(&refusal).unwrap();
                    json.push('\n');
                    let _ = write.write_all(json.as_bytes());
                    break;
                }
            }
        }
        // A PTY exec handshake switches this connection into
        // streaming mode — the session consumes reader and writer.
        if let Request::ContainerExecPty {
            name,
            id,
            args,
            term,
            rows,
            cols,
            tty,
            resume,
        } = req
        {
            exec::run_pty_session(
                reader,
                write,
                containers,
                &exec::PtyExecParams {
                    name,
                    id,
                    args,
                    term,
                    rows,
                    cols,
                    tty,
                    resume,
                },
            );
            return;
        }
        let resp = handle_request(req, containers, supervisor);
        let mut resp_json = serde_json::to_string(&resp).unwrap();
        resp_json.push('\n');
        if write.write_all(resp_json.as_bytes()).is_err() {
            break;
        }
    }
}

/// Virtio device id for virtio-vsock (`VIRTIO_ID_VSOCK`).
const VIRTIO_ID_VSOCK: u32 = 19;

/// `true` when `id` is the sysfs `device` attribute of a virtio-vsock.
///
/// The kernel prints that attribute as `0x%04x`. A decimal `19` is
/// accepted so a guest that prints the raw id still matches.
fn device_id_is_vsock(id: &str) -> bool {
    let id = id.trim();
    let parsed = id
        .strip_prefix("0x")
        .or_else(|| id.strip_prefix("0X"))
        .map_or_else(|| id.parse::<u32>(), |hex| u32::from_str_radix(hex, 16));
    parsed == Ok(VIRTIO_ID_VSOCK)
}

/// A virtio-vsock device the host can actually dial.
///
/// `/dev/vsock` is created when the kernel registers `PF_VSOCK`, with
/// or without a device. Binding it then succeeds, the helper never
/// falls back to serial, and the host is left with CID 0.
fn virtio_vsock_present() -> bool {
    let Ok(entries) = fs::read_dir("/sys/bus/virtio/devices") else {
        return false;
    };
    entries.flatten().any(|entry| {
        fs::read_to_string(entry.path().join("device")).is_ok_and(|id| device_id_is_vsock(&id))
    })
}

fn try_vsock_listener(
    containers: &Arc<ContainerManager>,
    supervisor: &Arc<Supervisor>,
) -> Result<(), std::io::Error> {
    // SAFETY: creating an AF_VSOCK stream socket; no preconditions.
    let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }

    let addr = libc::sockaddr_vm {
        svm_family: libc::AF_VSOCK as u16,
        svm_reserved1: 0,
        svm_port: VSOCK_PORT,
        svm_cid: libc::VMADDR_CID_ANY,
        svm_zero: [0u8; 4],
    };

    // SAFETY: fd is a valid socket; addr is a properly initialized sockaddr_vm.
    if unsafe {
        libc::bind(
            fd,
            (&raw const addr).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_vm>() as u32,
        )
    } < 0
    {
        let err = std::io::Error::last_os_error();
        // SAFETY: fd is a valid socket fd we just created.
        unsafe { libc::close(fd) };
        return Err(err);
    }

    // SAFETY: fd is a valid bound socket; backlog of 4 is reasonable.
    if unsafe { libc::listen(fd, 4) } < 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: fd is a valid socket fd.
        unsafe { libc::close(fd) };
        return Err(err);
    }

    match agent_token() {
        AgentToken::Open => eprintln!(
            "k7-agent: listening on vsock port {VSOCK_PORT} WITHOUT authentication: \
             no k7d.agent_token on the cmdline, so any host process that can open \
             AF_VSOCK to this CID is root here"
        ),
        AgentToken::Required(_) => {
            eprintln!("k7-agent: listening on vsock port {VSOCK_PORT}; every connection must authenticate");
        }
        AgentToken::Malformed => eprintln!(
            "k7-agent: k7d.agent_token is malformed; port {VSOCK_PORT} refuses every connection"
        ),
    }

    loop {
        // SAFETY: `sockaddr_vm` is a plain C struct. The zero bit pattern
        // is valid, and `accept` overwrites it before we read `svm_cid`.
        let mut peer: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
        let mut peer_len = std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t;
        // SAFETY: fd is a valid listening socket. peer is a sockaddr_vm
        // and peer_len is its size; accept writes the peer CID there.
        let client_fd =
            unsafe { libc::accept(fd, (&raw mut peer).cast::<libc::sockaddr>(), &mut peer_len) };
        if client_fd < 0 {
            eprintln!(
                "k7-agent: accept failed: {}",
                std::io::Error::last_os_error()
            );
            continue;
        }
        // Only the host may dial the agent. A guest-local connection
        // (CID 1) or another VM is not a client of this runtime.
        if peer.svm_cid != libc::VMADDR_CID_HOST {
            eprintln!(
                "k7-agent: refused vsock connection from cid {}",
                peer.svm_cid
            );
            // SAFETY: client_fd is the accepted socket we are dropping.
            unsafe { libc::close(client_fd) };
            continue;
        }
        eprintln!("k7-agent: vsock connection accepted");
        // SAFETY: client_fd is a valid accepted socket fd; File takes ownership.
        let read_file = unsafe { std::fs::File::from_raw_fd(client_fd) };
        let write_file = read_file.try_clone().unwrap();
        let cm = Arc::clone(containers);
        let sup = Arc::clone(supervisor);
        thread::spawn(move || {
            let token = agent_token();
            handle_connection(read_file, write_file, &cm, &sup, &token);
            eprintln!("k7-agent: vsock connection closed");
        });
    }
}

fn run_serial_listener(
    containers: &ContainerManager,
    supervisor: &Supervisor,
) -> std::io::Result<()> {
    eprintln!("k7-agent v{AGENT_VERSION}: opening {SERIAL_DEVICE}");
    let read_file = File::open(SERIAL_DEVICE)?;
    let write_file = OpenOptions::new().write(true).open(SERIAL_DEVICE)?;
    eprintln!("k7-agent: listening on {SERIAL_DEVICE}");

    // Only the VMM holds the other end of the serial pipe.
    handle_connection(
        read_file,
        write_file,
        containers,
        supervisor,
        &AgentToken::Open,
    );
    Ok(())
}

/// Parsed virtiofs share spec from the `k7d.virtiofs=` kernel cmdline param.
///
/// Host-side encoding (see `crates/k7d/src/vm.rs` build loop):
/// `k7d.virtiofs=<tag>:<mount>:<ro|rw>,<tag>:<mount>:<ro|rw>,…`
struct VirtiofsShareSpec {
    tag: String,
    mount: String,
    readonly: bool,
}

/// Pull the `k7d.virtiofs=` param out of `cmdline` and return the
/// parsed shares. Returns `None` if the param is absent (legacy
/// host).
fn parse_virtiofs_shares(cmdline: &str) -> Option<Vec<VirtiofsShareSpec>> {
    let raw = cmdline
        .split_ascii_whitespace()
        .find_map(|tok| tok.strip_prefix("k7d.virtiofs="))?;
    let mut shares = Vec::new();
    for spec in raw.split(',') {
        let mut parts = spec.splitn(3, ':');
        let tag = parts.next()?.to_string();
        let mount = parts.next()?.to_string();
        let mode = parts.next().unwrap_or("rw");
        if tag.is_empty() || mount.is_empty() {
            continue;
        }
        shares.push(VirtiofsShareSpec {
            tag,
            mount,
            readonly: mode == "ro",
        });
    }
    Some(shares)
}

fn mount_one_virtiofs_share(share: &VirtiofsShareSpec) {
    let _ = fs::create_dir_all(&share.mount);
    let mut args: Vec<&str> = vec!["-t", "virtiofs"];
    if share.readonly {
        args.push("-o");
        args.push("ro");
    }
    args.push(&share.tag);
    args.push(&share.mount);
    let result = Command::new("mount").args(&args).output();
    match result {
        Ok(output) if output.status.success() => {
            eprintln!(
                "k7-agent: mounted virtiofs tag={} at {} ({})",
                share.tag,
                share.mount,
                if share.readonly { "ro" } else { "rw" }
            );
        }
        Ok(output) => {
            eprintln!(
                "k7-agent: virtiofs mount failed for tag={} at {}: {}",
                share.tag,
                share.mount,
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Err(e) => {
            eprintln!(
                "k7-agent: mount command failed for tag={} at {}: {e}",
                share.tag, share.mount
            );
        }
    }
}

fn try_mount_virtiofs() {
    // Prefer the explicit `k7d.virtiofs=` cmdline param,
    // which carries per-share (tag, mount, ro/rw) triples. Fall back
    // to the historical hardcoded single-share `mount -t virtiofs
    // k7fs /mnt/state` when the param is absent (= legacy host or
    // no shares configured).
    let cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();
    if let Some(shares) = parse_virtiofs_shares(&cmdline) {
        if shares.is_empty() {
            eprintln!("k7-agent: k7d.virtiofs= present but parsed 0 shares; nothing to mount");
            return;
        }
        for share in &shares {
            mount_one_virtiofs_share(share);
        }
        return;
    }

    // Legacy fallback: single share tagged `k7fs` mounted r/w at
    // `/mnt/state`. Matches what the legacy host's single-share
    // build path expected.
    let _ = fs::create_dir_all("/mnt/state");
    let result = Command::new("mount")
        .args(["-t", "virtiofs", "k7fs", "/mnt/state"])
        .output();

    match result {
        Ok(output) if output.status.success() => {
            eprintln!("k7-agent: mounted virtiofs at /mnt/state (legacy fallback)");
        }
        Ok(output) => {
            eprintln!(
                "k7-agent: virtiofs mount failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Err(e) => {
            eprintln!("k7-agent: mount command failed: {e}");
        }
    }
}

/// Parsed block-device mount spec from the `k7d.blk=` kernel cmdline
/// param, mirroring `k7d.virtiofs=`:
/// `k7d.blk=<dev>:<mount>:<fstype>:<ro|rw>,…` where `<dev>` is the
/// guest device name (`vda`, `vdb`, …) in declaration order.
pub(crate) struct BlkMountSpec {
    dev: String,
    pub(crate) mount: String,
    fstype: String,
    readonly: bool,
}

/// Pull the `k7d.blk=` param out of `cmdline` and return the parsed
/// mounts. Returns `None` if the param is absent (no agent-mounted
/// block devices configured).
///
/// Also reads this from [`crate::container`]: the presence of
/// a mount at the scratch mount point is the host's *promise* of a
/// host-backed writable layer, which turns a missing mount into a hard
/// error instead of a silent RAM-backed fallback.
pub(crate) fn parse_blk_mounts(cmdline: &str) -> Option<Vec<BlkMountSpec>> {
    let raw = cmdline
        .split_ascii_whitespace()
        .find_map(|tok| tok.strip_prefix("k7d.blk="))?;
    let mut mounts = Vec::new();
    for spec in raw.split(',') {
        let mut parts = spec.splitn(4, ':');
        let dev = parts.next()?.to_string();
        let mount = parts.next()?.to_string();
        let fstype = parts.next()?.to_string();
        let mode = parts.next().unwrap_or("rw");
        if dev.is_empty() || mount.is_empty() || fstype.is_empty() {
            continue;
        }
        mounts.push(BlkMountSpec {
            dev,
            mount,
            fstype,
            readonly: mode == "ro",
        });
    }
    Some(mounts)
}

fn mount_one_blk(spec: &BlkMountSpec) {
    // The virtio-blk probe can still be settling when the agent starts:
    // wait (bounded) for the device node before mounting, loud on
    // timeout — a rootfs that silently fails to mount would surface as
    // an inscrutable runc error later.
    let dev_path = format!("/dev/{}", spec.dev);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !std::path::Path::new(&dev_path).exists() {
        if std::time::Instant::now() >= deadline {
            eprintln!(
                "k7-agent: block device {dev_path} never appeared; cannot mount at {}",
                spec.mount
            );
            return;
        }
        thread::sleep(std::time::Duration::from_millis(50));
    }
    let _ = fs::create_dir_all(&spec.mount);
    let mut args: Vec<&str> = vec!["-t", &spec.fstype];
    if spec.readonly {
        args.push("-o");
        args.push("ro");
    }
    args.push(&dev_path);
    args.push(&spec.mount);
    match Command::new("mount").args(&args).output() {
        Ok(output) if output.status.success() => {
            eprintln!(
                "k7-agent: mounted {} ({}) at {} ({})",
                dev_path,
                spec.fstype,
                spec.mount,
                if spec.readonly { "ro" } else { "rw" }
            );
        }
        Ok(output) => {
            eprintln!(
                "k7-agent: block mount failed for {} at {}: {}",
                dev_path,
                spec.mount,
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Err(e) => {
            eprintln!(
                "k7-agent: mount command failed for {} at {}: {e}",
                dev_path, spec.mount
            );
        }
    }
}

/// Pull the `k7d.mkdir=` param out of `cmdline` and return the
/// comma-separated absolute directories to create (guest tmpfs
/// directories for emptyDir volumes). Returns `None` if
/// the param is absent. Relative entries are skipped loudly at
/// creation time, matching the host-side builder validation.
fn parse_mkdir_dirs(cmdline: &str) -> Option<Vec<String>> {
    let raw = cmdline
        .split_ascii_whitespace()
        .find_map(|tok| tok.strip_prefix("k7d.mkdir="))?;
    Some(
        raw.split(',')
            .filter(|d| !d.is_empty())
            .map(str::to_string)
            .collect(),
    )
}

/// Create every directory listed in `k7d.mkdir=` before containers
/// start. The guest rootfs is the initramfs tmpfs, so these are
/// RAM-backed directories that fork with the memory `CoW` for free —
/// Uses them as emptyDir volume backing.
fn try_mkdir_dirs() {
    let cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();
    let Some(dirs) = parse_mkdir_dirs(&cmdline) else {
        return;
    };
    for dir in &dirs {
        if !dir.starts_with('/') {
            eprintln!("k7-agent: skipping non-absolute k7d.mkdir entry {dir:?}");
            continue;
        }
        match fs::create_dir_all(dir) {
            Ok(()) => eprintln!("k7-agent: created guest dir {dir}"),
            Err(e) => eprintln!("k7-agent: create_dir_all({dir}) failed: {e}"),
        }
    }
}

/// Mount every device listed in `k7d.blk=` before containers start —
/// the same discipline as the virtiofs loop.
fn try_mount_blk() {
    let cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();
    let Some(mounts) = parse_blk_mounts(&cmdline) else {
        return;
    };
    if mounts.is_empty() {
        eprintln!("k7-agent: k7d.blk= present but parsed 0 mounts; nothing to mount");
        return;
    }
    for spec in &mounts {
        mount_one_blk(spec);
    }
}

/// Bring the loopback interface up. Containers of a
/// pod share the guest's root netns (the shim strips the OCI network
/// namespace), so `127.0.0.1` is the pod-local loopback — with `lo`
/// down, in-pod and cross-container localhost connects hang.
fn bring_lo_up() {
    match Command::new("ip")
        .args(["link", "set", "lo", "up"])
        .output()
    {
        Ok(output) if output.status.success() => {}
        Ok(output) => eprintln!(
            "k7-agent: ip link set lo up failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ),
        Err(e) => eprintln!("k7-agent: ip link set lo up failed: {e}"),
    }
}

fn main() {
    eprintln!("k7-agent v{AGENT_VERSION} starting");
    // Read the token before hiding the cmdline. Later reads of
    // `/proc/cmdline` see the placeholder, which the mount parsers ignore.
    let _ = token_slot();
    if let Err(e) = conceal_agent_token() {
        eprintln!("k7-agent: refusing to start: {e}");
        std::process::exit(1);
    }
    let _ = fs::create_dir_all("/mnt/state");

    bring_lo_up();
    try_mount_virtiofs();
    try_mount_blk();
    try_mkdir_dirs();

    let containers = Arc::new(ContainerManager::new());
    let supervisor = Supervisor::new();
    if Supervisor::docker_enabled() {
        eprintln!("k7-agent: k7d.docker=1 — supervising dockerd");
        supervisor.start_docker();
    }

    // `/dev/vsock` exists as soon as the kernel registers PF_VSOCK,
    // and a bind on it succeeds with no virtio-vsock device behind
    // it. The host then has no vhost to dial (CID stays 0) while the
    // helper sits on an unreachable listener and never falls back to
    // serial. Only virtio device id 19 is a real vsock.
    match if virtio_vsock_present() {
        try_vsock_listener(&containers, &supervisor)
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no virtio-vsock device",
        ))
    } {
        Ok(()) => {}
        Err(e) => {
            eprintln!("k7-agent: vsock unavailable ({e}), falling back to serial");
            if let Err(e) = run_serial_listener(&containers, &supervisor) {
                eprintln!("k7-agent: serial listener failed: {e}");
                std::process::exit(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        authenticate, decode_token_hex, device_id_is_vsock, parse_agent_token, parse_blk_mounts,
        parse_mkdir_dirs, parse_virtiofs_shares, sanitize_cmdline, AgentToken, Request,
    };

    const TOKEN: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn required() -> AgentToken {
        AgentToken::Required(decode_token_hex(TOKEN).unwrap())
    }

    #[test]
    fn vsock_device_id_is_nineteen() {
        assert!(device_id_is_vsock("0x0013\n"));
        assert!(device_id_is_vsock("19"));
        assert!(!device_id_is_vsock("0x0001"));
        assert!(!device_id_is_vsock(""));
        assert!(!device_id_is_vsock("not-a-device"));
    }

    #[test]
    fn agent_token_parse() {
        assert_eq!(parse_agent_token("console=ttyS0"), AgentToken::Open);
        assert_eq!(
            parse_agent_token(&format!("a k7d.agent_token={} b", TOKEN.to_uppercase())),
            required()
        );
        for bad in [
            "k7d.agent_token=",
            "k7d.agent_token=abc",
            "k7d.agent_token=zz",
        ] {
            assert_eq!(parse_agent_token(bad), AgentToken::Malformed, "{bad}");
        }
        let long = format!("k7d.agent_token={}", "a".repeat(129));
        assert_eq!(parse_agent_token(&long), AgentToken::Malformed);
        let odd = format!("k7d.agent_token={}", "ab".repeat(16) + "c");
        assert_eq!(parse_agent_token(&odd), AgentToken::Malformed);
    }

    #[test]
    fn sanitize_cmdline_replaces_only_the_token() {
        let line = format!("console=ttyS0 k7d.agent_token={TOKEN} k7d.blk=vda:/mnt:ext4:rw\n");
        let got = sanitize_cmdline(&line);
        assert!(!got.contains(TOKEN));
        assert!(got.contains(&format!("k7d.agent_token={}", "x".repeat(TOKEN.len()))));
        assert!(got.contains("k7d.blk=vda:/mnt:ext4:rw"));
        assert!(got.ends_with('\n'));
    }

    #[test]
    fn authenticate_requires_the_token_first() {
        let required = required();
        let auth = |t: &str| Request::Auth {
            token: t.to_string(),
        };
        assert_eq!(authenticate(&required, &auth(TOKEN)), Ok(true));
        assert_eq!(
            authenticate(&required, &auth(&TOKEN.to_uppercase())),
            Ok(true)
        );
        assert_eq!(
            authenticate(&required, &auth(&TOKEN[1..])),
            Err("wrong agent token".to_string())
        );
        assert_eq!(
            authenticate(&required, &Request::Ping),
            Err("authentication required".to_string())
        );
        assert!(authenticate(&AgentToken::Malformed, &auth(TOKEN)).is_err());
        assert_eq!(authenticate(&AgentToken::Open, &Request::Ping), Ok(false));
    }

    #[test]
    fn post_fork_request_fields_default_off() {
        let Request::PostFork {
            entropy,
            hostname,
            machine_id,
            ssh_host_keys,
        } = serde_json::from_str::<Request>(r#"{"type":"post_fork"}"#).unwrap()
        else {
            panic!("not a post_fork");
        };
        assert!(entropy.is_empty() && hostname.is_none());
        assert!(!machine_id && !ssh_host_keys);
    }

    #[test]
    fn parse_mkdir_dirs_absent() {
        assert!(parse_mkdir_dirs("console=ttyS0 panic=1").is_none());
    }

    #[test]
    fn parse_mkdir_dirs_multi() {
        let dirs = parse_mkdir_dirs(
            "foo k7d.mkdir=/run/k7d/emptydir/emptydir-scratch,/run/k7d/emptydir/emptydir-cache bar",
        )
        .expect("present");
        assert_eq!(
            dirs,
            vec![
                "/run/k7d/emptydir/emptydir-scratch".to_string(),
                "/run/k7d/emptydir/emptydir-cache".to_string(),
            ]
        );
    }

    #[test]
    fn parse_mkdir_dirs_skips_empty_entries() {
        let dirs = parse_mkdir_dirs("k7d.mkdir=/a,,/b").expect("present");
        assert_eq!(dirs, vec!["/a".to_string(), "/b".to_string()]);
    }

    #[test]
    fn parse_virtiofs_shares_absent() {
        assert!(parse_virtiofs_shares("console=ttyS0 panic=1").is_none());
    }

    #[test]
    fn parse_virtiofs_shares_single() {
        let shares =
            parse_virtiofs_shares("foo k7d.virtiofs=k7fs:/mnt/state:rw bar").expect("present");
        assert_eq!(shares.len(), 1);
        assert_eq!(shares[0].tag, "k7fs");
        assert_eq!(shares[0].mount, "/mnt/state");
        assert!(!shares[0].readonly);
    }

    #[test]
    fn parse_virtiofs_shares_multi_mixed_ro_rw() {
        let shares = parse_virtiofs_shares(
            "console=ttyS0 k7d.virtiofs=k7fs:/mnt/state:rw,k7fs1:/mnt/cfg:ro,k7fs2:/mnt/data:rw",
        )
        .expect("present");
        assert_eq!(shares.len(), 3);
        assert_eq!(shares[0].tag, "k7fs");
        assert_eq!(shares[0].mount, "/mnt/state");
        assert!(!shares[0].readonly);
        assert_eq!(shares[1].tag, "k7fs1");
        assert_eq!(shares[1].mount, "/mnt/cfg");
        assert!(shares[1].readonly);
        assert_eq!(shares[2].tag, "k7fs2");
        assert_eq!(shares[2].mount, "/mnt/data");
        assert!(!shares[2].readonly);
    }

    #[test]
    fn parse_virtiofs_shares_default_mode_is_rw() {
        // Bare "tag:mount" with no third field defaults to rw.
        let shares = parse_virtiofs_shares("k7d.virtiofs=k7fs:/mnt/state").expect("present");
        assert_eq!(shares.len(), 1);
        assert!(!shares[0].readonly);
    }

    #[test]
    fn parse_blk_mounts_absent() {
        assert!(parse_blk_mounts("console=ttyS0 panic=1").is_none());
    }

    #[test]
    fn parse_blk_mounts_single_ro() {
        let mounts =
            parse_blk_mounts("foo k7d.blk=vda:/run/k7d/rootfs:erofs:ro bar").expect("present");
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].dev, "vda");
        assert_eq!(mounts[0].mount, "/run/k7d/rootfs");
        assert_eq!(mounts[0].fstype, "erofs");
        assert!(mounts[0].readonly);
    }

    #[test]
    fn parse_blk_mounts_multi_default_rw() {
        let mounts = parse_blk_mounts(
            "k7d.blk=vda:/run/k7d/rootfs:erofs:ro,vdb:/mnt/data:ext4,vdc:/mnt/scratch:xfs:rw",
        )
        .expect("present");
        assert_eq!(mounts.len(), 3);
        assert!(mounts[0].readonly);
        assert_eq!(mounts[1].dev, "vdb");
        assert_eq!(mounts[1].fstype, "ext4");
        assert!(!mounts[1].readonly, "missing mode defaults to rw");
        assert!(!mounts[2].readonly);
    }

    #[test]
    fn parse_blk_mounts_skips_malformed_entries() {
        let mounts = parse_blk_mounts(
            "k7d.blk=vda:/run/k7d/rootfs:erofs:ro,:/bad:ext4:rw,vdb::ext4:rw,vdc:/ok:",
        )
        .expect("present");
        assert_eq!(mounts.len(), 1, "empty dev/mount/fstype entries dropped");
        assert_eq!(mounts[0].dev, "vda");
    }

    #[test]
    fn parse_virtiofs_shares_skips_malformed_entries() {
        // Empty tag / empty mount entries are dropped, valid ones kept.
        let shares = parse_virtiofs_shares(
            "k7d.virtiofs=k7fs:/mnt/state:rw,:/mnt/bad:rw,k7fsX::ro,k7fs1:/mnt/ok:ro",
        )
        .expect("present");
        assert_eq!(shares.len(), 2);
        assert_eq!(shares[0].tag, "k7fs");
        assert_eq!(shares[1].tag, "k7fs1");
        assert_eq!(shares[1].mount, "/mnt/ok");
        assert!(shares[1].readonly);
    }
}
