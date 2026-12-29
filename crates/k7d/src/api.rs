//! Host-side agent client — vsock or serial transport.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::FromRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::devices::PipeSerialDevice;
use crate::vsock::AGENT_VSOCK_PORT;

pub use k7d_proto::agent::ServiceInfo;
use k7d_proto::agent::{PtyClientMsg, PtyServerMsg, Request, Response as AgentResponse};
type RawResponse = AgentResponse;

/// Which fork / restore fix-ups [`AgentClient::post_fork`] asks for.
/// `Default` asks for none: an RL rollout wants its
/// forks byte-identical. A tenant sandbox wants [`Self::tenant`].
///
/// Hooks in the guest's `/etc/k7d/post-fork.d/` and a gratuitous ARP on
/// every up interface with an IPv4 address run on every call.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PostFork {
    /// Credit 64 bytes of host entropy and re-key the guest CRNG.
    pub reseed_rng: bool,
    /// Set the guest hostname (and `/etc/hostname`).
    pub hostname: Option<String>,
    /// Write a fresh `/etc/machine-id`.
    pub machine_id: bool,
    /// Regenerate every `/etc/ssh/ssh_host_*_key` the guest has.
    pub ssh_host_keys: bool,
}

impl PostFork {
    /// Everything a fork handed to another tenant must not share with
    /// its siblings.
    #[must_use]
    pub fn tenant(hostname: Option<String>) -> Self {
        Self {
            reseed_rng: true,
            hostname,
            machine_id: true,
            ssh_host_keys: true,
        }
    }
}

/// What the guest changed for a [`PostFork`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PostForkReport {
    /// The CRNG was re-keyed from host entropy.
    pub reseeded: bool,
    /// The hostname set, or empty.
    pub hostname: String,
    /// The new machine id, or empty.
    pub machine_id: String,
    /// Host key files regenerated (none when the guest has no sshd keys).
    pub ssh_host_keys: Vec<String>,
    /// `post-fork.d` scripts that ran, in order.
    pub hooks: Vec<String>,
    /// Interfaces a gratuitous ARP went out on.
    pub garp: Vec<String>,
}

/// Bytes of host entropy [`AgentClient::post_fork`] sends.
const POST_FORK_ENTROPY_BYTES: usize = 64;

/// Fill `buf` from the host CSPRNG.
fn host_random(buf: &mut [u8]) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        // SAFETY: the pointer and length describe the unfilled tail of buf.
        let n =
            unsafe { libc::getrandom(buf[filled..].as_mut_ptr().cast(), buf.len() - filled, 0) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        filled += n.unsigned_abs();
    }
    Ok(())
}

/// Directory of per-CID agent tokens. Mode `0700`, files `0600`, so
/// uid `nobody` cannot read a token the daemon wrote for itself.
pub(crate) const AGENT_TOKEN_DIR: &str = "/run/k7d/agent-tokens";

/// 32–128 hex digits, even, so the agent can store them as raw bytes.
#[must_use]
pub fn is_agent_token(token: &str) -> bool {
    (32..=128).contains(&token.len())
        && token.len() % 2 == 0
        && token.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn agent_token_path(cid: u64) -> PathBuf {
    Path::new(AGENT_TOKEN_DIR).join(cid.to_string())
}

/// Write `token` for `cid`. A later [`AgentClient::connect_vsock`] reads
/// it and authenticates. Not deleted on VM drop: a fork source's husk
/// is dropped after the restored VM has reused the CID.
pub(crate) fn write_agent_token_file(cid: u64, token: &str) -> io::Result<()> {
    write_token_file(&agent_token_path(cid), token)
}

/// Token file for a Firecracker agent socket.
///
/// Native guests are keyed by host vsock CID. Every Firecracker guest
/// is CID 3 inside its own VM, so the host key is the published UDS
/// path. A `/proc/self/fd/N` magic link is not a key: that number is
/// reused, and a stale file would authenticate the next VM with the
/// previous guest's token.
pub(crate) fn fc_agent_token_path(uds: &Path) -> PathBuf {
    Path::new(AGENT_TOKEN_DIR).join(format!(
        "fc-{:016x}",
        fnv1a64(uds.as_os_str().as_encoded_bytes())
    ))
}

/// Write `token` for the published Firecracker vsock UDS. A later
/// [`AgentClient::connect_fc_uds`] on that path presents it. Skips a
/// `/proc` magic link; the daemon dials that itself and authenticates
/// from the VM record.
pub(crate) fn write_fc_agent_token_file(uds: &Path, token: &str) -> io::Result<()> {
    if uds.starts_with("/proc/") {
        return Ok(());
    }
    write_token_file(&fc_agent_token_path(uds), token)
}

/// Remove the token file for a published Firecracker vsock UDS.
///
/// The key is the socket path, which a later VM can publish again
/// (a sandbox recreated under the same name, or a restore onto the
/// old path). Leaving the file makes `connect_fc_uds` present the
/// previous guest's token. A `/proc` magic link is not a key. Missing
/// is success: teardown and a failed create both call this, and the
/// file is only written once a token was stored.
pub(crate) fn remove_fc_agent_token_file(uds: &Path) -> io::Result<()> {
    if uds.starts_with("/proc/") {
        return Ok(());
    }
    match std::fs::remove_file(fc_agent_token_path(uds)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn write_token_file(path: &Path, token: &str) -> io::Result<()> {
    if !is_agent_token(token) {
        return Err(io::Error::other(
            "agent token is not 32-128 even hex digits",
        ));
    }
    let dir = Path::new(AGENT_TOKEN_DIR);
    // Root (the test suite, and an unsplit daemon) must hand the
    // directory to uid `k7d`. Leaving it `0700` root makes the VM
    // broker's chmod return EPERM, which used to surface as
    // `build VM: pipe error`. The broker itself is not root and must
    // not chown: that syscall is outside its filter.
    // SAFETY: geteuid has no preconditions and cannot fail.
    let root = unsafe { libc::geteuid() } == 0;
    if root {
        crate::broker::hand_agent_token_dir_to_vm_broker().map_err(io::Error::other)?;
    } else {
        std::fs::create_dir_all(dir)?;
    }
    set_mode(dir, 0o700)?;
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, format!("{token}\n"))?;
    set_mode(&tmp, 0o600)?;
    if root {
        crate::broker::chown_agent_token_to_vm_broker(&tmp).map_err(io::Error::other)?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    let mut perms = std::fs::metadata(path)?.permissions();
    perms.set_mode(mode);
    std::fs::set_permissions(path, perms)
        .map_err(|e| io::Error::other(format!("chmod {mode:o} {}: {e}", path.display())))
}

pub(crate) fn read_agent_token_file(cid: u64) -> Option<String> {
    read_token_file(&agent_token_path(cid))
}

pub(crate) fn read_fc_agent_token_file(uds: &Path) -> Option<String> {
    if uds.starts_with("/proc/") {
        return None;
    }
    read_token_file(&fc_agent_token_path(uds))
}

fn read_token_file(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let token = text.trim();
    if is_agent_token(token) {
        Some(token.to_ascii_lowercase())
    } else {
        None
    }
}

/// A fresh agent token: 256 random bits as 64 hex digits, for a guest
/// booted with `k7d.agent_token=<token>` on its kernel cmdline.
pub fn new_agent_token() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    host_random(&mut bytes)?;
    Ok(bytes.iter().fold(String::with_capacity(64), |mut s, b| {
        // Writing to a String cannot fail.
        let _ = std::fmt::Write::write_fmt(&mut s, format_args!("{b:02x}"));
        s
    }))
}

/// Pong response from agent.
#[derive(Debug, Deserialize)]
pub struct PongResponse {
    /// Agent version.
    pub version: String,
    /// Supervised guest services. Empty on older agents.
    #[serde(default)]
    pub services: Vec<ServiceInfo>,
    /// Agent protocol version. `0` when the agent omitted it.
    #[serde(default)]
    pub proto_version: u32,
}

/// Exec result from agent.
#[derive(Debug, Deserialize)]
pub struct ExecResponse {
    /// Request ID.
    pub id: String,
    /// Process exit code.
    pub exit_code: i32,
    /// Captured stdout.
    pub stdout: String,
    /// Captured stderr.
    pub stderr: String,
}

/// Container start result from agent.
#[derive(Debug, Deserialize)]
pub struct ContainerStartResponse {
    /// Whether the operation succeeded.
    pub ok: bool,
    /// Error message if failed.
    pub error: String,
}

/// Container exec result from agent.
#[derive(Debug, Deserialize)]
pub struct ContainerExecResponse {
    /// Request ID.
    pub id: String,
    /// Process exit code.
    pub exit_code: i32,
    /// Captured stdout.
    pub stdout: String,
    /// Captured stderr.
    pub stderr: String,
}

/// Container list result from agent.
#[derive(Debug, Deserialize)]
pub struct ContainerListResponse {
    /// Names of running containers.
    pub containers: Vec<String>,
}

/// A container's writable-layer usage as measured inside the
/// guest, from [`AgentClient::container_usage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContainerUsage {
    /// Bytes the container's writable layer occupies right now.
    pub used_bytes: u64,
    /// Capacity of the filesystem holding that layer.
    pub capacity_bytes: u64,
    /// Whether that capacity is the container's alone. `false` means
    /// the pod's shared scratch disk, so `capacity_bytes` is a
    /// pod-level number and NOT a limit on this container — give the
    /// container its own image
    /// (`k7d.katakate.org/container-scratch-size`) to make it one.
    pub dedicated: bool,
}

/// Container output (stdout/stderr from main process) from agent.
#[derive(Debug, Deserialize)]
pub struct ContainerOutputResponse {
    /// Accumulated stdout from the container's main process.
    pub stdout: String,
    /// Accumulated stderr from the container's main process.
    pub stderr: String,
}

/// Container wait result from agent.
#[derive(Debug, Deserialize)]
pub struct ContainerWaitResponse {
    /// Container exit code.
    pub exit_code: i32,
}

/// Largest legitimate agent response is a `read_file` payload (base64
/// of a guest file). 64 MiB is well above any file we currently serve
/// and still a hard cap so a compromised guest cannot force unbounded
/// host allocation.
pub const MAX_AGENT_LINE_BYTES: usize = 64 << 20;

/// Errors from agent communication.
#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error("IO error: {0}")]
    Io(#[from] io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unexpected response type")]
    UnexpectedResponse,
    #[error("agent not ready within timeout")]
    Timeout,
    #[error("agent returned error: {0}")]
    Remote(String),
    /// Guest sent a line longer than [`MAX_AGENT_LINE_BYTES`]. The
    /// session is poisoned — framing is lost.
    #[error("agent response line exceeded {bytes} bytes")]
    Oversized { bytes: usize },
}

/// Transport-agnostic send/receive for the agent.
enum Transport {
    /// COM2 serial pipe — send via FIFO enqueue, receive via pipe.
    Serial {
        agent_serial: Arc<Mutex<PipeSerialDevice>>,
        read_file: std::fs::File,
    },
    /// `AF_VSOCK` stream socket.
    Vsock {
        read_file: std::fs::File,
        write_file: std::fs::File,
        /// Guest CID this socket is connected to. `rotate_token` rewrites
        /// that CID's token file so the next client presents the new one.
        cid: u64,
    },
    /// Firecracker's vsock Unix-socket proxy. Byte-identical
    /// to [`Transport::Vsock`] once the `CONNECT`/`OK` handshake is
    /// done; it is a separate variant so a failure names the transport
    /// the VM actually has.
    FcUds {
        read_file: std::fs::File,
        write_file: std::fs::File,
        /// Where to redial. Firecracker resets every vsock connection
        /// at each `PUT /snapshot/create`, so a client
        /// of a fork source sees EOF once per fork and reconnects.
        uds_path: std::path::PathBuf,
        port: u32,
    },
}

/// Redials an FC vsock proxy after the EOF a snapshot causes: how many
/// times one request is retried before the error is the caller's.
const FC_RECONNECT_ATTEMPTS: usize = 3;
/// How long each redial waits for the guest agent to accept again.
const FC_RECONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default deadline for one agent request. A native vsock read does not
/// treat EOF as fatal, so a connection whose backend `prepare_fork_source`
/// already replaced is polled until this elapses.
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// A connection to the guest agent.
pub struct AgentClient {
    transport: Transport,
    /// Bytes received past a newline, or a partial line. Needed once
    /// `read_response_line` reads in chunks instead of one byte at a time.
    leftover: Vec<u8>,
    /// Times an FC vsock proxy was redialled after a snapshot reset.
    fc_reconnects: u32,
    /// Deadline for one request's response. See [`Self::set_request_timeout`].
    request_timeout: Duration,
    /// Token this connection authenticated with, re-sent when an FC
    /// vsock proxy is redialled. See [`Self::authenticate`].
    token: Option<String>,
}

/// The agent parsed our request and refused it. Dialing again will
/// not make the token match.
fn auth_refusal(err: &AgentError) -> bool {
    match err {
        AgentError::Remote(message) => {
            message.contains("agent refused")
                || message.contains("authentication required")
                || message.contains("agent token")
        }
        _ => false,
    }
}

impl AgentClient {
    /// How many times this client transparently redialled a Firecracker
    /// vsock proxy after the guest was snapshotted — what a test uses to
    /// prove the reset happened *and* was survived.
    #[must_use]
    pub fn fc_reconnects(&self) -> u32 {
        self.fc_reconnects
    }

    /// Bound one request/response. The default is 30s.
    ///
    /// Callers that cannot make progress until this returns — the shim's
    /// log bridge, which owns the stdio FIFOs containerd waits on before
    /// `task.Delete` — must shorten it. A native vsock client polls a
    /// silent socket until the deadline, and `prepare_fork_source` leaves
    /// the source's old connections silent.
    pub fn set_request_timeout(&mut self, timeout: Duration) {
        self.request_timeout = timeout;
    }

    /// Create an agent client over the COM2 serial pipe.
    pub fn new(
        agent_serial: Arc<Mutex<PipeSerialDevice>>,
        _timeout: Duration,
    ) -> Result<Self, AgentError> {
        let read_fd = agent_serial.lock().unwrap().read_fd;
        // SAFETY: read_fd is a valid pipe fd from PipeSerialDevice;
        // F_DUPFD_CLOEXEC returns a new fd (CLOEXEC — a plain `dup` would
        // strip the flag the pipe was created with) that we take
        // ownership of via File::from_raw_fd.
        let dup_fd = unsafe { libc::fcntl(read_fd, libc::F_DUPFD_CLOEXEC, 0) };
        // SAFETY: dup_fd is a valid fd; setting O_NONBLOCK for async reads.
        unsafe {
            libc::fcntl(dup_fd, libc::F_SETFL, libc::O_NONBLOCK);
        }
        // SAFETY: we own dup_fd (just created via dup); File takes ownership.
        let read_file = unsafe { std::fs::File::from_raw_fd(dup_fd) };

        Ok(Self {
            transport: Transport::Serial {
                agent_serial,
                read_file,
            },
            leftover: Vec::new(),
            fc_reconnects: 0,
            token: None,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        })
    }

    /// Connect to the agent however this guest's backend publishes it.
    ///
    /// The one call every client should use: a shim, or the daemon's
    /// own reattach liveness probe, knows which sandbox it wants and
    /// not which VMM booted it. `AF_VSOCK` for native guests,
    /// Firecracker's vsock-UDS proxy for jailed ones.
    pub fn connect_endpoint(
        endpoint: &crate::guest::AgentEndpoint,
        timeout: Duration,
    ) -> Result<Self, AgentError> {
        match endpoint {
            crate::guest::AgentEndpoint::Vsock { cid } => Self::connect_vsock(*cid, timeout),
            crate::guest::AgentEndpoint::FcUds { path } => {
                Self::connect_fc_uds(std::path::Path::new(path), AGENT_VSOCK_PORT, timeout)
            }
        }
    }

    /// Connect to the agent via `AF_VSOCK`.
    ///
    /// CIDs 0–2 are hypervisor / local / host — never a guest. Firecracker
    /// VMs publish `guest_cid = 0` (`NO_HOST_CID`) plus `FcUds`; dialling
    /// that over `AF_VSOCK` hangs in a blocking `connect()` with no timeout
    /// (k7-forked CHALLENGES #15). Fail loud instead of waiting on kubelet's
    /// exec deadline.
    pub fn connect_vsock(guest_cid: u64, timeout: Duration) -> Result<Self, AgentError> {
        let mut client = Self::connect_vsock_unauthenticated(guest_cid, timeout)?;
        if let Some(token) = read_agent_token_file(guest_cid) {
            client.authenticate(&token)?;
        }
        Ok(client)
    }

    /// Dial the agent and do not present a token.
    ///
    /// [`Self::connect_vsock`] reads `/run/k7d/agent-tokens/<cid>` and
    /// authenticates. This one does not, so a test can show that a
    /// connection with no token is refused. A client that will run
    /// commands wants [`Self::connect_vsock`].
    pub fn connect_vsock_unauthenticated(
        guest_cid: u64,
        timeout: Duration,
    ) -> Result<Self, AgentError> {
        if guest_cid < crate::vsock::DEFAULT_GUEST_CID {
            return Err(AgentError::Remote(format!(
                "refusing AF_VSOCK CID {guest_cid}: CIDs 0–2 are hypervisor/local/host, \
                 never a guest — Firecracker guests must be dialled via FcUds"
            )));
        }
        let deadline = std::time::Instant::now() + timeout;

        loop {
            match Self::try_vsock_connect(guest_cid) {
                Ok(client) => return Ok(client),
                Err(_) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn try_vsock_connect(guest_cid: u64) -> Result<Self, AgentError> {
        // SAFETY: creating an AF_VSOCK stream socket; no preconditions.
        let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(AgentError::Io(io::Error::last_os_error()));
        }

        let addr = libc::sockaddr_vm {
            svm_family: libc::AF_VSOCK as u16,
            svm_reserved1: 0,
            svm_port: AGENT_VSOCK_PORT,
            svm_cid: guest_cid as u32,
            svm_zero: [0u8; 4],
        };

        // SAFETY: fd is a valid socket; addr is a properly initialized sockaddr_vm.
        if unsafe {
            libc::connect(
                fd,
                (&raw const addr).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_vm>() as u32,
            )
        } < 0
        {
            let err = io::Error::last_os_error();
            // SAFETY: fd is a valid socket fd we just created.
            unsafe { libc::close(fd) };
            return Err(AgentError::Io(err));
        }

        // A blocking read on a vsock socket never wakes if the guest
        // agent stops responding, which turns the request deadline in
        // `read_response_line` into dead code and can wedge a caller
        // forever. A 1s receive timeout surfaces as `WouldBlock`, which
        // the read loops treat as "poll again until the deadline".
        let tv = libc::timeval {
            tv_sec: 1,
            tv_usec: 0,
        };
        // SAFETY: fd is a valid connected socket; tv is a valid timeval.
        if unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const tv).cast::<libc::c_void>(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        } < 0
        {
            let err = io::Error::last_os_error();
            // SAFETY: fd is a valid socket fd we just created.
            unsafe { libc::close(fd) };
            return Err(AgentError::Io(err));
        }

        // SAFETY: fd is a connected socket; File takes ownership.
        let read_file = unsafe { std::fs::File::from_raw_fd(fd) };
        let write_file = read_file.try_clone()?;

        Ok(Self {
            transport: Transport::Vsock {
                read_file,
                write_file,
                cid: guest_cid,
            },
            leftover: Vec::new(),
            fc_reconnects: 0,
            token: None,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        })
    }

    /// Connect to the agent through Firecracker's vsock Unix socket.
    ///
    /// Firecracker multiplexes guest vsock ports over one host UDS: the
    /// host connects to `uds_path`, sends `CONNECT <port>\n`, and gets
    /// `OK <host-side port>\n` back once the guest has accepted. If
    /// nothing is listening on that guest port, Firecracker closes the
    /// connection instead of answering — which is exactly what a VM
    /// whose agent has not come up yet looks like, so the whole
    /// handshake is retried until `timeout`.
    pub fn connect_fc_uds(
        uds_path: &std::path::Path,
        port: u32,
        timeout: Duration,
    ) -> Result<Self, AgentError> {
        let deadline = Instant::now() + timeout;
        loop {
            match Self::try_fc_uds_connect(uds_path, port) {
                Ok(client) => return Ok(client),
                // The socket is up and the agent answered. Retrying a
                // refused token for the whole deadline just hides it.
                Err(e) if auth_refusal(&e) => return Err(e),
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn try_fc_uds_connect(uds_path: &std::path::Path, port: u32) -> Result<Self, AgentError> {
        let mut stream = std::os::unix::net::UnixStream::connect(uds_path)?;
        // Same 1s receive timeout as the vsock transport: the read loops
        // treat `WouldBlock` as "poll again until the deadline", and a
        // guest that stops answering must not wedge the caller forever.
        stream.set_read_timeout(Some(Duration::from_secs(1)))?;
        stream.write_all(format!("CONNECT {port}\n").as_bytes())?;
        stream.flush()?;

        // Read exactly the handshake line — one byte at a time, because
        // anything read past the newline belongs to the agent's NDJSON
        // stream and there is nowhere to put it back.
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            match stream.read(&mut byte) {
                Ok(0) => {
                    return Err(AgentError::Remote(format!(
                        "firecracker closed the vsock proxy at {}: nothing is listening \
                         on guest port {port}",
                        uds_path.display()
                    )))
                }
                Ok(_) if byte[0] == b'\n' => break,
                Ok(_) => line.push(byte[0]),
                Err(e) => return Err(AgentError::Io(e)),
            }
            if line.len() > 64 {
                return Err(AgentError::Remote(
                    "firecracker vsock handshake line is too long".to_string(),
                ));
            }
        }
        let reply = String::from_utf8_lossy(&line).trim().to_string();
        if !reply.starts_with("OK ") {
            return Err(AgentError::Remote(format!(
                "firecracker vsock handshake answered {reply:?}, wanted \"OK <port>\""
            )));
        }

        let read_file = std::fs::File::from(std::os::unix::io::OwnedFd::from(stream));
        let write_file = read_file.try_clone()?;
        let mut client = Self {
            transport: Transport::FcUds {
                read_file,
                write_file,
                uds_path: uds_path.to_path_buf(),
                port,
            },
            leftover: Vec::new(),
            fc_reconnects: 0,
            token: None,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        };
        // A guest that `post_fork` already rotated, or that was booted
        // with `k7d.agent_token=`, refuses the next connection until
        // this. No file means the agent is still open.
        if let Some(token) = read_fc_agent_token_file(uds_path) {
            // A snapshot can swallow the answer. The caller dials again.
            client.request_timeout = Duration::from_secs(2);
            client.authenticate(&token)?;
            client.request_timeout = DEFAULT_REQUEST_TIMEOUT;
        }
        Ok(client)
    }

    /// Redial an FC vsock proxy in place. `None` for other transports.
    fn reconnect_fc(&mut self) -> Option<Result<(), AgentError>> {
        let Transport::FcUds { uds_path, port, .. } = &self.transport else {
            return None;
        };
        let (uds_path, port) = (uds_path.clone(), *port);
        log::info!(
            "agent: vsock proxy {} closed (snapshot reset) — reconnecting",
            uds_path.display()
        );
        let fresh = match Self::connect_fc_uds(&uds_path, port, FC_RECONNECT_TIMEOUT) {
            Ok(fresh) => fresh,
            Err(e) => return Some(Err(e)),
        };
        self.transport = fresh.transport;
        self.leftover.clear();
        self.fc_reconnects += 1;
        Some(match self.token.clone() {
            Some(token) => self.auth_exchange(&token),
            None => Ok(()),
        })
    }

    /// Send `auth` and read its answer, outside [`Self::send_request`]
    /// so a redial can re-authenticate without recursing into itself.
    fn auth_exchange(&mut self, token: &str) -> Result<(), AgentError> {
        let mut json = serde_json::to_string(&Request::Auth {
            token: token.to_string(),
        })?;
        json.push('\n');
        self.send_bytes(json.as_bytes());
        let line = self.read_response_line(self.request_timeout)?;
        match serde_json::from_str(line.trim())? {
            RawResponse::AuthResult { ok: true, .. } => Ok(()),
            RawResponse::AuthResult { ok: false, error } => Err(AgentError::Remote(format!(
                "agent refused the connection: {error}"
            ))),
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    fn send_bytes(&mut self, data: &[u8]) {
        match &mut self.transport {
            Transport::Serial { agent_serial, .. } => {
                const CHUNK_SIZE: usize = 32;
                for chunk in data.chunks(CHUNK_SIZE) {
                    {
                        let mut dev = agent_serial.lock().unwrap();
                        for &byte in chunk {
                            dev.enqueue_input(byte);
                        }
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            Transport::Vsock { write_file, .. } | Transport::FcUds { write_file, .. } => {
                let _ = write_file.write_all(data);
            }
        }
    }

    fn read_response_line(&mut self, timeout: Duration) -> Result<String, AgentError> {
        let deadline = Instant::now() + timeout;
        // On Firecracker's proxy `read` returning 0 is the peer
        // hanging up, which is exactly what a snapshot of this guest
        // does to every connection — waiting the deadline out on it
        // would turn every fork into a 30 s stall for the parent's
        // clients. The other transports keep their poll-to-deadline
        // behaviour (and the `Timeout` their callers match on).
        let (read_file, eof_fatal) = match &mut self.transport {
            Transport::Serial { read_file, .. } | Transport::Vsock { read_file, .. } => {
                (read_file as &mut dyn Read, false)
            }
            Transport::FcUds { read_file, .. } => (read_file as &mut dyn Read, true),
        };
        read_capped_line(read_file, &mut self.leftover, Some(deadline), eof_fatal)
    }

    /// One request/response round trip. On an FC vsock proxy, an EOF
    /// (the reset Firecracker sends at every snapshot of this guest) is
    /// answered by redialling and **re-sending the request**, up to
    /// [`FC_RECONNECT_ATTEMPTS`] times; a request that was mid-flight
    /// when the source was snapshotted is therefore delivered twice if
    /// the agent got the first copy. k7d only snapshots a guest while
    /// no daemon request is in flight against it, so that case is a
    /// client racing its own fork, which the spec accepts.
    fn send_request(&mut self, req: &Request) -> Result<AgentResponse, AgentError> {
        let mut json = serde_json::to_string(req)?;
        json.push('\n');
        let mut attempts = 0;
        loop {
            self.send_bytes(json.as_bytes());
            match self.read_response_line(self.request_timeout) {
                Ok(line) => {
                    return match serde_json::from_str(line.trim())? {
                        RawResponse::AuthResult { ok: false, error } => Err(AgentError::Remote(
                            format!("agent refused the connection: {error}"),
                        )),
                        resp => Ok(resp),
                    };
                }
                Err(AgentError::Io(e))
                    if e.kind() == io::ErrorKind::UnexpectedEof
                        && attempts < FC_RECONNECT_ATTEMPTS =>
                {
                    let Some(reconnected) = self.reconnect_fc() else {
                        return Err(AgentError::Io(e));
                    };
                    reconnected?;
                    attempts += 1;
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Present the token the guest was booted with
    /// (`k7d.agent_token=`). Must be the first request on the
    /// connection; the agent closes it otherwise. A Firecracker proxy
    /// redial re-sends it. An agent booted without a token answers an
    /// error rather than accepting it.
    pub fn authenticate(&mut self, token: &str) -> Result<(), AgentError> {
        match self.send_request(&Request::Auth {
            token: token.to_string(),
        })? {
            RawResponse::AuthResult { ok: true, .. } => {
                self.token = Some(token.to_string());
                Ok(())
            }
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    /// Run the fork / restore fix-ups `fixups` asks for, then the
    /// guest's `post-fork.d` hooks and a gratuitous
    /// ARP, then [`Self::rotate_token`] so the fork does not keep its
    /// source's agent token. The connection this is called on stays
    /// authenticated. The next connection must present the new token;
    /// a vsock client finds it in `/run/k7d/agent-tokens/<cid>`.
    ///
    /// Call it on a fork before handing the fork to anyone; until
    /// then the fork shares its source's CRNG state.
    pub fn post_fork(&mut self, fixups: &PostFork) -> Result<PostForkReport, AgentError> {
        let entropy = if fixups.reseed_rng {
            let mut bytes = [0u8; POST_FORK_ENTROPY_BYTES];
            host_random(&mut bytes)?;
            base64_encode(&bytes)
        } else {
            String::new()
        };
        let req = Request::PostFork {
            entropy,
            hostname: fixups.hostname.clone(),
            machine_id: fixups.machine_id,
            ssh_host_keys: fixups.ssh_host_keys,
        };
        let report = match self.send_request(&req)? {
            RawResponse::PostForkResult {
                ok: true,
                reseeded,
                hostname,
                machine_id,
                ssh_host_keys,
                hooks,
                garp,
                ..
            } => PostForkReport {
                reseeded,
                hostname,
                machine_id,
                ssh_host_keys,
                hooks,
                garp,
            },
            RawResponse::PostForkResult {
                ok: false, error, ..
            } => return Err(AgentError::Remote(format!("post_fork: {error}"))),
            _ => return Err(AgentError::UnexpectedResponse),
        };
        self.rotate_after_post_fork()?;
        Ok(report)
    }

    /// Token this connection last presented or rotated to.
    #[must_use]
    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    fn rotate_after_post_fork(&mut self) -> Result<(), AgentError> {
        let token = new_agent_token()?;
        self.rotate_token(&token)?;
        if let Some(cid) = self.vsock_cid() {
            write_agent_token_file(cid, &token).map_err(AgentError::Io)?;
        }
        if let Some(path) = self.fc_uds_path() {
            let path = path.to_path_buf();
            write_fc_agent_token_file(&path, &token).map_err(AgentError::Io)?;
        }
        Ok(())
    }

    fn fc_uds_path(&self) -> Option<&Path> {
        match &self.transport {
            Transport::FcUds { uds_path, .. } => Some(uds_path),
            _ => None,
        }
    }

    /// Replace the guest's agent token. The connection this is called
    /// on is already authenticated and stays that way. A native VM's
    /// token file is updated by [`Self::post_fork`], which is the caller.
    pub fn rotate_token(&mut self, token: &str) -> Result<(), AgentError> {
        match self.send_request(&Request::RotateToken {
            token: token.to_string(),
        })? {
            RawResponse::RotateTokenResult { ok: true, .. } => {
                self.token = Some(token.to_string());
                Ok(())
            }
            RawResponse::RotateTokenResult { ok: false, error } => {
                Err(AgentError::Remote(format!("rotate_token: {error}")))
            }
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    fn vsock_cid(&self) -> Option<u64> {
        match self.transport {
            Transport::Vsock { cid, .. } => Some(cid),
            _ => None,
        }
    }

    /// Ping the agent and get version info.
    pub fn ping(&mut self) -> Result<PongResponse, AgentError> {
        match self.send_request(&Request::Ping)? {
            AgentResponse::Pong {
                version,
                services,
                proto_version,
            } => {
                k7d_proto::accept_version(k7d_proto::AGENT_PROTO_VERSION, proto_version)
                    .map_err(AgentError::Remote)?;
                Ok(PongResponse {
                    version,
                    services,
                    proto_version,
                })
            }
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    /// Execute a command in the guest and return the result.
    pub fn exec(&mut self, args: &[&str]) -> Result<ExecResponse, AgentError> {
        let id = format!(
            "{:x}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let req = Request::Exec {
            id: id.clone(),
            args: args.iter().copied().map(String::from).collect(),
        };
        match self.send_request(&req)? {
            AgentResponse::ExecResult {
                id: _,
                exit_code,
                stdout,
                stderr,
            } => Ok(ExecResponse {
                id,
                exit_code,
                stdout,
                stderr,
            }),
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    /// Write a file inside the guest at the given path.
    pub fn write_file(&mut self, guest_path: &str, data: &[u8]) -> Result<(), AgentError> {
        let req = Request::WriteFile {
            path: guest_path.to_string(),
            data: base64_encode(data),
        };
        match self.send_request(&req)? {
            AgentResponse::WriteFileResult { ok, error } => {
                if ok {
                    Ok(())
                } else {
                    Err(AgentError::Remote(error))
                }
            }
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    /// Mount a virtio-blk device inside the guest (image-slot
    /// attach): the agent flushes the device's buffer
    /// cache (`BLKFLSBUF`) and mounts it at `mountpoint`.
    pub fn mount_blk(
        &mut self,
        device: &str,
        fstype: &str,
        mountpoint: &str,
        ro: bool,
    ) -> Result<(), AgentError> {
        let req = Request::MountBlk {
            device: device.to_string(),
            fstype: fstype.to_string(),
            mountpoint: mountpoint.to_string(),
            ro,
        };
        match self.send_request(&req)? {
            AgentResponse::MountBlkResult { ok, error } => {
                if ok {
                    Ok(())
                } else {
                    Err(AgentError::Remote(error))
                }
            }
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    /// Read a file from the guest at the given path.
    pub fn read_file(&mut self, guest_path: &str) -> Result<Vec<u8>, AgentError> {
        let req = Request::ReadFile {
            path: guest_path.to_string(),
        };
        match self.send_request(&req)? {
            AgentResponse::ReadFileResult { ok, data, error } => {
                if ok {
                    base64_decode(&data)
                        .map_err(|e| AgentError::Remote(format!("base64 decode: {e}")))
                } else {
                    Err(AgentError::Remote(error))
                }
            }
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    /// Start a container from an OCI bundle inside the guest.
    pub fn container_start(&mut self, name: &str, bundle_path: &str) -> Result<(), AgentError> {
        let req = Request::ContainerStart {
            name: name.to_string(),
            bundle: bundle_path.to_string(),
        };
        match self.send_request(&req)? {
            AgentResponse::ContainerStartResult { ok, error } => {
                if ok {
                    Ok(())
                } else {
                    Err(AgentError::Remote(error))
                }
            }
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    /// Execute a command inside a running container.
    ///
    /// Dispatches `runc exec` asynchronously on the agent side, then polls
    /// for the result. The agent connection is not blocked while the exec
    /// runs — other requests (ping, list, output) can be sent concurrently
    /// on a separate connection.
    pub fn container_exec(
        &mut self,
        name: &str,
        args: &[&str],
    ) -> Result<ContainerExecResponse, AgentError> {
        let id = format!(
            "{:x}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );

        // Dispatch the exec (returns immediately)
        let req = Request::ContainerExec {
            name: name.to_string(),
            id: id.clone(),
            args: args.iter().copied().map(String::from).collect(),
        };
        match self.send_request(&req)? {
            AgentResponse::ContainerExecResult { ok, error, .. } => {
                if !ok {
                    return Err(AgentError::Remote(error));
                }
            }
            _ => return Err(AgentError::UnexpectedResponse),
        }

        // Poll for completion
        loop {
            let wait_req = Request::ContainerWaitExec { id: id.clone() };
            match self.send_request(&wait_req)? {
                AgentResponse::ContainerWaitExecResult {
                    done: true,
                    exit_code,
                    stdout,
                    stderr,
                    ..
                } => {
                    return Ok(ContainerExecResponse {
                        id,
                        exit_code,
                        stdout,
                        stderr,
                    });
                }
                AgentResponse::ContainerWaitExecResult { done: false, .. } => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                _ => return Err(AgentError::UnexpectedResponse),
            }
        }
    }

    /// Stop and delete a running container.
    pub fn container_stop(&mut self, name: &str) -> Result<(), AgentError> {
        let req = Request::ContainerStop {
            name: name.to_string(),
        };
        match self.send_request(&req)? {
            AgentResponse::ContainerStopResult { ok, error } => {
                if ok {
                    Ok(())
                } else {
                    Err(AgentError::Remote(error))
                }
            }
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    /// List all running containers inside the guest.
    pub fn container_list(&mut self) -> Result<ContainerListResponse, AgentError> {
        match self.send_request(&Request::ContainerList)? {
            AgentResponse::ContainerListResult { containers } => {
                Ok(ContainerListResponse { containers })
            }
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    /// Block until a container's init process exits. Returns the exit code.
    pub fn container_wait(&mut self, name: &str) -> Result<ContainerWaitResponse, AgentError> {
        let req = Request::ContainerWait {
            name: name.to_string(),
        };
        match self.send_request(&req)? {
            AgentResponse::ContainerWaitResult {
                ok,
                exit_code,
                error,
            } => {
                if ok {
                    Ok(ContainerWaitResponse { exit_code })
                } else {
                    Err(AgentError::Remote(error))
                }
            }
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    /// Non-blocking probe for a container's natural exit.
    /// `Ok(None)` while the init process runs, `Ok(Some(code))`
    /// once it exited — the real exit code, reaped by the agent
    /// (guest PID 1) via `waitpid`.
    pub fn container_wait_poll(&mut self, name: &str) -> Result<Option<i32>, AgentError> {
        let req = Request::ContainerWaitPoll {
            name: name.to_string(),
        };
        match self.send_request(&req)? {
            AgentResponse::ContainerWaitPollResult {
                ok: false, error, ..
            } => Err(AgentError::Remote(error)),
            AgentResponse::ContainerWaitPollResult {
                done: true,
                exit_code,
                ..
            } => Ok(Some(exit_code)),
            AgentResponse::ContainerWaitPollResult { .. } => Ok(None),
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    /// Send a signal to a container's init process.
    pub fn container_signal(&mut self, name: &str, signal: i32) -> Result<(), AgentError> {
        let req = Request::ContainerSignal {
            name: name.to_string(),
            signal,
        };
        match self.send_request(&req)? {
            AgentResponse::ContainerSignalResult { ok, error } => {
                if ok {
                    Ok(())
                } else {
                    Err(AgentError::Remote(error))
                }
            }
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    /// Writable-layer usage of a container, measured inside
    /// the guest.
    ///
    /// This is the surface that makes ephemeral-storage usage
    /// observable from outside the guest: any host process that knows
    /// the VM's vsock CID (`k7d::control::Request::ListVms` reports it)
    /// can ask. It deliberately does not ride the CRI stats path —
    /// containerd only decodes a cgroups `Metrics` payload there, and
    /// that message has no field for filesystem usage.
    pub fn container_usage(&mut self, name: &str) -> Result<ContainerUsage, AgentError> {
        let req = Request::ContainerUsage {
            name: name.to_string(),
        };
        match self.send_request(&req)? {
            AgentResponse::ContainerUsageResult {
                ok,
                used_bytes,
                capacity_bytes,
                dedicated,
                error,
            } => {
                if ok {
                    Ok(ContainerUsage {
                        used_bytes,
                        capacity_bytes,
                        dedicated,
                    })
                } else {
                    Err(AgentError::Remote(error))
                }
            }
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    /// Open a dedicated PTY exec session (interactive
    /// `kubectl exec -it`). Establishes its own connection to the
    /// guest, performs the `container_exec_pty` handshake, and returns
    /// the streaming session.
    ///
    /// Needs a socket transport (`AF_VSOCK` or Firecracker's vsock
    /// UDS), because the session splits the connection into an
    /// independent reader and writer; the serial fallback multiplexes
    /// one FIFO and cannot.
    #[allow(clippy::too_many_arguments)]
    pub fn connect_pty_exec(
        endpoint: &crate::guest::AgentEndpoint,
        timeout: Duration,
        name: &str,
        exec_id: &str,
        args: &[&str],
        term: &str,
        rows: u16,
        cols: u16,
    ) -> Result<PtyExecSession, AgentError> {
        Self::streaming_exec(
            endpoint,
            timeout,
            &Request::ContainerExecPty {
                name: name.to_string(),
                id: exec_id.to_string(),
                args: args.iter().copied().map(String::from).collect(),
                term: term.to_string(),
                rows,
                cols,
                tty: true,
                resume: None,
            },
        )
    }

    /// Like [`Self::connect_pty_exec`], with three pipes instead of a
    /// terminal: every byte passes unchanged, stderr stays separate, and
    /// [`PtyExecWriter::send_eof`] closes the command's stdin. The session
    /// connects again when a snapshot cuts it, and the command goes on.
    pub fn connect_pipe_exec(
        endpoint: &crate::guest::AgentEndpoint,
        timeout: Duration,
        name: &str,
        args: &[String],
    ) -> Result<PtyExecSession, AgentError> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        Self::streaming_exec(
            endpoint,
            timeout,
            &Request::ContainerExecPty {
                name: name.to_string(),
                id: format!("{nanos:x}-{:x}-{next:x}", std::process::id()),
                args: args.to_vec(),
                term: String::new(),
                rows: 0,
                cols: 0,
                tty: false,
                resume: None,
            },
        )
    }

    fn streaming_exec(
        endpoint: &crate::guest::AgentEndpoint,
        timeout: Duration,
        req: &Request,
    ) -> Result<PtyExecSession, AgentError> {
        // The agent starts a command without a terminal only once for one
        // id, so that request can be sent again.
        let again = matches!(req, Request::ContainerExecPty { tty: false, .. });
        let deadline = Instant::now() + timeout;
        let (read, write, pending, received) = loop {
            match Self::streaming_dial(endpoint, deadline, req, again) {
                Err(AgentError::Io(_) | AgentError::Timeout)
                    if again && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(20));
                }
                other => break other?,
            }
        };
        Ok(PtyExecSession {
            read,
            pending,
            received: 0,
            again: received.map(|_| (endpoint.clone(), req.clone())),
            writer: PtyExecWriter {
                write: Arc::new(Mutex::new(ExecWire {
                    file: Some(write),
                    resumes: received.is_some(),
                    ..ExecWire::default()
                })),
            },
        })
    }

    /// One connection for a streaming exec, after its handshake: the two
    /// halves, bytes that came with the answer, and the agent's count of
    /// client messages.
    fn streaming_dial(
        endpoint: &crate::guest::AgentEndpoint,
        deadline: Instant,
        req: &Request,
        probe: bool,
    ) -> Result<(std::fs::File, std::fs::File, Vec<u8>, Option<u64>), AgentError> {
        let left = deadline.saturating_duration_since(Instant::now());
        let client = Self::connect_endpoint(endpoint, left)?;
        let (Transport::Vsock {
            mut read_file,
            mut write_file,
            ..
        }
        | Transport::FcUds {
            mut read_file,
            mut write_file,
            ..
        }) = client.transport
        else {
            return Err(AgentError::Remote(
                "PTY exec requires a socket transport".to_string(),
            ));
        };
        let mut json = serde_json::to_string(req)?;
        json.push('\n');
        write_file.write_all(json.as_bytes())?;
        let mut pending = Vec::new();
        // The socket's own receive timeout is one second.
        let line = loop {
            match read_stream_line(&mut read_file, &mut pending) {
                Err(AgentError::Timeout) if Instant::now() < deadline => {
                    if probe {
                        write_file.write_all(b"\n")?;
                    }
                }
                other => break other?,
            }
        };
        match serde_json::from_str::<AgentResponse>(line.trim())? {
            AgentResponse::ContainerExecPtyResult {
                ok: true, received, ..
            } => Ok((read_file, write_file, pending, received)),
            AgentResponse::ContainerExecPtyResult { error, .. } => Err(AgentError::Remote(error)),
            _ => Err(AgentError::UnexpectedResponse),
        }
    }

    /// Read stdout/stderr from a container's main process, starting at
    /// byte `offset` and reading up to `limit` bytes. Use offset=0 and
    /// limit=0 (agent defaults to 1 MiB) for a simple read.
    pub fn container_output(
        &mut self,
        name: &str,
        offset: u64,
        limit: usize,
    ) -> Result<ContainerOutputResponse, AgentError> {
        let req = Request::ContainerOutput {
            name: name.to_string(),
            offset,
            limit,
        };
        match self.send_request(&req)? {
            AgentResponse::ContainerOutputResult {
                ok,
                stdout,
                stderr,
                error,
            } => {
                if ok {
                    Ok(ContainerOutputResponse { stdout, stderr })
                } else {
                    Err(AgentError::Remote(error))
                }
            }
            _ => Err(AgentError::UnexpectedResponse),
        }
    }
}

/// Event streamed from a PTY exec session.
#[derive(Debug)]
pub enum PtyEvent {
    /// Bytes the exec process wrote to its terminal, or to stdout.
    Stdout(Vec<u8>),
    /// Bytes on stderr. Only without a terminal.
    Stderr(Vec<u8>),
    /// The exec process exited (128+signal for signal deaths). Final
    /// event — the agent sends nothing after it.
    Exit(i32),
}

/// Thread-safe write handle of a PTY exec session. Cloneable
/// so e.g. the shim's `ResizePty` handler can inject `winch` messages
/// while the bridge thread pumps stdin.
#[derive(Clone)]
pub struct PtyExecWriter {
    write: Arc<Mutex<ExecWire>>,
}

/// More than the sockets between k7d and the agent can hold.
const KEPT_BYTES: usize = 1 << 20;
/// How long a cut session tries to connect again.
const RESUME_TIMEOUT: Duration = Duration::from_secs(15);

/// The way to the agent, and the last messages for the next connection.
#[derive(Default)]
struct ExecWire {
    /// `None` while the session has no connection.
    file: Option<std::fs::File>,
    resumes: bool,
    closed: bool,
    sent: u64,
    kept: VecDeque<String>,
    kept_bytes: usize,
}

impl ExecWire {
    fn write(&mut self, line: &str) -> io::Result<()> {
        match &mut self.file {
            Some(file) => file.write_all(line.as_bytes()),
            None => Err(io::ErrorKind::NotConnected.into()),
        }
    }
}

impl PtyExecWriter {
    fn send_value(&self, value: &impl serde::Serialize) -> Result<(), AgentError> {
        let mut s = serde_json::to_string(value)?;
        s.push('\n');
        let mut wire = self.write.lock().unwrap();
        if !wire.resumes {
            return Ok(wire.write(&s)?);
        }
        while wire.file.is_none() && !wire.closed {
            drop(wire);
            std::thread::sleep(Duration::from_millis(10));
            wire = self.write.lock().unwrap();
        }
        if wire.closed {
            return Err(AgentError::Io(io::ErrorKind::NotConnected.into()));
        }
        if wire.write(&s).is_err() {
            wire.file = None; // The next connection gets the message.
        }
        wire.sent += 1;
        wire.kept_bytes += s.len();
        wire.kept.push_back(s);
        while wire.kept_bytes > KEPT_BYTES {
            wire.kept_bytes -= wire.kept.pop_front().map_or(0, |l| l.len());
        }
        Ok(())
    }

    /// Write keystrokes to the exec process's PTY.
    pub fn send_stdin(&self, bytes: &[u8]) -> Result<(), AgentError> {
        self.send_value(&PtyClientMsg::Stdin {
            data: base64_encode(bytes),
        })
    }

    /// Resize the exec process's PTY (delivers SIGWINCH in the guest).
    pub fn send_winch(&self, rows: u16, cols: u16) -> Result<(), AgentError> {
        self.send_value(&PtyClientMsg::Winch { rows, cols })
    }

    /// Detach: the agent hangs the session up (SIGHUP to the PTY's
    /// foreground process group, SIGKILL fallback after 2s).
    pub fn send_eof(&self) -> Result<(), AgentError> {
        self.send_value(&PtyClientMsg::Eof)
    }
}

/// A live PTY exec session (post-handshake). Owns the read
/// half of the dedicated vsock connection; writes go through the
/// shared [`PtyExecWriter`].
pub struct PtyExecSession {
    read: std::fs::File,
    /// Bytes received but not yet consumed as a full line. Preserved
    /// across [`AgentError::Timeout`] returns so no data is lost when
    /// a read timeout fires mid-line.
    pending: Vec<u8>,
    writer: PtyExecWriter,
    /// Messages from the agent.
    received: u64,
    /// How to connect again. `None` for a terminal.
    again: Option<(crate::guest::AgentEndpoint, Request)>,
}

impl Drop for PtyExecSession {
    fn drop(&mut self) {
        let mut wire = self.writer.write.lock().unwrap();
        if wire.resumes {
            wire.closed = true;
            wire.file = None;
        }
    }
}

impl PtyExecSession {
    /// Clone the thread-safe write handle.
    #[must_use]
    pub fn writer(&self) -> PtyExecWriter {
        self.writer.clone()
    }

    /// Write keystrokes to the exec process's PTY.
    pub fn send_stdin(&self, bytes: &[u8]) -> Result<(), AgentError> {
        self.writer.send_stdin(bytes)
    }

    /// Resize the exec process's PTY.
    pub fn send_winch(&self, rows: u16, cols: u16) -> Result<(), AgentError> {
        self.writer.send_winch(rows, cols)
    }

    /// Detach from the session (agent hangs it up).
    pub fn send_eof(&self) -> Result<(), AgentError> {
        self.writer.send_eof()
    }

    /// Set (or clear) a receive timeout on the session socket.
    /// [`Self::read_event`] returns [`AgentError::Timeout`] when it
    /// fires; buffered partial data is preserved, so callers can just
    /// retry.
    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> Result<(), AgentError> {
        use std::os::unix::io::AsRawFd;
        let (secs, micros) = timeout.map_or((0, 0), |d| (d.as_secs(), d.subsec_micros()));
        #[allow(clippy::cast_possible_wrap)]
        let tv = libc::timeval {
            tv_sec: secs as libc::time_t,
            tv_usec: libc::suseconds_t::from(micros),
        };
        // SAFETY: the fd is a valid connected socket owned by `read`;
        // SO_RCVTIMEO reads a properly initialized timeval.
        let rc = unsafe {
            libc::setsockopt(
                self.read.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const tv).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(AgentError::Io(io::Error::last_os_error()));
        }
        Ok(())
    }

    /// Connect again and send what the agent did not get.
    fn resume(&mut self) -> Result<(), AgentError> {
        let Some((endpoint, mut req)) = self.again.clone() else {
            return Err(AgentError::UnexpectedResponse);
        };
        if let Request::ContainerExecPty { resume, .. } = &mut req {
            *resume = Some(self.received);
        }
        let deadline = Instant::now() + RESUME_TIMEOUT;
        loop {
            let tried = AgentClient::streaming_dial(&endpoint, deadline, &req, true);
            let (read, write, pending, has) = match tried {
                Err(AgentError::Io(_) | AgentError::Timeout) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                    continue;
                }
                other => other?,
            };
            let mut wire = self.writer.write.lock().unwrap();
            let missing = wire.sent.saturating_sub(has.unwrap_or(0));
            let missing = usize::try_from(missing).unwrap_or(usize::MAX);
            let Some(from) = wire.kept.len().checked_sub(missing) else {
                return Err(AgentError::Remote("input of the command was lost".into()));
            };
            wire.file = Some(write);
            let lines: Vec<String> = wire.kept.iter().skip(from).cloned().collect();
            if lines.iter().all(|line| wire.write(line).is_ok()) {
                (self.read, self.pending) = (read, pending);
                return Ok(());
            }
            wire.file = None;
        }
    }

    /// Read the next event from the session. The socket carries a 1s
    /// receive timeout (set at connect), so this returns
    /// [`AgentError::Timeout`] periodically when the stream is idle —
    /// callers just retry. Override via [`Self::set_read_timeout`].
    pub fn read_event(&mut self) -> Result<PtyEvent, AgentError> {
        loop {
            let line = match read_stream_line(&mut self.read, &mut self.pending) {
                Err(AgentError::Io(e)) if self.again.is_some() => {
                    log::info!("exec: connection cut ({e}), going on over a new one");
                    self.resume()?;
                    continue;
                }
                Err(AgentError::Timeout) if self.again.is_some() => {
                    // The guest forgets a connection without a word. It
                    // answers this empty line with a reset then.
                    if let Ok(mut wire) = self.writer.write.try_lock() {
                        let _ = wire.write("\n");
                    }
                    return Err(AgentError::Timeout);
                }
                other => other?,
            };
            if line.trim().is_empty() {
                continue;
            }
            self.received += 1;
            match serde_json::from_str::<PtyServerMsg>(line.trim())? {
                PtyServerMsg::Stdout { data } => {
                    let bytes = base64_decode(&data)
                        .map_err(|e| AgentError::Remote(format!("bad stdout base64: {e}")))?;
                    return Ok(PtyEvent::Stdout(bytes));
                }
                PtyServerMsg::Stderr { data } => {
                    let bytes = base64_decode(&data)
                        .map_err(|e| AgentError::Remote(format!("bad stderr base64: {e}")))?;
                    return Ok(PtyEvent::Stderr(bytes));
                }
                PtyServerMsg::Exit { code } => {
                    if self.again.is_some() {
                        let done = serde_json::to_string(&PtyClientMsg::Done)?;
                        let mut wire = self.writer.write.lock().unwrap();
                        let _ = wire.write(&format!("{done}\n"));
                    }
                    return Ok(PtyEvent::Exit(code));
                }
            }
        }
    }
}

/// Read one complete line from the stream, preserving partial data in
/// `pending` across timeouts.
fn read_stream_line(read: &mut std::fs::File, pending: &mut Vec<u8>) -> Result<String, AgentError> {
    if let Some(line) = take_complete_line(pending)? {
        return Ok(line);
    }
    loop {
        let mut buf = [0u8; 8192];
        match read.read(&mut buf) {
            Ok(0) => {
                return Err(AgentError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "PTY exec stream closed by agent",
                )));
            }
            Ok(n) => {
                if append_capped(pending, &buf[..n])? {
                    if let Some(line) = take_complete_line(pending)? {
                        return Ok(line);
                    }
                }
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                return Err(AgentError::Timeout);
            }
            Err(e) => return Err(AgentError::Io(e)),
        }
    }
}

/// Pull a newline-terminated line out of `pending` if one is complete.
/// The line itself is never longer than [`MAX_AGENT_LINE_BYTES`].
fn take_complete_line(pending: &mut Vec<u8>) -> Result<Option<String>, AgentError> {
    let Some(pos) = pending.iter().position(|&b| b == b'\n') else {
        if pending.len() > MAX_AGENT_LINE_BYTES {
            pending.clear();
            return Err(AgentError::Oversized {
                bytes: MAX_AGENT_LINE_BYTES,
            });
        }
        return Ok(None);
    };
    if pos > MAX_AGENT_LINE_BYTES {
        pending.clear();
        return Err(AgentError::Oversized {
            bytes: MAX_AGENT_LINE_BYTES,
        });
    }
    let rest = pending.split_off(pos + 1);
    let mut line = std::mem::replace(pending, rest);
    line.pop();
    String::from_utf8(line)
        .map(Some)
        .map_err(|_| AgentError::Io(io::Error::new(io::ErrorKind::InvalidData, "invalid utf8")))
}

/// Append `chunk` without letting the current line grow past the cap.
/// Leftover after a newline stays in `pending` for the next call.
/// Returns whether `chunk` contained a newline (caller must not rescan
/// `pending` on every chunk — that is O(n²) on a 64 MiB flood).
fn append_capped(pending: &mut Vec<u8>, chunk: &[u8]) -> Result<bool, AgentError> {
    if let Some(nl) = chunk.iter().position(|&b| b == b'\n') {
        if pending.len() + nl > MAX_AGENT_LINE_BYTES {
            pending.clear();
            return Err(AgentError::Oversized {
                bytes: MAX_AGENT_LINE_BYTES,
            });
        }
        pending.extend_from_slice(chunk);
        return Ok(true);
    }
    if pending.len() + chunk.len() > MAX_AGENT_LINE_BYTES {
        pending.clear();
        return Err(AgentError::Oversized {
            bytes: MAX_AGENT_LINE_BYTES,
        });
    }
    pending.extend_from_slice(chunk);
    Ok(false)
}

/// Chunked, capped line read. `deadline` is the poll loop used by
/// `read_response_line` (serial / vsock). `Ok(0)` is unexpected EOF
/// when `eof_fatal` is set or there is no deadline (the PTY path
/// handles that itself); otherwise it is polled until the deadline.
fn read_capped_line(
    reader: &mut dyn Read,
    pending: &mut Vec<u8>,
    deadline: Option<Instant>,
    eof_fatal: bool,
) -> Result<String, AgentError> {
    const CHUNK: usize = 8192;
    if let Some(line) = take_complete_line(pending)? {
        return Ok(line);
    }
    loop {
        let mut buf = [0u8; CHUNK];
        match reader.read(&mut buf) {
            Ok(0) if !eof_fatal && deadline.is_some_and(|d| Instant::now() >= d) => {
                return Err(AgentError::Timeout);
            }
            Ok(0) if !eof_fatal && deadline.is_some() => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(0) => {
                return Err(AgentError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "agent stream closed",
                )));
            }
            Ok(n) => {
                if append_capped(pending, &buf[..n])? {
                    if let Some(line) = take_complete_line(pending)? {
                        return Ok(line);
                    }
                }
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    return Err(AgentError::Timeout);
                }
                if deadline.is_none() {
                    return Err(AgentError::Timeout);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) if deadline.is_some_and(|d| Instant::now() >= d) => {
                return Err(AgentError::Timeout);
            }
            Err(e) => return Err(AgentError::Io(e)),
        }
    }
}

fn base64_encode(data: &[u8]) -> String {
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
fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Read, Write};

    #[test]
    fn agent_tokens_are_fresh_hex() {
        let (a, b) = (new_agent_token().unwrap(), new_agent_token().unwrap());
        assert_eq!(a.len(), 64);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    /// An agent whose connections are cut again and again. The command sends
    /// back every input line, and ends with code 7 at the end of the input.
    #[test]
    fn a_pipe_exec_survives_cut_connections() {
        use std::io::{BufRead, BufReader};
        let path = std::env::temp_dir().join(format!("k7d-cut-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let agent = std::thread::spawn(move || {
            let (mut got, mut out) = (0u64, Vec::<String>::new());
            let (mut starts, mut ids) = (0, std::collections::BTreeSet::new());
            for n in 0u64.. {
                let (stream, _) = listener.accept().unwrap();
                let mut to = stream.try_clone().unwrap();
                let mut lines = BufReader::new(stream).lines();
                assert_eq!(
                    lines.next().unwrap().unwrap(),
                    format!("CONNECT {AGENT_VSOCK_PORT}")
                );
                writeln!(to, "OK 1").unwrap();
                let Ok(Request::ContainerExecPty { id, resume, .. }) =
                    serde_json::from_str(&lines.next().unwrap().unwrap())
                else {
                    panic!("not an exec");
                };
                ids.insert(id);
                starts += u32::from(resume.is_none());
                if n == 0 {
                    continue; // Cut before the answer.
                }
                writeln!(
                    to,
                    r#"{{"type":"container_exec_pty_result","ok":true,"error":"","received":{got}}}"#
                )
                .unwrap();
                let mut sent = usize::try_from(resume.unwrap_or(0)).unwrap();
                let mut quota = 60;
                while quota > 0 {
                    while sent < out.len() && quota > 0 {
                        if writeln!(to, "{}", out[sent]).is_err() {
                            break;
                        }
                        (sent, quota) = (sent + 1, quota - 1);
                    }
                    let Some(Ok(line)) = lines.next() else { break };
                    if line.is_empty() {
                        break; // A guest that forgot the connection resets it now.
                    }
                    if n % 3 == 0 && quota < 30 {
                        continue; // Forgotten without a word: nothing counts.
                    }
                    let reply = match serde_json::from_str(&line).unwrap() {
                        PtyClientMsg::Stdin { data } => PtyServerMsg::Stdout { data },
                        PtyClientMsg::Eof => PtyServerMsg::Exit { code: 7 },
                        PtyClientMsg::Done => return (starts, ids.len()),
                        PtyClientMsg::Winch { .. } => panic!("no terminal"),
                    };
                    got += 1;
                    out.push(serde_json::to_string(&reply).unwrap());
                }
            }
            unreachable!()
        });
        let endpoint = crate::guest::AgentEndpoint::FcUds {
            path: path.to_string_lossy().into_owned(),
        };
        let args = ["cat".to_string()];
        let mut session =
            AgentClient::connect_pipe_exec(&endpoint, Duration::from_secs(10), "c", &args).unwrap();
        let writer = session.writer();
        let input = std::thread::spawn(move || {
            for n in 0..400 {
                writer.send_stdin(format!("{n}\n").as_bytes()).unwrap();
            }
            writer.send_eof().unwrap();
        });
        let mut all = Vec::new();
        let code = loop {
            match session.read_event() {
                Ok(PtyEvent::Stdout(bytes)) => all.extend(bytes),
                Ok(PtyEvent::Exit(code)) => break code,
                Err(AgentError::Timeout) => {}
                other => panic!("{other:?}"),
            }
        };
        input.join().unwrap();
        let want: String = (0..400).map(|n| format!("{n}\n")).collect();
        assert_eq!(code, 7);
        assert_eq!(String::from_utf8(all).unwrap(), want);
        // Two requests started it, with one id: the first was cut.
        assert_eq!(agent.join().unwrap(), (2, 1));
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn post_fork_wire_shapes() {
        let req = Request::PostFork {
            entropy: String::new(),
            hostname: None,
            machine_id: true,
            ssh_host_keys: false,
        };
        let v: serde_json::Value = serde_json::to_value(&req).unwrap();
        assert_eq!(v["type"], "post_fork");
        assert_eq!(v["machine_id"], true);
        assert!(v["hostname"].is_null());
        let reply = r#"{"type":"post_fork_result","ok":true,"error":"","reseeded":true,
            "hostname":"f1","machine_id":"ab","ssh_host_keys":[],"hooks":["/h"],"garp":["eth0"]}"#;
        assert!(matches!(
            serde_json::from_str::<RawResponse>(reply).unwrap(),
            RawResponse::PostForkResult { ok: true, reseeded: true, ref garp, .. } if garp == &["eth0"]
        ));
        assert_eq!(
            PostFork::default(),
            PostFork {
                reseed_rng: false,
                hostname: None,
                machine_id: false,
                ssh_host_keys: false,
            }
        );
        assert!(PostFork::tenant(None).reseed_rng);
    }

    /// Generates `remaining` bytes of `x` without storing them.
    struct RepeatByte {
        remaining: usize,
    }

    impl Read for RepeatByte {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = buf.len().min(self.remaining);
            buf[..n].fill(b'x');
            self.remaining -= n;
            Ok(n)
        }
    }

    #[test]
    fn ping_refuses_a_fixture_agent_two_versions_behind() {
        let fixture = include_str!("../../k7d-proto/fixtures/agent-pong-two-behind.json");
        let reported: u32 = {
            let parsed: AgentResponse = serde_json::from_str(fixture).expect("fixture pong");
            match parsed {
                AgentResponse::Pong { proto_version, .. } => proto_version,
                other => panic!("fixture is not a pong: {other:?}"),
            }
        };
        assert_eq!(reported, k7d_proto::AGENT_PROTO_VERSION - 2);
        let mut reply = fixture.trim().to_string();
        reply.push('\n');

        let mut fds = [0_i32; 2];
        // SAFETY: socketpair writes two fresh fds into `fds`. We own both.
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "socketpair: {}", std::io::Error::last_os_error());
        let host = fds[0];
        let agent_fd = fds[1];
        // SAFETY: `host` is a live socket. Each dup is a new owned fd.
        let read_fd = unsafe { libc::fcntl(host, libc::F_DUPFD_CLOEXEC, 0) };
        let write_fd = unsafe { libc::fcntl(host, libc::F_DUPFD_CLOEXEC, 0) };
        assert!(
            read_fd >= 0 && write_fd >= 0,
            "dup: {}",
            std::io::Error::last_os_error()
        );
        // SAFETY: `host` is still open and not stored elsewhere. Close the original.
        unsafe { libc::close(host) };

        let agent = std::thread::spawn(move || {
            // SAFETY: `agent_fd` is the peer end of the socketpair. This thread owns it.
            let mut file = unsafe { std::fs::File::from_raw_fd(agent_fd) };
            let mut got = Vec::new();
            let mut buf = [0_u8; 256];
            loop {
                let n = file.read(&mut buf).expect("fixture agent read");
                assert_ne!(n, 0, "host closed before the ping");
                got.extend_from_slice(&buf[..n]);
                if got.contains(&b'\n') {
                    break;
                }
            }
            let ping = String::from_utf8(got).expect("ping is utf-8");
            assert!(ping.contains("\"ping\""), "{ping}");
            file.write_all(reply.as_bytes())
                .expect("fixture agent write");
        });

        // SAFETY: the dups are owned fds not shared with another File.
        let mut client = AgentClient {
            transport: Transport::Vsock {
                read_file: unsafe { std::fs::File::from_raw_fd(read_fd) },
                write_file: unsafe { std::fs::File::from_raw_fd(write_fd) },
                cid: 0,
            },
            leftover: Vec::new(),
            fc_reconnects: 0,
            request_timeout: Duration::from_secs(2),
            token: None,
        };
        let err = client
            .ping()
            .expect_err("a pong two versions behind must be refused");
        let message = err.to_string();
        assert!(
            message.contains(&k7d_proto::AGENT_PROTO_VERSION.to_string()),
            "{message}"
        );
        assert!(message.contains(&reported.to_string()), "{message}");
        assert!(
            message.contains(&(k7d_proto::AGENT_PROTO_VERSION - 1).to_string()),
            "{message}"
        );
        agent.join().expect("fixture agent");
    }

    #[test]
    fn connect_vsock_refuses_hypervisor_local_host_cids() {
        for cid in [0_u64, 1, 2] {
            let started = Instant::now();
            let err = match AgentClient::connect_vsock(cid, Duration::from_secs(30)) {
                Err(e) => e,
                Ok(_) => panic!("CIDs 0–2 must fail immediately, not hang in connect()"),
            };
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "CID {cid} took {:?}; a blocking vsock connect would hang",
                started.elapsed()
            );
            let msg = format!("{err}");
            assert!(
                msg.contains(&format!("CID {cid}")) && msg.contains("FcUds"),
                "CID {cid} error should name the cid and FcUds, got {msg}"
            );
        }
    }

    #[test]
    fn read_capped_line_rejects_100mib_without_newline() {
        let mut pending = Vec::new();
        let err = read_capped_line(
            &mut RepeatByte {
                remaining: 100 << 20,
            },
            &mut pending,
            Some(Instant::now() + Duration::from_secs(5)),
            false,
        )
        .expect_err("100 MiB without a newline must not succeed");
        assert!(
            matches!(err, AgentError::Oversized { bytes } if bytes == MAX_AGENT_LINE_BYTES),
            "expected Oversized at the cap, got {err:?}"
        );
        assert!(
            pending.len() <= MAX_AGENT_LINE_BYTES,
            "peak pending {} exceeded the cap",
            pending.len()
        );
    }

    #[test]
    fn read_capped_line_accepts_8mib_read_file() {
        let payload = vec![b'A'; 8 << 20];
        let b64 = base64_encode(&payload);
        let mut line =
            format!(r#"{{"type":"read_file_result","ok":true,"data":"{b64}","error":""}}"#);
        line.push('\n');
        let mut pending = Vec::new();
        let got = read_capped_line(
            &mut Cursor::new(line.into_bytes()),
            &mut pending,
            Some(Instant::now() + Duration::from_secs(5)),
            false,
        )
        .expect("8 MiB read_file line must fit under the cap");
        match serde_json::from_str::<AgentResponse>(got.trim()).expect("parse") {
            AgentResponse::ReadFileResult { ok: true, data, .. } => {
                let decoded = base64_decode(&data).expect("base64");
                assert_eq!(decoded, payload);
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }
}
