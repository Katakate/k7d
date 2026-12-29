//! Interactive PTY exec — `kubectl exec -it` support.
//!
//! One PTY exec session = one dedicated vsock connection. After the
//! `container_exec_pty` handshake (handled by `main.rs`'s connection
//! loop, which hands the connection over to [`run_pty_session`]), both
//! directions carry newline-delimited JSON:
//!
//! - client → agent: `{"type":"stdin","data":"<base64>"}`,
//!   `{"type":"winch","rows":R,"cols":C}`, `{"type":"eof"}`
//! - agent → client: `{"type":"container_exec_pty_result",...}` once,
//!   then `{"type":"stdout","data":"<base64>"}` and finally
//!   `{"type":"exit","code":N}`.
//!
//! The agent allocates the PTY pair from the guest's `/dev/ptmx`,
//! spawns `runc exec` with the slave as stdio (child does `setsid()` +
//! `TIOCSCTTY`, so the container process gets a real controlling
//! terminal — job control, Ctrl+C via the line discipline, SIGWINCH on
//! resize). `eof` or an abrupt disconnect hangs the session up: SIGHUP
//! to the PTY's foreground process group, SIGKILL fallback if the child
//! is not reaped within 2s. The non-PTY exec path
//! ([`crate::container::ContainerManager::exec`]) is untouched.

use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use k7d_proto::agent::{PtyClientMsg, PtyServerMsg, Response};

use crate::container::ContainerManager;

/// Parameters from a `container_exec_pty` handshake request.
pub struct PtyExecParams {
    /// Target container name.
    pub name: String,
    /// Exec session id. Without a terminal, it finds the command again.
    pub id: String,
    /// Command argv.
    pub args: Vec<String>,
    /// `$TERM` for the exec process.
    pub term: String,
    /// Initial window rows.
    pub rows: u16,
    /// Initial window cols.
    pub cols: u16,
    /// `false`: three pipes instead of a terminal.
    pub tty: bool,
    /// Go on with the command `id`; the client has this many messages.
    pub resume: Option<u64>,
}

/// Serialize `value` as one JSON line and write it under the lock.
fn send_line<W: Write>(write: &Mutex<W>, value: &impl serde::Serialize) -> std::io::Result<()> {
    let mut s = serde_json::to_string(value)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    s.push('\n');
    let mut w = write.lock().unwrap();
    w.write_all(s.as_bytes())?;
    w.flush()
}

/// Apply a window size to the PTY master (the kernel delivers SIGWINCH
/// to the slave's foreground process group).
fn set_winsize(master: RawFd, rows: u16, cols: u16) {
    let ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: master is a valid PTY master fd; TIOCSWINSZ reads a
    // properly initialized winsize struct.
    unsafe { libc::ioctl(master, libc::TIOCSWINSZ as _, &raw const ws) };
}

/// Allocate a PTY pair from `/dev/ptmx` (raw ioctls — portable to musl,
/// no `openpty(3)`/libutil linkage). Returns `(master, slave)`.
fn open_pty() -> Result<(File, File), String> {
    let master = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY)
        .open("/dev/ptmx")
        .map_err(|e| format!("open /dev/ptmx: {e} (is devpts mounted at /dev/pts?)"))?;
    let unlock: libc::c_int = 0;
    // SAFETY: master is a valid ptmx fd; TIOCSPTLCK reads an int.
    if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSPTLCK as _, &raw const unlock) } < 0 {
        return Err(format!("TIOCSPTLCK: {}", std::io::Error::last_os_error()));
    }
    let mut pty_num: libc::c_uint = 0;
    // SAFETY: master is a valid ptmx fd; TIOCGPTN writes an unsigned int.
    if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCGPTN as _, &raw mut pty_num) } < 0 {
        return Err(format!("TIOCGPTN: {}", std::io::Error::last_os_error()));
    }
    let slave_path = format!("/dev/pts/{pty_num}");
    let slave = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY)
        .open(&slave_path)
        .map_err(|e| format!("open {slave_path}: {e}"))?;
    Ok((master, slave))
}

/// Allocate the PTY, size it, and spawn `runc exec` with the slave as
/// stdio and as controlling terminal. Returns the master read/write
/// dups and the child (`runc exec` in the foreground — its exit status
/// is the container process's exit status).
fn start_session(
    params: &PtyExecParams,
    containers: &ContainerManager,
) -> Result<(File, File, Child), String> {
    if !containers.contains(&params.name) {
        return Err(format!("container {} not found", params.name));
    }
    if params.args.is_empty() {
        return Err("empty command".to_string());
    }

    let (master, slave) = open_pty()?;
    set_winsize(master.as_raw_fd(), params.rows, params.cols);

    // `-t` is load-bearing: foreground non-terminal `runc exec`
    // inserts *pipes* between runc and the container process (so the
    // exec'd process would see stdin as a pipe, not a tty). With `-t`
    // runc allocates the container-side PTY from the container's own
    // devpts, makes it the process's controlling terminal, proxies it
    // to runc's stdio (our slave), performs the initial resize from
    // our slave's winsize, and forwards SIGWINCH — while still running
    // in the foreground so `wait()` yields the real exit code.
    let mut cmd = Command::new(crate::container::runc_path());
    cmd.arg("exec")
        .arg("-t")
        .arg("--env")
        .arg(format!("TERM={}", params.term))
        .arg(&params.name);
    for a in &params.args {
        cmd.arg(a);
    }
    cmd.stdin(Stdio::from(
        slave.try_clone().map_err(|e| format!("dup slave: {e}"))?,
    ));
    cmd.stdout(Stdio::from(
        slave.try_clone().map_err(|e| format!("dup slave: {e}"))?,
    ));
    cmd.stderr(Stdio::from(slave));
    // SAFETY: the pre_exec hook runs in the forked child before exec
    // and only calls async-signal-safe functions (setsid, ioctl). fd 0
    // is the PTY slave (stdio dup2 happens before pre_exec hooks).
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = cmd.spawn().map_err(|e| format!("spawn runc exec: {e}"))?;
    // Parent must not hold slave fds: the master's read side reports
    // EOF/EIO only once ALL slave fds are closed (i.e. when the exec
    // process exits). `cmd` moved them into the child.

    let master_write = master.try_clone().map_err(|e| format!("dup master: {e}"))?;
    Ok((master, master_write, child))
}

/// Hang the session up: SIGHUP to the PTY's foreground process group
/// (precise — the shell may have moved itself to a new pgrp), SIGKILL
/// fallback if the reaper thread hasn't collected the child within 2s.
fn hangup(master: RawFd, child_pid: i32, reaped: &AtomicBool) {
    if reaped.load(Ordering::SeqCst) {
        return;
    }
    let mut fg: libc::pid_t = 0;
    // SAFETY: master is a valid PTY master fd; TIOCGPGRP writes a pid_t.
    let have_fg = unsafe { libc::ioctl(master, libc::TIOCGPGRP as _, &raw mut fg) } == 0 && fg > 0;
    if have_fg {
        // SAFETY: kill with a negative pid signals the process group.
        unsafe { libc::kill(-fg, libc::SIGHUP) };
    }
    // SAFETY: child_pid is the pid of our spawned (unreaped) child.
    unsafe { libc::kill(child_pid, libc::SIGHUP) };
    for _ in 0..20 {
        if reaped.load(Ordering::SeqCst) {
            return;
        }
        thread::sleep(Duration::from_millis(100));
    }
    // SAFETY: as above — escalate to SIGKILL after the grace period.
    unsafe {
        libc::kill(child_pid, libc::SIGKILL);
        if have_fg {
            libc::kill(-fg, libc::SIGKILL);
        }
    }
}

/// Run a PTY exec session on a connection whose handshake line was
/// already consumed. Sends the handshake response, then bridges the
/// connection and the PTY until the exec process exits or the client
/// goes away. Consumes the connection.
pub fn run_pty_session<R, W>(
    reader: BufReader<R>,
    write: W,
    containers: &ContainerManager,
    params: &PtyExecParams,
) where
    R: Read,
    W: Write + Send + 'static,
{
    if !params.tty {
        run_pipe_session(reader, write, containers, params);
        return;
    }
    let write = Arc::new(Mutex::new(write));
    let (master_read, master_write, child) = match start_session(params, containers) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("k7-agent: exec_pty {} failed: {e}", params.id);
            let _ = send_line(
                &write,
                &Response::ContainerExecPtyResult {
                    ok: false,
                    error: e,
                    received: None,
                },
            );
            return;
        }
    };
    eprintln!(
        "k7-agent: exec_pty {} started in {} (pid {})",
        params.id,
        params.name,
        child.id()
    );
    // Even if this write fails (client already gone) keep going: the
    // client loop below sees the dead connection immediately and takes
    // the hangup path, which reaps the child.
    let _ = send_line(
        &write,
        &Response::ContainerExecPtyResult {
            ok: true,
            error: String::new(),
            received: None,
        },
    );
    drive_session(reader, &write, master_read, master_write, child);
    eprintln!("k7-agent: exec_pty {} finished", params.id);
}

/// The output that is kept for a client that has to connect again: more than
/// the sockets between the two can hold.
const KEPT_BYTES: usize = 1 << 20;
/// How long a command without a client waits for the next connection.
const CUT_GRACE: Duration = Duration::from_secs(10);
/// How long the end of a command is kept for a client that did not get it.
const END_GRACE: Duration = Duration::from_secs(60);

/// The commands without a terminal, by exec id. They outlive a connection,
/// because a snapshot of the guest cuts every connection.
static LINKS: Mutex<BTreeMap<String, Arc<Link>>> = Mutex::new(BTreeMap::new());

#[derive(Default)]
struct Link {
    wire: Mutex<Wire>,
    stdin: Mutex<Option<ChildStdin>>,
}

#[derive(Default)]
struct Wire {
    client: Option<Box<dyn Write + Send>>,
    /// Counts the connections: an older one must not act any more.
    connection: u64,
    cut: Option<Instant>,
    /// Messages to the client, and the last of them.
    sent: u64,
    kept: VecDeque<String>,
    kept_bytes: usize,
    /// Messages from the client.
    received: u64,
}

impl Wire {
    fn write(&mut self, line: &str) {
        if let Some(client) = &mut self.client {
            if client.write_all(line.as_bytes()).is_err() {
                self.lose();
            }
        }
    }

    fn lose(&mut self) {
        self.client = None;
        self.cut = Some(Instant::now());
    }

    fn waits(&self) -> bool {
        self.client.is_none() && self.cut.is_none_or(|t| t.elapsed() < CUT_GRACE)
    }
}

impl Link {
    fn send(&self, message: &PtyServerMsg) {
        let mut line = serde_json::to_string(message).expect("a message is JSON");
        line.push('\n');
        let mut wire = self.wire.lock().unwrap();
        while wire.kept_bytes > KEPT_BYTES && wire.waits() {
            drop(wire);
            thread::sleep(Duration::from_millis(10));
            wire = self.wire.lock().unwrap();
        }
        wire.write(&line);
        wire.sent += 1;
        wire.kept_bytes += line.len();
        wire.kept.push_back(line);
        // Without a client the limit is passed once, then `send` waits above.
        while wire.kept_bytes > KEPT_BYTES && !wire.waits() {
            wire.kept_bytes -= wire.kept.pop_front().map_or(0, |l| l.len());
        }
    }

    /// Make `client` the connection of the command, and send what it misses.
    fn attach(&self, mut client: Box<dyn Write + Send>, has: u64) -> u64 {
        let mut wire = self.wire.lock().unwrap();
        let missing = usize::try_from(wire.sent.saturating_sub(has)).unwrap_or(usize::MAX);
        let error = if missing > wire.kept.len() {
            "output of the command was lost".to_string()
        } else {
            String::new()
        };
        let ok = error.is_empty();
        let result = Response::ContainerExecPtyResult {
            ok,
            error,
            received: Some(wire.received),
        };
        if writeln!(client, "{}", serde_json::to_string(&result).unwrap()).is_err() || !ok {
            return 0;
        }
        wire.connection += 1;
        wire.client = Some(client);
        let from = wire.kept.len() - missing;
        for line in wire.kept.iter().skip(from).cloned().collect::<Vec<_>>() {
            wire.write(&line);
        }
        wire.connection
    }

    /// Take the messages of one connection until it ends.
    fn serve(&self, reader: impl BufRead, connection: u64) {
        let current = || self.wire.lock().unwrap().connection == connection;
        for line in reader.lines() {
            let Ok(line) = line else { break };
            if line.is_empty() {
                continue; // The client asks whether the connection still works.
            }
            // The lock keeps the order: a message of an older connection
            // is written before one of this connection.
            let mut stdin = self.stdin.lock().unwrap();
            {
                let mut wire = self.wire.lock().unwrap();
                if wire.connection != connection {
                    return;
                }
                wire.received += 1;
            }
            match serde_json::from_str(&line) {
                Ok(PtyClientMsg::Stdin { data }) => {
                    let written = crate::base64_decode(&data)
                        .is_ok_and(|b| stdin.as_mut().is_some_and(|f| f.write_all(&b).is_ok()));
                    if !written {
                        *stdin = None;
                    }
                }
                Ok(PtyClientMsg::Eof) => *stdin = None,
                Ok(PtyClientMsg::Winch { .. }) => {}
                Ok(PtyClientMsg::Done) => {
                    LINKS
                        .lock()
                        .unwrap()
                        .retain(|_, l| !std::ptr::eq(l.as_ref(), self));
                }
                Err(e) => eprintln!("k7-agent: exec bad message: {e}"),
            }
        }
        {
            let mut wire = self.wire.lock().unwrap();
            if wire.connection == connection {
                wire.lose();
            }
        }
        let end = Instant::now() + CUT_GRACE;
        while Instant::now() < end {
            if !current() || self.stdin.lock().unwrap().is_none() {
                return;
            }
            thread::sleep(Duration::from_millis(100));
        }
        let mut stdin = self.stdin.lock().unwrap();
        if current() {
            *stdin = None;
        }
    }
}

/// Exec without a terminal. A client that goes away closes the
/// command's stdin and does not kill it: runc behaves the same, and a
/// fork's copy of the command must go on without its client.
fn run_pipe_session<R: Read, W: Write + Send + 'static>(
    reader: BufReader<R>,
    write: W,
    containers: &ContainerManager,
    params: &PtyExecParams,
) {
    let mut command = Command::new(crate::container::runc_path());
    command.args(["exec", &params.name]).args(&params.args);
    let refused = if !containers.contains(&params.name) {
        Some(format!("container {} not found", params.name))
    } else if params.args.is_empty() {
        Some("empty command".to_string())
    } else {
        None
    };
    run_pipes(reader, write, &params.id, params.resume, refused, command);
}

fn run_pipes<R: Read, W: Write + Send + 'static>(
    reader: BufReader<R>,
    mut write: W,
    id: &str,
    resume: Option<u64>,
    refused: Option<String>,
    mut command: Command,
) {
    let mut links = LINKS.lock().unwrap();
    let known = links.get(id).cloned();
    let link = known.clone().unwrap_or_default();
    let mut started = None;
    if known.is_none() {
        let child = match (refused, resume) {
            (Some(error), _) => Err(error),
            (None, Some(_)) => Err(format!("exec {id} not found")),
            (None, None) => command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("spawn runc exec: {e}")),
        };
        match child {
            Ok(mut child) => {
                *link.stdin.lock().unwrap() = child.stdin.take();
                links.insert(id.to_string(), Arc::clone(&link));
                started = Some(child);
            }
            Err(error) => {
                let result = Response::ContainerExecPtyResult {
                    ok: false,
                    error,
                    received: None,
                };
                let _ = writeln!(write, "{}", serde_json::to_string(&result).unwrap());
                return;
            }
        }
    }
    drop(links);
    let connection = link.attach(Box::new(write), resume.unwrap_or(0));
    if let Some(child) = started {
        run_child(&link, child);
    }
    if connection > 0 {
        link.serve(reader, connection);
    }
}

/// Send the output and the exit code from threads of their own.
fn run_child(link: &Arc<Link>, mut child: Child) {
    let stdout = pump(child.stdout.take(), link, |data| PtyServerMsg::Stdout {
        data,
    });
    let stderr = pump(child.stderr.take(), link, |data| PtyServerMsg::Stderr {
        data,
    });
    let link = Arc::clone(link);
    thread::spawn(move || {
        let _ = stdout.join();
        let _ = stderr.join();
        let code = exit_code(&mut child);
        link.send(&PtyServerMsg::Exit { code });
        let end = Instant::now() + END_GRACE;
        let known = |l: &Arc<Link>| Arc::ptr_eq(l, &link);
        while Instant::now() < end && LINKS.lock().unwrap().values().any(known) {
            thread::sleep(Duration::from_millis(100));
        }
        LINKS.lock().unwrap().retain(|_, l| !known(l));
    });
}

/// Send everything `from` yields.
fn pump(
    from: Option<impl Read + Send + 'static>,
    link: &Arc<Link>,
    message: fn(String) -> PtyServerMsg,
) -> thread::JoinHandle<()> {
    let link = Arc::clone(link);
    thread::spawn(move || {
        let Some(mut from) = from else { return };
        let mut buf = [0u8; 8192];
        loop {
            match from.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => link.send(&message(crate::base64_encode(&buf[..n]))),
                Err(ref e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
    })
}

/// The child's exit code, or 128 + signal.
fn exit_code(child: &mut Child) -> i32 {
    child.wait().map_or(-1, |st| {
        st.code().unwrap_or_else(|| 128 + st.signal().unwrap_or(0))
    })
}

#[allow(clippy::needless_pass_by_value)]
fn drive_session<R, W>(
    mut reader: BufReader<R>,
    write: &Arc<Mutex<W>>,
    master_read: File,
    mut master_write: File,
    child: Child,
) where
    R: Read,
    W: Write + Send + 'static,
{
    #[allow(clippy::cast_possible_wrap)]
    let child_pid = child.id() as i32;
    let master_fd = master_write.as_raw_fd();
    let reaped = Arc::new(AtomicBool::new(false));

    // Reader thread: PTY master → client. Owns child reaping — after
    // the master reports EOF/EIO (all slave fds closed = process
    // exited), wait() the child and send the final exit message.
    let reaper_thread = {
        let write = Arc::clone(write);
        let reaped = Arc::clone(&reaped);
        thread::spawn(move || {
            let mut child = child;
            let mut master = master_read;
            let mut buf = [0u8; 8192];
            loop {
                match master.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        // A failed send means the client is gone; keep
                        // draining so the process can exit and be reaped.
                        let _ = send_line(
                            &write,
                            &PtyServerMsg::Stdout {
                                data: crate::base64_encode(&buf[..n]),
                            },
                        );
                    }
                    Err(ref e) if e.kind() == ErrorKind::Interrupted => {}
                    // EIO once the last slave fd closes.
                    Err(_) => break,
                }
            }
            let code = exit_code(&mut child);
            reaped.store(true, Ordering::SeqCst);
            let _ = send_line(&write, &PtyServerMsg::Exit { code });
        })
    };

    // Client loop (this thread): client → PTY master.
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break, // client disconnected
            Ok(_) => {}
        }
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<PtyClientMsg>(line.trim()) {
            Ok(PtyClientMsg::Stdin { data }) => match crate::base64_decode(&data) {
                Ok(bytes) => {
                    if master_write.write_all(&bytes).is_err() {
                        break; // PTY gone (process exited)
                    }
                }
                Err(e) => eprintln!("k7-agent: exec_pty bad stdin base64: {e}"),
            },
            Ok(PtyClientMsg::Winch { rows, cols }) => set_winsize(master_fd, rows, cols),
            Ok(PtyClientMsg::Eof | PtyClientMsg::Done) => break, // explicit detach
            Err(e) => eprintln!("k7-agent: exec_pty bad message: {e}"),
        }
    }

    // Detach / disconnect / process-exited: hang up (no-op when the
    // reaper already collected the child) and wait for the reaper so
    // every fd (master dups, vsock write half) is dropped before we
    // return — no leaked PTY pairs.
    hangup(master_fd, child_pid, &reaped);
    drop(master_write);
    let _ = reaper_thread.join();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    /// Connect to the command `id`, or start `script` under that name.
    fn connect(
        id: &str,
        script: &str,
        resume: Option<u64>,
    ) -> (BufReader<UnixStream>, UnixStream, Response) {
        let (client, agent) = UnixStream::pair().unwrap();
        let mut command = Command::new("sh");
        command.args(["-c", script]);
        let id = id.to_string();
        thread::spawn(move || {
            let reader = BufReader::new(agent.try_clone().unwrap());
            run_pipes(reader, agent, &id, resume, None, command);
        });
        client
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let mut reader = BufReader::new(client.try_clone().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        (reader, client, serde_json::from_str(&line).unwrap())
    }

    fn start(script: &str) -> (BufReader<UnixStream>, UnixStream) {
        let (reader, client, result) = connect(script, script, None);
        assert_eq!(result, accepted(0));
        (reader, client)
    }

    fn accepted(received: u64) -> Response {
        Response::ContainerExecPtyResult {
            ok: true,
            error: String::new(),
            received: Some(received),
        }
    }

    fn next(reader: &mut BufReader<UnixStream>) -> PtyServerMsg {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    }

    #[test]
    fn piped_input_and_output_keep_every_byte() {
        let (mut reader, client) = start("cat; echo end >&2; exit 7");
        let sent: Vec<u8> = (0..300_000u32).map(|i| (i * 7 % 256) as u8).collect();
        let copy = sent.clone();
        let writer = thread::spawn(move || {
            let client = Mutex::new(client);
            for part in copy.chunks(8192) {
                let data = crate::base64_encode(part);
                send_line(&client, &PtyClientMsg::Stdin { data }).unwrap();
            }
            send_line(&client, &PtyClientMsg::Eof).unwrap();
        });
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = loop {
            match next(&mut reader) {
                PtyServerMsg::Stdout { data } => out.extend(crate::base64_decode(&data).unwrap()),
                PtyServerMsg::Stderr { data } => err.extend(crate::base64_decode(&data).unwrap()),
                PtyServerMsg::Exit { code } => break code,
            }
        };
        writer.join().unwrap();
        assert!(out == sent, "{} bytes of {}", out.len(), sent.len());
        assert_eq!((err.as_slice(), code), (&b"end\n"[..], 7));
    }

    #[test]
    fn output_arrives_while_the_command_still_runs() {
        let (mut reader, client) = start("echo one; read x; echo $x");
        let echo = |s: &str| PtyServerMsg::Stdout {
            data: crate::base64_encode(s.as_bytes()),
        };
        assert_eq!(next(&mut reader), echo("one\n"));
        let data = crate::base64_encode(b"two\n");
        send_line(&Mutex::new(client), &PtyClientMsg::Stdin { data }).unwrap();
        assert_eq!(next(&mut reader), echo("two\n"));
        assert_eq!(next(&mut reader), PtyServerMsg::Exit { code: 0 });
    }

    #[test]
    fn a_client_that_leaves_does_not_kill_the_command() {
        let done = std::env::temp_dir().join(format!("k7-agent-exec-{}", std::process::id()));
        let _ = std::fs::remove_file(&done);
        let (reader, client) = start(&format!("cat; echo gone; echo ok > {}", done.display()));
        drop((reader, client));
        for _ in 0..300 {
            if std::fs::read_to_string(&done).is_ok_and(|s| s == "ok\n") {
                std::fs::remove_file(&done).unwrap();
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        panic!("the command did not finish");
    }

    #[test]
    fn a_command_goes_on_over_connections_that_are_cut() {
        let script = "exec sh -c 'while read n; do echo $n; echo $n >&2; done; exit 3'";
        let (mut out, mut err, mut code) = (Vec::new(), Vec::new(), None);
        let (mut has, mut next_line) = (0u64, 0u64);
        while code.is_none() {
            let resume = (has > 0 || next_line > 0).then_some(has);
            let (mut reader, client, result) = connect("cut", script, resume);
            let Response::ContainerExecPtyResult {
                ok: true,
                received: Some(received),
                ..
            } = result
            else {
                panic!("{result:?}");
            };
            // What the agent did not get is sent again, as k7d does.
            next_line = received;
            let client = Mutex::new(client);
            for _ in 0..40 {
                let message = match next_line {
                    0..1000 => PtyClientMsg::Stdin {
                        data: crate::base64_encode(format!("{next_line}\n").as_bytes()),
                    },
                    1000 => PtyClientMsg::Eof,
                    _ => break,
                };
                send_line(&client, &message).unwrap();
                next_line += 1;
            }
            // Fast output comes in fewer messages than lines.
            reader
                .get_ref()
                .set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            for _ in 0..7 {
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() {
                    break;
                }
                match serde_json::from_str(&line).unwrap() {
                    PtyServerMsg::Stdout { data } => {
                        out.extend(crate::base64_decode(&data).unwrap());
                    }
                    PtyServerMsg::Stderr { data } => {
                        err.extend(crate::base64_decode(&data).unwrap());
                    }
                    PtyServerMsg::Exit { code: c } => {
                        code = Some(c);
                        break;
                    }
                }
                has += 1;
            }
        }
        let want = (0..1000).fold(String::new(), |all, n| all + &format!("{n}\n"));
        assert_eq!(code, Some(3));
        assert!(out == want.as_bytes() && err == want.as_bytes());
    }

    #[test]
    fn a_repeated_start_does_not_run_the_command_twice() {
        let ran = std::env::temp_dir().join(format!("k7-agent-once-{}", std::process::id()));
        let _ = std::fs::remove_file(&ran);
        let script = format!("echo x >> {0}; cat {0}; read x", ran.display());
        drop(start(&script));
        let (mut reader, client) = start(&script);
        let once = PtyServerMsg::Stdout {
            data: crate::base64_encode(b"x\n"),
        };
        assert_eq!(next(&mut reader), once);
        send_line(&Mutex::new(client), &PtyClientMsg::Eof).unwrap();
        assert_eq!(next(&mut reader), PtyServerMsg::Exit { code: 1 });
        assert_eq!(std::fs::read_to_string(&ran).unwrap(), "x\n");
        std::fs::remove_file(&ran).unwrap();
    }

    #[test]
    fn an_unknown_command_is_not_started_by_a_resume() {
        let (_, _, result) = connect("never", "echo started", Some(1));
        assert!(matches!(
            result,
            Response::ContainerExecPtyResult { ok: false, .. }
        ));
    }

    #[test]
    fn a_command_is_forgotten_when_its_client_has_the_end() {
        let (mut reader, client) = start("exit 4");
        assert_eq!(next(&mut reader), PtyServerMsg::Exit { code: 4 });
        send_line(&Mutex::new(client), &PtyClientMsg::Done).unwrap();
        thread::sleep(Duration::from_millis(500));
        assert!(!LINKS.lock().unwrap().contains_key("exit 4"));
    }
}
