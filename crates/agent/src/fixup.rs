//! Fix-ups a fork or a restore runs before it is handed to anyone.
//!
//! A fork starts as a byte copy of its source: the same CRNG key, the
//! same `/etc/machine-id`, the same SSH host keys, and an ARP cache on
//! the bridge that still points the guest's IP at whichever sibling
//! spoke last. `post_fork` changes each of those on request. Every
//! item is opt-in per call: an RL rollout wants byte-identical forks
//! and asks for none of them; a tenant sandbox asks for all of them.
//!
//! Hooks in [`HOOK_DIR`] run in lexical name order, each with a 60s
//! timeout. A non-zero exit fails the call; steps that already ran
//! stay applied. The gratuitous ARP is IPv4 only — an IPv6 neighbor
//! advertisement is not sent. The CRNG reseed runs after the vCPUs
//! have resumed, and it does not reseed a user-space RNG; a VM
//! generation id the guest can notice at resume is the follow-up.

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// `_IOW('R', 0x03, int[2])`: mix bytes into the input pool and credit them.
const RNDADDENTROPY: u64 = 0x4008_5203;
/// `_IO('R', 0x07)`: re-key the CRNG from the input pool now, instead of
/// at the next scheduled reseed (up to a minute away).
const RNDRESEEDCRNG: u64 = 0x5207;
/// Fewer bytes than a `ChaCha20` key cannot make two forks diverge for sure.
pub(crate) const MIN_ENTROPY_BYTES: usize = 32;
const MAX_ENTROPY_BYTES: usize = 512;

const MACHINE_ID: &str = "/etc/machine-id";
/// Distros that predate systemd's `/etc/machine-id` keep a second copy
/// here; most now make it a symlink, which is left alone.
const DBUS_MACHINE_ID: &str = "/var/lib/dbus/machine-id";
const SSH_DIR: &str = "/etc/ssh";
/// Executables here run, in name order, at the end of every
/// `post_fork`, so an image can rotate secrets k7d knows nothing about.
pub(crate) const HOOK_DIR: &str = "/etc/k7d/post-fork.d";
const HOOK_TIMEOUT: Duration = Duration::from_secs(60);

/// The `post_fork` request body.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct PostForkRequest {
    /// Base64 of host entropy to credit and re-key the CRNG from.
    /// Empty leaves the RNG alone.
    #[serde(default)]
    pub entropy: String,
    /// New hostname, if any.
    #[serde(default)]
    pub hostname: Option<String>,
    /// Write a fresh `/etc/machine-id`.
    #[serde(default)]
    pub machine_id: bool,
    /// Regenerate every `/etc/ssh/ssh_host_*_key` that exists.
    #[serde(default)]
    pub ssh_host_keys: bool,
}

/// What `post_fork` changed. On failure, everything up to the failed
/// step is filled in and `error` names the step.
#[derive(Debug, Default, Serialize)]
pub(crate) struct PostForkReport {
    pub ok: bool,
    pub error: String,
    pub reseeded: bool,
    pub hostname: String,
    pub machine_id: String,
    pub ssh_host_keys: Vec<String>,
    pub hooks: Vec<String>,
    /// Interfaces a gratuitous ARP went out on.
    pub garp: Vec<String>,
}

/// Run the requested fix-ups in dependency order: the RNG first, so the
/// machine id and the host keys come from the reseeded CRNG; the hooks
/// after the identity they may read; the ARP announcement last.
pub(crate) fn post_fork(req: &PostForkRequest) -> PostForkReport {
    let mut report = PostForkReport::default();
    if let Err(e) = post_fork_steps(req, &mut report) {
        report.error = e;
        return report;
    }
    report.ok = true;
    report
}

fn post_fork_steps(req: &PostForkRequest, report: &mut PostForkReport) -> Result<(), String> {
    if !req.entropy.is_empty() {
        let bytes =
            crate::base64_decode(&req.entropy).map_err(|e| format!("entropy: base64: {e}"))?;
        reseed_rng(&bytes).map_err(|e| format!("reseed rng: {e}"))?;
        report.reseeded = true;
    }
    if let Some(name) = &req.hostname {
        set_hostname(name).map_err(|e| format!("hostname: {e}"))?;
        report.hostname.clone_from(name);
    }
    if req.machine_id {
        report.machine_id = regenerate_machine_id().map_err(|e| format!("machine id: {e}"))?;
    }
    if req.ssh_host_keys {
        report.ssh_host_keys = regenerate_ssh_host_keys(Path::new(SSH_DIR))
            .map_err(|e| format!("ssh host keys: {e}"))?;
    }
    report.hooks =
        run_hooks(Path::new(HOOK_DIR), HOOK_TIMEOUT).map_err(|e| format!("{HOOK_DIR}: {e}"))?;
    report.garp = announce_ipv4().map_err(|e| format!("gratuitous arp: {e}"))?;
    Ok(())
}

/// Credit `entropy` to the input pool, then re-key the CRNG from it.
///
/// `RNDADDENTROPY` alone only feeds the pool; the CRNG every reader
/// (`/dev/urandom`, `getrandom()`, the vDSO) draws from keeps its old
/// key until the next scheduled reseed. `RNDRESEEDCRNG` forces that
/// reseed now. Both need `CAP_SYS_ADMIN`, which the agent has.
pub(crate) fn reseed_rng(entropy: &[u8]) -> Result<(), String> {
    if !(MIN_ENTROPY_BYTES..=MAX_ENTROPY_BYTES).contains(&entropy.len()) {
        return Err(format!(
            "{} bytes of entropy, want {MIN_ENTROPY_BYTES}..={MAX_ENTROPY_BYTES}",
            entropy.len()
        ));
    }
    let dev = OpenOptions::new()
        .write(true)
        .open("/dev/urandom")
        .map_err(|e| format!("open /dev/urandom: {e}"))?;
    let info = rand_pool_info(entropy)?;
    // SAFETY: dev is open; info is a complete `struct rand_pool_info`
    // whose `buf_size` matches the bytes that follow it.
    if unsafe { libc::ioctl(dev.as_raw_fd(), RNDADDENTROPY as _, info.as_ptr()) } < 0 {
        return Err(format!(
            "RNDADDENTROPY: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: dev is open; RNDRESEEDCRNG takes no argument.
    if unsafe { libc::ioctl(dev.as_raw_fd(), RNDRESEEDCRNG as _) } < 0 {
        return Err(format!(
            "RNDRESEEDCRNG: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// `struct rand_pool_info { int entropy_count; int buf_size; __u32 buf[]; }`,
/// crediting every bit.
fn rand_pool_info(entropy: &[u8]) -> Result<Vec<u8>, String> {
    let too_long = || format!("{} bytes of entropy overflow an int", entropy.len());
    let bytes = i32::try_from(entropy.len()).map_err(|_| too_long())?;
    let bits = bytes.checked_mul(8).ok_or_else(too_long)?;
    let mut info = Vec::with_capacity(8 + entropy.len());
    info.extend_from_slice(&bits.to_ne_bytes());
    info.extend_from_slice(&bytes.to_ne_bytes());
    info.extend_from_slice(entropy);
    Ok(info)
}

/// RFC 1123: dot-separated labels of letters, digits and inner hyphens,
/// at most 64 bytes in all (the kernel's `__NEW_UTS_LEN`).
pub(crate) fn validate_hostname(name: &str) -> Result<(), String> {
    let ok_label = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    if name.is_empty() || name.len() > 64 || !name.split('.').all(ok_label) {
        return Err(format!("{name:?} is not a valid hostname"));
    }
    Ok(())
}

fn set_hostname(name: &str) -> Result<(), String> {
    validate_hostname(name)?;
    // SAFETY: name is a valid buffer of name.len() bytes; sethostname
    // copies it and does not need a terminator.
    if unsafe { libc::sethostname(name.as_ptr().cast(), name.len()) } < 0 {
        return Err(format!("sethostname: {}", std::io::Error::last_os_error()));
    }
    if Path::new("/etc").is_dir() {
        fs::write("/etc/hostname", format!("{name}\n"))
            .map_err(|e| format!("write /etc/hostname: {e}"))?;
    }
    Ok(())
}

fn getrandom(buf: &mut [u8]) -> Result<(), String> {
    let mut filled = 0;
    while filled < buf.len() {
        // SAFETY: the pointer and length describe the unfilled tail of buf.
        let n =
            unsafe { libc::getrandom(buf[filled..].as_mut_ptr().cast(), buf.len() - filled, 0) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("getrandom: {e}"));
        }
        filled += n as usize;
    }
    Ok(())
}

/// 128 random bits formatted the way systemd writes them: lowercase hex,
/// with the UUID v4 version and variant bits set.
pub(crate) fn format_machine_id(mut b: [u8; 16]) -> String {
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    b.iter().fold(String::with_capacity(32), |mut s, x| {
        // Writing to a String cannot fail.
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn regenerate_machine_id() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    getrandom(&mut bytes)?;
    let id = format_machine_id(bytes);
    fs::create_dir_all("/etc").map_err(|e| format!("create /etc: {e}"))?;
    fs::write(MACHINE_ID, format!("{id}\n")).map_err(|e| format!("write {MACHINE_ID}: {e}"))?;
    if fs::symlink_metadata(DBUS_MACHINE_ID).is_ok_and(|m| m.file_type().is_file()) {
        fs::write(DBUS_MACHINE_ID, format!("{id}\n"))
            .map_err(|e| format!("write {DBUS_MACHINE_ID}: {e}"))?;
    }
    Ok(id)
}

/// `ssh_host_<type>_key` files in `dir`, sorted, with their key types.
pub(crate) fn ssh_host_keys(dir: &Path) -> Result<Vec<(PathBuf, String)>, String> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("read {}: {e}", dir.display())),
    };
    let mut keys = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("read {}: {e}", dir.display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(kind) = name
            .strip_prefix("ssh_host_")
            .and_then(|r| r.strip_suffix("_key"))
        else {
            continue;
        };
        if !kind.is_empty() && kind.bytes().all(|b| b.is_ascii_alphanumeric()) {
            keys.push((entry.path(), kind.to_string()));
        }
    }
    keys.sort();
    Ok(keys)
}

/// Regenerate each host key of the type it already is. The new pair is
/// written beside the old one and renamed over it, so a missing or
/// failing `ssh-keygen` leaves the old keys in place and says so. A
/// running `sshd` keeps the keys it loaded; restart it from a hook.
fn regenerate_ssh_host_keys(dir: &Path) -> Result<Vec<String>, String> {
    let mut done = Vec::new();
    for (path, kind) in ssh_host_keys(dir)? {
        let tmp = path.with_extension("k7d-new");
        let tmp_pub = PathBuf::from(format!("{}.pub", tmp.display()));
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(&tmp_pub);
        let out = Command::new("ssh-keygen")
            .args(["-q", "-t", &kind, "-N", "", "-C", "", "-f"])
            .arg(&tmp)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("run ssh-keygen for {}: {e}", path.display()))?;
        if !out.status.success() {
            return Err(format!(
                "ssh-keygen -t {kind} for {}: {}",
                path.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let pub_path = PathBuf::from(format!("{}.pub", path.display()));
        fs::rename(&tmp, &path).map_err(|e| format!("rename onto {}: {e}", path.display()))?;
        fs::rename(&tmp_pub, &pub_path)
            .map_err(|e| format!("rename onto {}: {e}", pub_path.display()))?;
        done.push(path.display().to_string());
    }
    Ok(done)
}

/// Executable regular files in `dir`, in name order (`run-parts`).
pub(crate) fn hook_scripts(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("read: {e}")),
    };
    let mut scripts = Vec::new();
    for entry in entries {
        let path = entry.map_err(|e| format!("read: {e}"))?.path();
        let meta = fs::metadata(&path).map_err(|e| format!("stat {}: {e}", path.display()))?;
        if !meta.is_file() {
            continue;
        }
        if meta.permissions().mode() & 0o111 == 0 {
            eprintln!(
                "k7-agent: post_fork: {} is not executable, not run",
                path.display()
            );
            continue;
        }
        scripts.push(path);
    }
    scripts.sort();
    Ok(scripts)
}

/// Run every hook; the first that fails or outlives `timeout` stops the
/// rest and fails the call.
pub(crate) fn run_hooks(dir: &Path, timeout: Duration) -> Result<Vec<String>, String> {
    let mut ran = Vec::new();
    for script in hook_scripts(dir)? {
        let name = script.display().to_string();
        let mut child = Command::new(&script)
            .env("K7D_POST_FORK", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("start {name}: {e}"))?;
        let mut stderr = child.stderr.take();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = String::new();
            if let Some(s) = stderr.as_mut() {
                let _ = s.take(64 << 10).read_to_string(&mut buf);
            }
            let _ = tx.send(buf);
        });
        let deadline = std::time::Instant::now() + timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("{name} did not finish within {timeout:?}; killed"));
                }
                Err(e) => return Err(format!("wait for {name}: {e}")),
            }
        };
        // A hook that starts a daemon hands it the stderr pipe, which
        // then never reaches EOF.
        let stderr = rx
            .recv_timeout(Duration::from_secs(1))
            .unwrap_or_else(|_| "(stderr still held open by a process the hook started)".into());
        if !status.success() {
            return Err(format!("{name} exited with {status}: {}", stderr.trim()));
        }
        ran.push(name);
    }
    Ok(ran)
}

/// `/sys/class/net/<if>/flags` bit: the interface is administratively up.
const IFF_UP: u32 = 0x1;
/// `/sys/class/net/<if>/type` for Ethernet.
const ARPHRD_ETHER: u32 = 1;

/// Make the kernel announce every IPv4 address of every up Ethernet
/// interface with a gratuitous ARP.
///
/// The kernel sends one itself on `NETDEV_CHANGEADDR` when the
/// interface has `arp_notify` set (`inetdev_event`), so this sets
/// `arp_notify`, writes the interface's own MAC back to it, and puts
/// `arp_notify` back. No `AF_PACKET` socket is needed, and the minimal
/// guest kernel has none (`CONFIG_PACKET` is off).
fn announce_ipv4() -> Result<Vec<String>, String> {
    let mut names: Vec<String> = fs::read_dir("/sys/class/net")
        .map_err(|e| format!("read /sys/class/net: {e}"))?
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
        .filter(|n| n != "lo")
        .collect();
    names.sort();
    let sock = Socket::inet()?;
    let mut announced = Vec::new();
    for name in names {
        let read_u32 = |attr: &str| -> Result<u32, String> {
            let path = format!("/sys/class/net/{name}/{attr}");
            let raw = fs::read_to_string(&path).map_err(|e| format!("read {path}: {e}"))?;
            let raw = raw.trim();
            match raw.strip_prefix("0x") {
                Some(hex) => u32::from_str_radix(hex, 16),
                None => raw.parse(),
            }
            .map_err(|e| format!("parse {path} {raw:?}: {e}"))
        };
        if read_u32("type")? != ARPHRD_ETHER || read_u32("flags")? & IFF_UP == 0 {
            continue;
        }
        if !sock.has_ipv4(&name)? {
            continue;
        }
        let knob = format!("/proc/sys/net/ipv4/conf/{name}/arp_notify");
        let old = fs::read_to_string(&knob).map_err(|e| format!("read {knob}: {e}"))?;
        fs::write(&knob, "1").map_err(|e| format!("write {knob}: {e}"))?;
        let rewritten = sock.rewrite_hwaddr(&name);
        let restored = fs::write(&knob, old.trim()).map_err(|e| format!("restore {knob}: {e}"));
        rewritten?;
        restored?;
        announced.push(name);
    }
    Ok(announced)
}

/// An `AF_INET` datagram socket, only ever used for interface ioctls.
struct Socket(std::os::fd::OwnedFd);

impl Socket {
    fn inet() -> Result<Self, String> {
        // SAFETY: plain socket(2); the fd is owned below.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(format!("socket: {}", std::io::Error::last_os_error()));
        }
        // SAFETY: fd was just created and nothing else owns it.
        Ok(Self(unsafe { std::os::fd::FromRawFd::from_raw_fd(fd) }))
    }

    fn ifreq(name: &str) -> Result<libc::ifreq, String> {
        if name.len() >= libc::IFNAMSIZ {
            return Err(format!("interface name {name:?} is too long"));
        }
        // SAFETY: ifreq is plain data; all-zero is a valid value.
        let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
        for (dst, src) in req.ifr_name.iter_mut().zip(name.bytes()) {
            *dst = libc::c_char::from_ne_bytes([src]);
        }
        Ok(req)
    }

    fn ioctl(&self, op: libc::c_ulong, req: &mut libc::ifreq) -> std::io::Result<()> {
        // SAFETY: the fd is an open socket and req is a valid ifreq the
        // kernel reads and writes in place.
        if unsafe { libc::ioctl(self.0.as_raw_fd(), op as _, std::ptr::from_mut(req)) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    fn has_ipv4(&self, name: &str) -> Result<bool, String> {
        let mut req = Self::ifreq(name)?;
        match self.ioctl(libc::SIOCGIFADDR, &mut req) {
            Ok(()) => Ok(true),
            Err(e) if e.raw_os_error() == Some(libc::EADDRNOTAVAIL) => Ok(false),
            Err(e) => Err(format!("SIOCGIFADDR {name}: {e}")),
        }
    }

    fn rewrite_hwaddr(&self, name: &str) -> Result<(), String> {
        let mut req = Self::ifreq(name)?;
        self.ioctl(libc::SIOCGIFHWADDR, &mut req)
            .map_err(|e| format!("SIOCGIFHWADDR {name}: {e}"))?;
        self.ioctl(libc::SIOCSIFHWADDR, &mut req)
            .map_err(|e| format!("SIOCSIFHWADDR {name}: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scratch directory removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!("k7-agent-fixup-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn rand_pool_info_credits_every_bit() {
        let info = rand_pool_info(&[7u8; 40]).unwrap();
        assert_eq!(&info[..4], &320i32.to_ne_bytes());
        assert_eq!(&info[4..8], &40i32.to_ne_bytes());
        assert_eq!(&info[8..], &[7u8; 40]);
    }

    #[test]
    fn reseed_refuses_short_and_long_entropy_before_touching_the_device() {
        assert!(reseed_rng(&[0u8; MIN_ENTROPY_BYTES - 1])
            .unwrap_err()
            .contains("31 bytes"));
        assert!(reseed_rng(&[0u8; MAX_ENTROPY_BYTES + 1])
            .unwrap_err()
            .contains("513 bytes"));
    }

    #[test]
    fn hostnames() {
        for ok in ["a", "fork-1", "rollout-7.k7.local", &"x".repeat(63)] {
            validate_hostname(ok).unwrap();
        }
        for bad in ["", "-a", "a-", "a..b", "a_b", "a b", &"x".repeat(65), "a/b"] {
            assert!(validate_hostname(bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn machine_id_is_systemd_shaped() {
        let id = format_machine_id([0xff; 16]);
        assert_eq!(id.len(), 32);
        assert!(id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        assert_eq!(&id[12..13], "4", "version nibble");
        assert_eq!(&id[16..17], "b", "variant bits 10xx");
    }

    #[test]
    fn ssh_host_keys_lists_private_keys_only() {
        let dir = TempDir::new();
        for f in [
            "ssh_host_ed25519_key",
            "ssh_host_ed25519_key.pub",
            "ssh_host_rsa_key",
            "ssh_host_rsa_key.pub",
            "ssh_config",
            "ssh_host__key",
        ] {
            fs::write(dir.path().join(f), "").unwrap();
        }
        let keys = ssh_host_keys(dir.path()).unwrap();
        let kinds: Vec<&str> = keys.iter().map(|(_, k)| k.as_str()).collect();
        assert_eq!(kinds, ["ed25519", "rsa"]);
        assert!(ssh_host_keys(&dir.path().join("absent"))
            .unwrap()
            .is_empty());
    }

    fn script(dir: &Path, name: &str, body: &str, mode: u32) {
        let p = dir.join(name);
        fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn hooks_run_in_order_and_skip_non_executables() {
        let dir = TempDir::new();
        let log = dir.path().join("log");
        let log_s = log.display();
        script(dir.path(), "20-b", &format!("echo b >> {log_s}"), 0o755);
        script(dir.path(), "10-a", &format!("echo a >> {log_s}"), 0o755);
        script(dir.path(), "30-readme", "exit 1", 0o644);
        let ran = run_hooks(dir.path(), Duration::from_secs(10)).unwrap();
        assert_eq!(ran.len(), 2);
        assert!(ran[0].ends_with("10-a") && ran[1].ends_with("20-b"));
        assert_eq!(fs::read_to_string(&log).unwrap(), "a\nb\n");
        assert!(
            run_hooks(&dir.path().join("absent"), Duration::from_secs(1))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_failing_hook_fails_loudly_and_stops_the_rest() {
        let dir = TempDir::new();
        script(
            dir.path(),
            "10-fail",
            "echo rotate failed >&2; exit 3",
            0o755,
        );
        script(dir.path(), "20-never", "touch never", 0o755);
        let err = run_hooks(dir.path(), Duration::from_secs(10)).unwrap_err();
        assert!(
            err.contains("10-fail") && err.contains("rotate failed"),
            "{err}"
        );
    }

    #[test]
    fn a_hung_hook_is_killed_at_the_deadline() {
        let dir = TempDir::new();
        script(dir.path(), "10-hang", "sleep 30", 0o755);
        let t = std::time::Instant::now();
        let err = run_hooks(dir.path(), Duration::from_millis(300)).unwrap_err();
        assert!(err.contains("did not finish"), "{err}");
        assert!(t.elapsed() < Duration::from_secs(10));
    }
}
