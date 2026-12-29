//! Installed Firecracker versions.
//!
//! Each version is a directory
//! `/usr/local/lib/k7d/firecracker/<ver>/` with `firecracker`, `jailer`
//! and `pins.env`. [`startup`] checks every directory once, before
//! seccomp removes `execve`. Later resolves only read that catalog:
//! a cold boot uses the build pin, a restore uses the snapshot stamp,
//! and a live fork uses the version the source VM is already running.
//!
//! `K7D_FC_BINARY` or `K7D_FC_JAILER` turns this off. One pair is used
//! for every VM, and a restore whose stamp is not that pair's
//! `--version` is refused with the 0.11.0 error.
//!
//! `K7D_FC_PINNED_VERSION` overrides the compile-time pin. It exists so
//! a test can boot new VMs on a build that is not `guest/fc/pins.env`
//! while restores still use a version that is installed beside it.
//! `K7D_FC_VERSIONS_DIR` moves the directory scan; tests use it.
//!
//! `REVOKED=<reason>` in a version's `pins.env` makes that version
//! unusable. Start, restore, and fork on it fail with the reason.
//! `K7D_FC_MIN_VERSION` (`firecracker.min_version`) refuses a restore
//! of an older stamp. Unset means no minimum. Cold boots are not
//! affected.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use sha2::{Digest, Sha256};

use super::FcError;

/// `guest/fc/pins.env`, compiled in so the default version is the one
/// this binary was built with.
const PINS_TEXT: &str = include_str!("../../../../guest/fc/pins.env");

/// Flags [`super::spawn`] passes to every jailer. Two installed
/// versions whose `--help` disagree on the flag set, or a version
/// that lacks one of these, are a different jail layout. The daemon
/// refuses to start.
const JAIL_FLAGS: &[&str] = &[
    "--id",
    "--exec-file",
    "--uid",
    "--gid",
    "--chroot-base-dir",
    "--new-pid-ns",
    "--cgroup-version",
    "--parent-cgroup",
    "--cgroup",
    "--netns",
];

const DEFAULT_ROOT: &str = "/usr/local/lib/k7d/firecracker";

/// The firecracker and jailer of one usable version.
#[derive(Debug, Clone)]
pub struct FirecrackerPair {
    /// `v1.18.0`, the directory name and `--version`.
    pub version: String,
    /// Canonical path of `firecracker`.
    pub firecracker: PathBuf,
    /// Canonical path of `jailer` from the same directory.
    pub jailer: PathBuf,
}

struct ScanConfig {
    root: PathBuf,
    pinned: String,
    dev: Option<DevBins>,
    /// Set when the override env is present but the binary is not.
    override_error: Option<String>,
    /// `guest/fc/pins.env` did not name a version.
    pin_error: Option<String>,
    /// `K7D_FC_MIN_VERSION`. `None` is no minimum.
    min_version: Option<String>,
}

struct DevBins {
    firecracker: PathBuf,
    jailer: PathBuf,
}

struct Entry {
    version: String,
    firecracker: PathBuf,
    jailer: PathBuf,
    fc_sha256: String,
    /// Digests and `firecracker --version` agree with the directory.
    bytes_ok: bool,
    usable: bool,
    /// Set when `pins.env` says `REVOKED=<reason>` and the bytes match.
    revoked: Option<String>,
    reason: String,
    jail_flags: BTreeSet<String>,
}

struct Catalog {
    pinned: String,
    dev_override: bool,
    entries: Vec<Entry>,
    layout_error: Option<String>,
    override_error: Option<String>,
    min_version: Option<String>,
}

static CATALOG: OnceLock<Catalog> = OnceLock::new();

/// Scan version directories and refuse to start when two usable
/// versions need different jail flags.
///
/// A digest mismatch is logged and the version is unusable. The
/// process still starts: a native VM does not need Firecracker, and a
/// restore that needs the bad version fails when it is asked for.
pub fn startup() -> Result<(), String> {
    let cfg = config_from_env();
    let cat = scan(&cfg);
    if let Some(err) = &cat.layout_error {
        return Err(err.clone());
    }
    let _ = CATALOG.set(cat);
    Ok(())
}

/// Cold boot: the version this build pins.
pub fn resolve_default() -> Result<FirecrackerPair, FcError> {
    resolve_default_in(catalog())
}

/// Restore, resume, fork from a stored snapshot, import. `stamped` is
/// `firecracker_version` from the artefact. `None` is the 0.11.0
/// "missing" refusal.
pub fn resolve_snapshot(stamped: Option<&str>) -> Result<FirecrackerPair, FcError> {
    resolve_snapshot_in(catalog(), stamped)
}

/// Live fork, new snapshot, or tree point of a VM already running
/// `version`.
pub fn resolve_running(version: &str) -> Result<FirecrackerPair, FcError> {
    resolve_running_in(catalog(), version)
}

/// Version of a running Firecracker, by the sha256 of `/proc/<pid>/exe`.
///
/// The jailer copies the binary into the chroot and the exec name is
/// always `firecracker`, so the path does not say which release it is.
/// The copied bytes still match the version directory.
pub fn version_of_pid(pid: u32) -> Result<String, FcError> {
    let path = PathBuf::from(format!("/proc/{pid}/exe"));
    let bytes = std::fs::read(&path).map_err(|e| FcError::Config {
        message: format!("read /proc/{pid}/exe: {e}"),
    })?;
    let sha = hex_sha256(&bytes);
    catalog()
        .entries
        .iter()
        .find(|e| e.usable && e.fc_sha256 == sha)
        .map(|e| e.version.clone())
        .ok_or_else(|| FcError::Config {
            message: format!(
                "firecracker pid {pid} exe sha256 {sha} matches no usable installed version"
            ),
        })
}

fn catalog() -> &'static Catalog {
    CATALOG.get_or_init(|| scan(&config_from_env()))
}

fn config_from_env() -> ScanConfig {
    let min_version = match min_from_env() {
        Ok(v) => v,
        Err(e) => return pin_failure(e),
    };
    let mut pinned = match compile_time_pin() {
        Ok(pin) => pin,
        Err(e) => return pin_failure(e),
    };
    if let Ok(over) = std::env::var("K7D_FC_PINNED_VERSION") {
        let over = over.trim().to_string();
        if !over.is_empty() && over != pinned {
            log::warn!(
                "K7D_FC_PINNED_VERSION={over} overrides the compile-time Firecracker pin {pinned}"
            );
            pinned = over;
        }
    }
    let root = std::env::var("K7D_FC_VERSIONS_DIR")
        .map_or_else(|_| PathBuf::from(DEFAULT_ROOT), PathBuf::from);
    let wants_dev =
        std::env::var_os("K7D_FC_BINARY").is_some() || std::env::var_os("K7D_FC_JAILER").is_some();
    if !wants_dev {
        return ScanConfig {
            root,
            pinned,
            dev: None,
            override_error: None,
            pin_error: None,
            min_version,
        };
    }
    log::warn!("K7D_FC_BINARY or K7D_FC_JAILER is set; Firecracker multi-version is off");
    match (super::firecracker_binary(), super::jailer_binary()) {
        (Ok(firecracker), Ok(jailer)) => ScanConfig {
            root,
            pinned,
            dev: Some(DevBins {
                firecracker,
                jailer,
            }),
            override_error: None,
            pin_error: None,
            min_version,
        },
        (Err(e), _) | (_, Err(e)) => ScanConfig {
            root,
            pinned,
            dev: None,
            override_error: Some(e.to_string()),
            pin_error: None,
            min_version,
        },
    }
}

fn pin_failure(message: String) -> ScanConfig {
    ScanConfig {
        root: PathBuf::from(DEFAULT_ROOT),
        pinned: String::new(),
        dev: None,
        override_error: None,
        pin_error: Some(message),
        min_version: None,
    }
}

/// The version a cold boot uses: `K7D_FC_PINNED_VERSION`, or the
/// compile-time pin.
pub(crate) fn configured_pin() -> Result<String, String> {
    let mut pinned = compile_time_pin()?;
    if let Ok(over) = std::env::var("K7D_FC_PINNED_VERSION") {
        let over = over.trim();
        if !over.is_empty() && over != pinned {
            pinned = over.to_string();
        }
    }
    Ok(pinned)
}

pub(crate) fn default_root() -> &'static str {
    DEFAULT_ROOT
}

fn min_from_env() -> Result<Option<String>, String> {
    match std::env::var("K7D_FC_MIN_VERSION") {
        Err(_) => Ok(None),
        Ok(raw) => {
            let raw = raw.trim();
            if raw.is_empty() {
                return Ok(None);
            }
            parse_version(raw)?;
            Ok(Some(raw.to_string()))
        }
    }
}

fn compile_time_pin() -> Result<String, String> {
    pins_value(PINS_TEXT, "FIRECRACKER_VERSION")
        .ok_or_else(|| "guest/fc/pins.env does not set FIRECRACKER_VERSION".to_string())
}

fn pins_value(text: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    text.lines().find_map(|line| {
        let line = line.trim();
        line.strip_prefix(&prefix).map(|v| v.trim().to_string())
    })
}

fn scan(cfg: &ScanConfig) -> Catalog {
    let mut cat = scan_uncapped(cfg);
    cat.min_version.clone_from(&cfg.min_version);
    cat
}

fn scan_uncapped(cfg: &ScanConfig) -> Catalog {
    if let Some(err) = &cfg.pin_error {
        return Catalog {
            pinned: String::new(),
            dev_override: false,
            entries: Vec::new(),
            layout_error: Some(err.clone()),
            override_error: None,
            min_version: None,
        };
    }
    if let Some(err) = &cfg.override_error {
        return Catalog {
            pinned: cfg.pinned.clone(),
            dev_override: true,
            entries: Vec::new(),
            layout_error: None,
            override_error: Some(err.clone()),
            min_version: None,
        };
    }
    if let Some(dev) = &cfg.dev {
        return scan_dev(dev);
    }
    let mut entries = Vec::new();
    if cfg.root.is_dir() {
        let mut names: Vec<PathBuf> = std::fs::read_dir(&cfg.root)
            .into_iter()
            .flatten()
            .flatten()
            .map(|ent| ent.path())
            .filter(|p| p.is_dir())
            .collect();
        names.sort();
        for dir in names {
            entries.push(scan_dir(&dir));
        }
    }
    let layout_error = check_jail_layout(&mut entries);
    for e in &entries {
        if e.usable {
            log::info!(
                "firecracker {} usable ({})",
                e.version,
                e.firecracker.display()
            );
        } else {
            log::warn!("firecracker {} not usable: {}", e.version, e.reason);
        }
    }
    Catalog {
        pinned: cfg.pinned.clone(),
        dev_override: false,
        entries,
        layout_error,
        override_error: None,
        min_version: None,
    }
}

fn scan_dev(dev: &DevBins) -> Catalog {
    let version = match command_version(&dev.firecracker) {
        Ok(v) => v,
        Err(reason) => {
            return Catalog {
                pinned: String::new(),
                dev_override: true,
                entries: Vec::new(),
                layout_error: None,
                override_error: Some(reason),
                min_version: None,
            };
        }
    };
    let fc_sha256 = match file_sha256(&dev.firecracker) {
        Ok(s) => s,
        Err(reason) => {
            return Catalog {
                pinned: version,
                dev_override: true,
                entries: Vec::new(),
                layout_error: None,
                override_error: Some(reason),
                min_version: None,
            };
        }
    };
    let mut entries = vec![Entry {
        version: version.clone(),
        firecracker: dev.firecracker.clone(),
        jailer: dev.jailer.clone(),
        fc_sha256,
        bytes_ok: true,
        usable: true,
        revoked: None,
        reason: String::new(),
        jail_flags: BTreeSet::new(),
    }];
    let layout_error = check_jail_layout(&mut entries);
    Catalog {
        pinned: version,
        dev_override: true,
        entries,
        layout_error,
        override_error: None,
        min_version: None,
    }
}

fn apply_revocation(entry: &mut Entry, pins: &str) {
    let Some(reason) = pins_value(pins, "REVOKED") else {
        return;
    };
    let reason = if reason.is_empty() {
        "pins.env sets REVOKED with no reason".to_string()
    } else {
        reason
    };
    entry.usable = false;
    entry.reason.clone_from(&reason);
    entry.revoked = Some(reason);
}

fn scan_dir(dir: &Path) -> Entry {
    let version = dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();
    let mut entry = Entry {
        version: version.clone(),
        firecracker: dir.join("firecracker"),
        jailer: dir.join("jailer"),
        fc_sha256: String::new(),
        bytes_ok: false,
        usable: false,
        revoked: None,
        reason: String::new(),
        jail_flags: BTreeSet::new(),
    };
    let pins_path = dir.join("pins.env");
    let pins = match std::fs::read_to_string(&pins_path) {
        Ok(text) => text,
        Err(e) => {
            entry.reason = format!("read {}: {e}", pins_path.display());
            return entry;
        }
    };
    let Some(pinned) = pins_value(&pins, "FIRECRACKER_VERSION") else {
        entry.reason = format!("{} does not set FIRECRACKER_VERSION", pins_path.display());
        return entry;
    };
    if pinned != version {
        entry.reason = format!("pins.env says {pinned}, directory is {version}");
        return entry;
    }
    let Some(want_fc) = pins_value(&pins, "FIRECRACKER_SHA256") else {
        entry.reason = format!("{} does not set FIRECRACKER_SHA256", pins_path.display());
        return entry;
    };
    let Some(want_jail) = pins_value(&pins, "JAILER_SHA256") else {
        entry.reason = format!("{} does not set JAILER_SHA256", pins_path.display());
        return entry;
    };
    let fc_path = match std::fs::canonicalize(dir.join("firecracker")) {
        Ok(p) => p,
        Err(e) => {
            entry.reason = format!("firecracker: {e}");
            return entry;
        }
    };
    let jail_path = match std::fs::canonicalize(dir.join("jailer")) {
        Ok(p) => p,
        Err(e) => {
            entry.reason = format!("jailer: {e}");
            return entry;
        }
    };
    let fc_sha = match file_sha256(&fc_path) {
        Ok(s) => s,
        Err(e) => {
            entry.reason = e;
            return entry;
        }
    };
    let jail_sha = match file_sha256(&jail_path) {
        Ok(s) => s,
        Err(e) => {
            entry.reason = e;
            return entry;
        }
    };
    entry.firecracker = fc_path;
    entry.jailer = jail_path;
    entry.fc_sha256.clone_from(&fc_sha);
    if fc_sha != want_fc {
        entry.reason = format!("firecracker sha256 {fc_sha}, pins.env {want_fc}");
        return entry;
    }
    if jail_sha != want_jail {
        entry.reason = format!("jailer sha256 {jail_sha}, pins.env {want_jail}");
        return entry;
    }
    match command_version(&entry.firecracker) {
        Ok(reported) if reported == version => {
            entry.bytes_ok = true;
            entry.usable = true;
            apply_revocation(&mut entry, &pins);
        }
        Ok(reported) => {
            entry.reason = format!("--version reports {reported}, directory is {version}");
        }
        Err(e) => entry.reason = e,
    }
    entry
}

/// Run `jailer --help` for every version whose bytes checked out.
/// A missing required flag, or two versions with different flag sets,
/// fails startup. A version that fails the check is not usable.
fn check_jail_layout(entries: &mut [Entry]) -> Option<String> {
    let mut sets: Vec<(String, BTreeSet<String>)> = Vec::new();
    for entry in entries.iter_mut().filter(|e| e.bytes_ok) {
        match command_help(&entry.jailer) {
            Err(e) => {
                entry.usable = false;
                entry.reason = format!("jailer --help: {e}");
                return Some(format!(
                    "Firecracker {} jailer --help failed ({e}). Refusing to start.",
                    entry.version
                ));
            }
            Ok(help) => {
                let flags = long_flags(&help);
                let missing: Vec<&str> = JAIL_FLAGS
                    .iter()
                    .copied()
                    .filter(|flag| !flags.contains(*flag))
                    .collect();
                if !missing.is_empty() {
                    entry.usable = false;
                    entry.reason = format!("jailer is missing {}", missing.join(" "));
                    return Some(format!(
                        "Firecracker {} jailer is missing {}. Refusing to start.",
                        entry.version,
                        missing.join(" ")
                    ));
                }
                entry.jail_flags.clone_from(&flags);
                sets.push((entry.version.clone(), flags));
            }
        }
    }
    if let Some((first_ver, first)) = sets.first() {
        for (ver, flags) in sets.iter().skip(1) {
            if flags != first {
                let only_first: Vec<&str> = first.difference(flags).map(String::as_str).collect();
                let only_second: Vec<&str> = flags.difference(first).map(String::as_str).collect();
                return Some(format!(
                    "Firecracker jail layout differs: {first_ver} has [{}], {ver} has [{}]. \
                     Refusing to start.",
                    only_first.join(" "),
                    only_second.join(" ")
                ));
            }
        }
    }
    None
}

fn resolve_default_in(cat: &Catalog) -> Result<FirecrackerPair, FcError> {
    default_pair(cat)
}

fn resolve_snapshot_in(cat: &Catalog, stamped: Option<&str>) -> Result<FirecrackerPair, FcError> {
    let default = default_pair(cat)?;
    let ver = stamped.map(str::trim).filter(|s| !s.is_empty());
    let Some(ver) = ver else {
        return super::require_firecracker_snapshot_version(None, &default.version)
            .map(|()| default);
    };
    if cat.dev_override {
        super::require_firecracker_snapshot_version(Some(ver), &default.version)?;
        enforce_min(cat, ver)?;
        return Ok(default);
    }
    let pair = pair_of(cat, ver)?;
    enforce_min(cat, ver)?;
    Ok(pair)
}

fn resolve_running_in(cat: &Catalog, version: &str) -> Result<FirecrackerPair, FcError> {
    let default = default_pair(cat)?;
    if cat.dev_override {
        return super::require_firecracker_snapshot_version(Some(version), &default.version)
            .map(|()| default);
    }
    pair_of(cat, version)
}

fn default_pair(cat: &Catalog) -> Result<FirecrackerPair, FcError> {
    if let Some(err) = &cat.override_error {
        return Err(FcError::Config {
            message: err.clone(),
        });
    }
    if let Some(err) = &cat.layout_error {
        return Err(FcError::Config {
            message: err.clone(),
        });
    }
    pair_of(cat, &cat.pinned)
}

fn pair_of(cat: &Catalog, ver: &str) -> Result<FirecrackerPair, FcError> {
    match cat.entries.iter().find(|e| e.version == ver) {
        None => Err(not_installed(ver)),
        Some(e) => {
            if let Some(reason) = &e.revoked {
                return Err(FcError::Config {
                    message: format!("Firecracker version {ver} is revoked: {reason}"),
                });
            }
            if !e.usable {
                return Err(FcError::Config {
                    message: format!(
                        "Firecracker version {ver} is not usable ({}). Install it with: \
                         install.sh --firecracker {ver}",
                        e.reason
                    ),
                });
            }
            Ok(FirecrackerPair {
                version: e.version.clone(),
                firecracker: e.firecracker.clone(),
                jailer: e.jailer.clone(),
            })
        }
    }
}

fn not_installed(ver: &str) -> FcError {
    FcError::Config {
        message: format!(
            "Firecracker version {ver} is not installed. Install it with: \
             install.sh --firecracker {ver}"
        ),
    }
}

fn command_version(bin: &Path) -> Result<String, String> {
    let out = crate::spawner::command(bin)
        .arg("--version")
        .output()
        .map_err(|e| format!("run {} --version: {e}", bin.display()))?;
    if !out.status.success() {
        return Err(format!(
            "{} --version failed ({})",
            bin.display(),
            out.status
        ));
    }
    let stdout = String::from_utf8(out.stdout)
        .map_err(|e| format!("{} --version is not UTF-8: {e}", bin.display()))?;
    super::parse_firecracker_version_line(&stdout).map_err(|e| e.to_string())
}

fn command_help(bin: &Path) -> Result<String, String> {
    let out = crate::spawner::command(bin)
        .arg("--help")
        .output()
        .map_err(|e| format!("run {} --help: {e}", bin.display()))?;
    if !out.status.success() {
        return Err(format!("{} --help failed ({})", bin.display(), out.status));
    }
    let mut text = String::from_utf8(out.stdout).unwrap_or_default();
    text.push_str(&String::from_utf8(out.stderr).unwrap_or_default());
    Ok(text)
}

fn long_flags(help: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for tok in help.split_whitespace() {
        let tok = tok.trim_matches(|c: char| matches!(c, ',' | '[' | ']' | '(' | ')'));
        let Some(flag) = tok.strip_prefix("--") else {
            continue;
        };
        if !flag.is_empty() && flag.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            out.insert(format!("--{flag}"));
        }
    }
    out
}

fn enforce_min(cat: &Catalog, ver: &str) -> Result<(), FcError> {
    let Some(min) = &cat.min_version else {
        return Ok(());
    };
    match version_cmp(ver, min) {
        Ok(std::cmp::Ordering::Less) => Err(FcError::Config {
            message: format!("Firecracker version {ver} is below firecracker.min_version {min}"),
        }),
        Ok(_) => Ok(()),
        Err(message) => Err(FcError::Config { message }),
    }
}

/// `v1.18.0` or `1.18.0`. A non-numeric component is an error.
pub(crate) fn parse_version(raw: &str) -> Result<Vec<u64>, String> {
    let text = raw.strip_prefix('v').unwrap_or(raw);
    if text.is_empty() {
        return Err(format!("Firecracker version {raw} is not numeric"));
    }
    let mut parts = Vec::new();
    for part in text.split('.') {
        if part.is_empty() || !part.chars().all(|c| c.is_ascii_digit()) {
            return Err(format!("Firecracker version {raw} is not numeric"));
        }
        let n = part
            .parse::<u64>()
            .map_err(|_| format!("Firecracker version {raw} is not numeric"))?;
        parts.push(n);
    }
    Ok(parts)
}

fn version_cmp(a: &str, b: &str) -> Result<std::cmp::Ordering, String> {
    let mut left = parse_version(a)?;
    let mut right = parse_version(b)?;
    let width = left.len().max(right.len());
    left.resize(width, 0);
    right.resize(width, 0);
    Ok(left.cmp(&right))
}

/// sha256 of each running process whose comm starts with `firecracker`.
///
/// The jailed binary's comm is `firecracker`. A 0.11.0 name
/// `firecracker-v1.18.0` is truncated to `firecracker-v1.` and still
/// matches this prefix. A pid that exits between the comm read and the
/// exe read is skipped.
///
/// Opening `/proc/<pid>/exe` for a process with different credentials
/// calls `capable(CAP_SYS_PTRACE)`. Root may do that. An unprivileged
/// caller (the VM broker, which serves `doctor`) may only read a
/// process whose uids and gids all match its own, which is the case
/// `__ptrace_may_access` allows without asking. Other processes are
/// not counted: asking would show up as a capability check.
pub(crate) fn running_by_sha() -> Result<BTreeMap<String, usize>, String> {
    let rd = std::fs::read_dir("/proc").map_err(|e| format!("read /proc: {e}"))?;
    let mine = std::fs::read_to_string("/proc/self/status")
        .map_err(|e| format!("read /proc/self/status: {e}"))?;
    let caller = status_ids(&mine, "Uid:")
        .ok_or_else(|| "Uid: missing from /proc/self/status".to_string())?;
    let group = status_ids(&mine, "Gid:")
        .ok_or_else(|| "Gid: missing from /proc/self/status".to_string())?;
    let root = caller[1] == 0;
    let mut counts = BTreeMap::new();
    for ent in rd {
        let Ok(ent) = ent else {
            continue;
        };
        let name = ent.file_name();
        let name = name.to_string_lossy();
        if !name.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let Ok(comm) = std::fs::read_to_string(format!("/proc/{name}/comm")) else {
            continue;
        };
        if !comm.trim().starts_with("firecracker") {
            continue;
        }
        if !root && !same_credentials(&name, caller[0], group[0]) {
            continue;
        }
        let Ok(bytes) = std::fs::read(format!("/proc/{name}/exe")) else {
            continue;
        };
        *counts.entry(hex_sha256(&bytes)).or_default() += 1;
    }
    Ok(counts)
}

/// First three ids on a `/proc/<pid>/status` `Uid:` or `Gid:` line:
/// real, effective, saved.
fn status_ids(status: &str, key: &str) -> Option<[u32; 3]> {
    let line = status.lines().find(|l| l.starts_with(key))?;
    let mut nums = line.split_whitespace().skip(1);
    let a = nums.next()?.parse().ok()?;
    let b = nums.next()?.parse().ok()?;
    let c = nums.next()?.parse().ok()?;
    Some([a, b, c])
}

/// True when `__ptrace_may_access` would allow the caller without
/// `CAP_SYS_PTRACE`: the caller's real uid and gid equal all three of
/// the target's.
fn same_credentials(pid: &str, user: u32, group: u32) -> bool {
    let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
        return false;
    };
    let Some(users) = status_ids(&status, "Uid:") else {
        return false;
    };
    let Some(groups) = status_ids(&status, "Gid:") else {
        return false;
    };
    users.iter().all(|n| *n == user) && groups.iter().all(|n| *n == group)
}

/// One doctor line: each installed version is default, usable, or
/// revoked, with the number of running VMs on it.
#[must_use]
pub fn installed_summary() -> (bool, String) {
    let cat = scan(&config_from_env());
    if let Some(err) = &cat.layout_error {
        return (false, err.clone());
    }
    if let Some(err) = &cat.override_error {
        return (false, err.clone());
    }
    match running_by_sha() {
        Ok(running) => summary_of(&cat, &running),
        Err(e) => (false, e),
    }
}

fn summary_of(cat: &Catalog, running: &BTreeMap<String, usize>) -> (bool, String) {
    if cat.entries.is_empty() {
        return (false, "no Firecracker versions installed".to_string());
    }
    let mut ok = true;
    let mut parts = Vec::new();
    for entry in &cat.entries {
        let n = running.get(&entry.fc_sha256).copied().unwrap_or(0);
        let mut state = String::new();
        if entry.version == cat.pinned {
            state.push_str("default ");
        }
        if let Some(reason) = &entry.revoked {
            ok = false;
            state.push_str("revoked (");
            state.push_str(reason);
            state.push(')');
        } else if entry.usable {
            state.push_str("usable");
        } else {
            ok = false;
            state.push_str("unusable (");
            state.push_str(&entry.reason);
            state.push(')');
        }
        parts.push(format!("{} {} vms={n}", entry.version, state.trim()));
    }
    if !cat.dev_override && !cat.entries.iter().any(|e| e.version == cat.pinned) {
        ok = false;
        parts.push(format!("{} default missing", cat.pinned));
    }
    (ok, parts.join("; "))
}

pub(crate) fn file_sha256(path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    Ok(hex_sha256(&bytes))
}

fn hex_sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .fold(String::new(), |mut s, b| {
            s.push_str(&format!("{b:02x}"));
            s
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compile_time_pin_is_the_release() {
        assert_eq!(compile_time_pin().expect("pins"), "v1.18.0");
    }

    #[test]
    fn missing_version_names_the_install_command() {
        let msg = not_installed("v9.9.9").to_string();
        assert!(msg.contains("v9.9.9"), "{msg}");
        assert!(msg.contains("install.sh --firecracker v9.9.9"), "{msg}");
    }

    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o755);
        std::fs::set_permissions(&path, perms).unwrap();
        path
    }

    fn jailer_body() -> String {
        format!("#!/bin/sh\necho '{}'\n", JAIL_FLAGS.join(" "))
    }

    fn version_dir(root: &Path, ver: &str, fc_body: &str, jail_body: &str) {
        let dir = root.join(ver);
        std::fs::create_dir_all(&dir).unwrap();
        let fc = script(&dir, "firecracker", fc_body);
        let jail = script(&dir, "jailer", jail_body);
        let pins = format!(
            "FIRECRACKER_VERSION={ver}\nFIRECRACKER_SHA256={}\nJAILER_SHA256={}\n",
            file_sha256(&fc).unwrap(),
            file_sha256(&jail).unwrap()
        );
        std::fs::write(dir.join("pins.env"), pins).unwrap();
    }

    fn temp() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "k7d-fcver-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn cold_boot_uses_the_pin_and_a_restore_uses_the_stamp() {
        let root = temp();
        version_dir(
            &root,
            "v1.2.3",
            "#!/bin/sh\necho 'Firecracker v1.2.3'\n",
            &jailer_body(),
        );
        version_dir(
            &root,
            "v9.9.9",
            "#!/bin/sh\necho 'Firecracker v9.9.9'\n",
            &jailer_body(),
        );
        let cat = scan(&ScanConfig {
            root: root.clone(),
            pinned: "v9.9.9".into(),
            dev: None,
            override_error: None,
            pin_error: None,
            min_version: None,
        });
        assert!(cat.layout_error.is_none(), "{:?}", cat.layout_error);
        let cold = resolve_default_in(&cat).expect("default");
        assert_eq!(cold.version, "v9.9.9");
        let restored = resolve_snapshot_in(&cat, Some("v1.2.3")).expect("stamp");
        assert_eq!(restored.version, "v1.2.3");
        assert!(restored.firecracker.ends_with("v1.2.3/firecracker"));
        let live = resolve_running_in(&cat, "v1.2.3").expect("running");
        assert_eq!(live.version, "v1.2.3");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_missing_stamp_keeps_the_0_11_error() {
        let root = temp();
        version_dir(
            &root,
            "v1.2.3",
            "#!/bin/sh\necho 'Firecracker v1.2.3'\n",
            &jailer_body(),
        );
        let cat = scan(&ScanConfig {
            root: root.clone(),
            pinned: "v1.2.3".into(),
            dev: None,
            override_error: None,
            pin_error: None,
            min_version: None,
        });
        let msg = resolve_snapshot_in(&cat, None)
            .expect_err("unstamped")
            .to_string();
        assert!(msg.contains("missing"), "{msg}");
        assert!(msg.contains("must be re-created"), "{msg}");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_missing_stamp_version_names_the_install_command() {
        let root = temp();
        version_dir(
            &root,
            "v1.2.3",
            "#!/bin/sh\necho 'Firecracker v1.2.3'\n",
            &jailer_body(),
        );
        let cat = scan(&ScanConfig {
            root: root.clone(),
            pinned: "v1.2.3".into(),
            dev: None,
            override_error: None,
            pin_error: None,
            min_version: None,
        });
        let msg = resolve_snapshot_in(&cat, Some("v8.8.8"))
            .expect_err("not installed")
            .to_string();
        assert!(msg.contains("install.sh --firecracker v8.8.8"), "{msg}");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_missing_default_refuses_every_vm() {
        let root = temp();
        version_dir(
            &root,
            "v1.2.3",
            "#!/bin/sh\necho 'Firecracker v1.2.3'\n",
            &jailer_body(),
        );
        let cat = scan(&ScanConfig {
            root: root.clone(),
            pinned: "v9.9.9".into(),
            dev: None,
            override_error: None,
            pin_error: None,
            min_version: None,
        });
        for msg in [
            resolve_default_in(&cat).expect_err("boot").to_string(),
            resolve_snapshot_in(&cat, Some("v1.2.3"))
                .expect_err("restore")
                .to_string(),
            resolve_running_in(&cat, "v1.2.3")
                .expect_err("fork")
                .to_string(),
        ] {
            assert!(msg.contains("install.sh --firecracker v9.9.9"), "{msg}");
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_digest_mismatch_is_unusable() {
        let root = temp();
        version_dir(
            &root,
            "v1.2.3",
            "#!/bin/sh\necho 'Firecracker v1.2.3'\n",
            &jailer_body(),
        );
        let pins = root.join("v1.2.3/pins.env");
        let text = std::fs::read_to_string(&pins).unwrap().replace(
            &file_sha256(&root.join("v1.2.3/firecracker")).unwrap(),
            &"ab".repeat(32),
        );
        std::fs::write(&pins, text).unwrap();
        let cat = scan(&ScanConfig {
            root: root.clone(),
            pinned: "v1.2.3".into(),
            dev: None,
            override_error: None,
            pin_error: None,
            min_version: None,
        });
        assert!(cat.layout_error.is_none(), "{:?}", cat.layout_error);
        let msg = resolve_default_in(&cat)
            .expect_err("bad digest")
            .to_string();
        assert!(msg.contains("not usable"), "{msg}");
        assert!(msg.contains("sha256"), "{msg}");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_version_string_that_does_not_match_the_directory_is_unusable() {
        let root = temp();
        version_dir(
            &root,
            "v1.2.3",
            "#!/bin/sh\necho 'Firecracker v9.9.9'\n",
            &jailer_body(),
        );
        let cat = scan(&ScanConfig {
            root: root.clone(),
            pinned: "v1.2.3".into(),
            dev: None,
            override_error: None,
            pin_error: None,
            min_version: None,
        });
        let msg = resolve_default_in(&cat)
            .expect_err("wrong --version")
            .to_string();
        assert!(msg.contains("not usable"), "{msg}");
        assert!(msg.contains("v9.9.9"), "{msg}");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn disagreeing_jail_flags_fail_the_scan() {
        let root = temp();
        version_dir(
            &root,
            "v1.2.3",
            "#!/bin/sh\necho 'Firecracker v1.2.3'\n",
            &jailer_body(),
        );
        let mut other = jailer_body();
        other = other.replace("--netns", "--netns-other");
        version_dir(
            &root,
            "v9.9.9",
            "#!/bin/sh\necho 'Firecracker v9.9.9'\n",
            &other,
        );
        let cat = scan(&ScanConfig {
            root: root.clone(),
            pinned: "v1.2.3".into(),
            dev: None,
            override_error: None,
            pin_error: None,
            min_version: None,
        });
        let err = cat.layout_error.expect("layout");
        assert!(err.contains("differs") || err.contains("missing"), "{err}");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_dev_override_refuses_a_different_stamp() {
        let dir = temp();
        let fc = script(
            &dir,
            "firecracker",
            "#!/bin/sh\necho 'Firecracker v1.2.3'\n",
        );
        let jail = script(&dir, "jailer", &jailer_body());
        let cat = scan(&ScanConfig {
            root: dir.clone(),
            pinned: "ignored".into(),
            dev: Some(DevBins {
                firecracker: fc,
                jailer: jail,
            }),
            override_error: None,
            pin_error: None,
            min_version: None,
        });
        assert!(cat.dev_override);
        assert!(cat.layout_error.is_none(), "{:?}", cat.layout_error);
        let cold = resolve_default_in(&cat).expect("override boot");
        assert_eq!(cold.version, "v1.2.3");
        let msg = resolve_snapshot_in(&cat, Some("v9.9.9"))
            .expect_err("different stamp")
            .to_string();
        assert!(msg.contains("v9.9.9"), "{msg}");
        assert!(msg.contains("v1.2.3"), "{msg}");
        assert!(msg.contains("must be re-created"), "{msg}");
        let _ = std::fs::remove_dir_all(dir);
    }

    fn revoke(root: &Path, ver: &str, reason: &str) {
        let pins = root.join(ver).join("pins.env");
        let mut text = std::fs::read_to_string(&pins).unwrap();
        text.push_str(&format!("REVOKED={reason}\n"));
        std::fs::write(pins, text).unwrap();
    }

    #[test]
    fn a_revoked_version_refuses_start_restore_and_fork() {
        let root = temp();
        version_dir(
            &root,
            "v1.2.3",
            "#!/bin/sh\necho 'Firecracker v1.2.3'\n",
            &jailer_body(),
        );
        revoke(&root, "v1.2.3", "cve-test");
        let cat = scan(&ScanConfig {
            root: root.clone(),
            pinned: "v1.2.3".into(),
            dev: None,
            override_error: None,
            pin_error: None,
            min_version: None,
        });
        assert!(cat.layout_error.is_none(), "{:?}", cat.layout_error);
        for msg in [
            resolve_default_in(&cat).expect_err("start").to_string(),
            resolve_snapshot_in(&cat, Some("v1.2.3"))
                .expect_err("restore")
                .to_string(),
            resolve_running_in(&cat, "v1.2.3")
                .expect_err("fork")
                .to_string(),
        ] {
            assert!(msg.contains("revoked: cve-test"), "{msg}");
            assert!(!msg.contains("install.sh"), "{msg}");
        }
        let (ok, summary) = summary_of(&cat, &BTreeMap::new());
        assert!(!ok, "{summary}");
        assert!(
            summary.contains("v1.2.3 default revoked (cve-test)"),
            "{summary}"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn min_version_refuses_a_restore_and_not_a_cold_boot() {
        let root = temp();
        for ver in ["v1.0.0", "v1.2.3", "v9.9.9"] {
            version_dir(
                &root,
                ver,
                &format!("#!/bin/sh\necho 'Firecracker {ver}'\n"),
                &jailer_body(),
            );
        }
        let cat = scan(&ScanConfig {
            root: root.clone(),
            pinned: "v1.2.3".into(),
            dev: None,
            override_error: None,
            pin_error: None,
            min_version: Some("v1.2.3".into()),
        });
        assert!(cat.layout_error.is_none(), "{:?}", cat.layout_error);
        assert_eq!(
            resolve_default_in(&cat).expect("cold boot").version,
            "v1.2.3"
        );
        let below = resolve_snapshot_in(&cat, Some("v1.0.0"))
            .expect_err("below minimum")
            .to_string();
        assert!(
            below.contains("below firecracker.min_version v1.2.3"),
            "{below}"
        );
        assert_eq!(
            resolve_snapshot_in(&cat, Some("v1.2.3"))
                .expect("equal to minimum")
                .version,
            "v1.2.3"
        );
        assert_eq!(
            resolve_snapshot_in(&cat, Some("v9.9.9"))
                .expect("above minimum")
                .version,
            "v9.9.9"
        );
        assert_eq!(
            version_cmp("v1.16.2", "v1.18.0").unwrap(),
            std::cmp::Ordering::Less
        );
        assert!(parse_version("latest").is_err());
        let _ = std::fs::remove_dir_all(root);
    }
}
