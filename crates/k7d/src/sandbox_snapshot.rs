//! Named snapshots of a pod's VM.
//!
//! A snapshot is a directory `{root}/{snapshot_id}/` holding the VM's
//! keyframe (native: `memory.bin` + the state files a restore reads;
//! Firecracker: the exported point), one reflink clone per writable
//! disk under `disks/`, and [`RECORD_FILE`]. The record is written
//! last and the directory is renamed into place from a staging name,
//! so a snapshot either exists whole or not at all. Nothing is cached
//! in memory: every op reads the records from disk, which is what lets
//! a snapshot outlive the daemon and the node.
//!
//! Disk use is bounded per sandbox and per node. A snapshot that
//! would go over either budget is refused with the numbers; nothing is
//! ever evicted to make room.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

#[cfg(test)]
use crate::guest::Backend;

/// Env var naming the snapshot root directory.
pub const ROOT_ENV: &str = "K7D_SNAPSHOT_ROOT";
/// Default root: on the reflink XFS behind [`crate::disks::DISKS_DIR`],
/// so disk and memory clones of the live VM cost metadata only.
pub const DEFAULT_ROOT: &str = "/var/lib/k7d/disks/snapshots";
/// Env var overriding the per-sandbox budget, in bytes.
pub const SANDBOX_BUDGET_ENV: &str = "K7D_SNAPSHOT_SANDBOX_BUDGET_BYTES";
/// Env var overriding the per-node budget, in bytes.
pub const NODE_BUDGET_ENV: &str = "K7D_SNAPSHOT_NODE_BUDGET_BYTES";
/// Default per-sandbox budget: 32 GiB, two snapshots of a 10 GiB sandbox.
pub const DEFAULT_SANDBOX_BUDGET: u64 = 32 << 30;
/// Default per-node budget: 64 GiB.
pub const DEFAULT_NODE_BUDGET: u64 = 64 << 30;
/// The record inside each snapshot directory.
pub const RECORD_FILE: &str = "snapshot.json";
/// Subdirectory holding the writable-disk clones.
pub const DISKS_SUBDIR: &str = "disks";

const STAGING_PREFIX: &str = ".staging-";
const LIVE_SUBDIR: &str = ".live";
/// Writable-disk copies a fork built from this snapshot made next to
/// the clones (`fork.rs`). They are live VM disks, not snapshot cost.
const FORK_DISK_PREFIX: &str = ".k7d-blk-fork-";

pub use k7d_proto::snapshot::{SnapshotDisk, SnapshotNet, SnapshotRecord};

/// The directory tree of named snapshots.
#[derive(Debug, Clone)]
pub struct SnapshotStore {
    root: PathBuf,
    sandbox_budget: u64,
    node_budget: u64,
}

impl SnapshotStore {
    /// Store at `$K7D_SNAPSHOT_ROOT` (else [`DEFAULT_ROOT`]) with the
    /// budgets from [`budgets_from_env`].
    pub fn from_env() -> Result<Self, String> {
        let root =
            std::env::var_os(ROOT_ENV).map_or_else(|| PathBuf::from(DEFAULT_ROOT), PathBuf::from);
        let (sandbox, node) = budgets_from_env()?;
        Self::open(root, sandbox, node)
    }

    /// Store at `root`, creating it.
    pub fn open(root: PathBuf, sandbox_budget: u64, node_budget: u64) -> Result<Self, String> {
        fs::create_dir_all(&root)
            .map_err(|e| format!("create snapshot root {}: {e}", root.display()))?;
        Ok(Self {
            root,
            sandbox_budget,
            node_budget,
        })
    }

    /// The root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Directory of a published snapshot.
    #[must_use]
    pub fn dir(&self, snapshot_id: &str) -> PathBuf {
        self.root.join(snapshot_id)
    }

    /// A fresh private directory for a live VM's base keyframe. The
    /// VM owns it from the restore-swap on and removes it on drop.
    pub fn live_base_dir(&self, vm_id: &str) -> Result<PathBuf, String> {
        let dir = self.root.join(LIVE_SUBDIR).join(format!(
            "{}-{vm_id}-{}",
            std::process::id(),
            random_hex(8)?
        ));
        fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        Ok(dir)
    }

    /// Remove what dead daemons left behind: staging directories, partly
    /// deleted snapshots, live bases, and fork disk copies inside snapshots. Every such name
    /// carries the owning daemon's pid; another live daemon sharing
    /// the root (a test daemon beside the node's) is left alone.
    pub fn clean_stale(&self) -> Result<(), String> {
        let stale = |p: &Path| -> Result<(), String> {
            fs::remove_dir_all(p).map_err(|e| format!("remove {}: {e}", p.display()))?;
            log::info!("snapshot store: removed stale {}", p.display());
            Ok(())
        };
        for (name, path) in dir_entries(&self.root)? {
            if let Some(rest) = name.strip_prefix(STAGING_PREFIX) {
                if !pid_alive(rest) {
                    stale(&path)?;
                }
            } else if name == LIVE_SUBDIR {
                for (base, bpath) in dir_entries(&path)? {
                    if !pid_alive(&base) {
                        stale(&bpath)?;
                    }
                }
            } else if validate_id(&name).is_ok()
                && matches!(path.join(RECORD_FILE).try_exists(), Ok(false))
            {
                // `publish` renames a directory that has its record, so
                // one without it is a delete that did not finish.
                stale(&path)?;
            } else if !name.starts_with('.') {
                let disks = path.join(DISKS_SUBDIR);
                if disks.is_dir() {
                    for (n, fpath) in dir_entries(&disks)? {
                        if n.strip_prefix(FORK_DISK_PREFIX)
                            .is_some_and(|r| !pid_alive(r))
                        {
                            stale(&fpath)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Fork disk copies of live processes inside a snapshot. Deleting
    /// the snapshot would delete those VMs' disks with it.
    pub fn live_fork_disks(&self, snapshot_id: &str) -> Result<Vec<PathBuf>, String> {
        validate_id(snapshot_id)?;
        let disks = self.dir(snapshot_id).join(DISKS_SUBDIR);
        if !disks.is_dir() {
            return Ok(Vec::new());
        }
        Ok(dir_entries(&disks)?
            .into_iter()
            .filter(|(n, _)| n.strip_prefix(FORK_DISK_PREFIX).is_some_and(pid_alive))
            .map(|(_, p)| p)
            .collect())
    }

    /// Every published snapshot, oldest first. A directory without a
    /// readable record is an error naming it, never skipped.
    pub fn list(&self) -> Result<Vec<SnapshotRecord>, String> {
        let rd =
            fs::read_dir(&self.root).map_err(|e| format!("read {}: {e}", self.root.display()))?;
        let mut out = Vec::new();
        for ent in rd {
            let ent = ent.map_err(|e| format!("read {}: {e}", self.root.display()))?;
            let name = ent.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') {
                continue;
            }
            out.push(read_record(&ent.path())?);
        }
        out.sort_by(|a, b| {
            (a.created_at_unix, &a.snapshot_id).cmp(&(b.created_at_unix, &b.snapshot_id))
        });
        Ok(out)
    }

    /// One snapshot's record.
    pub fn get(&self, snapshot_id: &str) -> Result<SnapshotRecord, String> {
        validate_id(snapshot_id)?;
        let dir = self.dir(snapshot_id);
        if !dir.is_dir() {
            return Err(format!("no such snapshot: {snapshot_id}"));
        }
        read_record(&dir)
    }

    /// Mint an id and create its staging directory.
    pub fn stage(&self) -> Result<(String, PathBuf), String> {
        let id = format!("snap-{}", random_hex(8)?);
        let dir = self
            .root
            .join(format!("{STAGING_PREFIX}{}-{id}", std::process::id()));
        fs::create_dir(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        Ok((id, dir))
    }

    /// Write `record` into `staging` and rename the directory into
    /// place. The snapshot is visible only after this returns `Ok`.
    pub fn publish(&self, staging: &Path, record: &SnapshotRecord) -> Result<PathBuf, String> {
        let json = serde_json::to_vec_pretty(record)
            .map_err(|e| format!("serialize snapshot record: {e}"))?;
        let tmp = staging.join(format!("{RECORD_FILE}.tmp"));
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("create {}: {e}", tmp.display()))?;
        f.write_all(&json)
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        fs::rename(&tmp, staging.join(RECORD_FILE))
            .map_err(|e| format!("rename {}: {e}", tmp.display()))?;
        let dst = self.dir(&record.snapshot_id);
        fs::rename(staging, &dst)
            .map_err(|e| format!("publish {} -> {}: {e}", staging.display(), dst.display()))?;
        fs::File::open(&self.root)
            .and_then(|d| d.sync_all())
            .map_err(|e| format!("fsync {}: {e}", self.root.display()))?;
        Ok(dst)
    }

    /// Remove a published snapshot's directory. It is renamed to a staging
    /// name first, so a delete that stops part way is never listed and
    /// [`Self::clean_stale`] finishes it.
    pub fn remove(&self, snapshot_id: &str) -> Result<(), String> {
        validate_id(snapshot_id)?;
        let dir = self.dir(snapshot_id);
        let gone = self.root.join(format!(
            "{STAGING_PREFIX}{}-{snapshot_id}",
            std::process::id()
        ));
        fs::rename(&dir, &gone).map_err(|e| format!("remove {}: {e}", dir.display()))?;
        fs::remove_dir_all(&gone).map_err(|e| format!("remove {}: {e}", gone.display()))
    }

    /// The snapshot of `sandbox_id` named `name`, if one is published.
    pub fn by_name(&self, sandbox_id: &str, name: &str) -> Result<Option<SnapshotRecord>, String> {
        Ok(self
            .list()?
            .into_iter()
            .find(|r| r.sandbox_id == sandbox_id && r.name == name))
    }

    /// Refuse a new snapshot of `sandbox_id` named `name` that may take
    /// up to `projected` bytes: a duplicate name, or either budget
    /// exceeded. Usage is allocated bytes, shared extents counted in
    /// full — the most a delete could ever free.
    pub fn admit(&self, sandbox_id: &str, name: &str, projected: u64) -> Result<(), String> {
        if name.is_empty() {
            return Err("snapshot name must not be empty".into());
        }
        let records = self.list()?;
        if let Some(r) = records
            .iter()
            .find(|r| r.sandbox_id == sandbox_id && r.name == name)
        {
            return Err(format!(
                "sandbox {sandbox_id} already has a snapshot named {name:?} ({}); \
                 delete it first or pick another name",
                r.snapshot_id
            ));
        }
        let mut node_used = 0u64;
        let mut sandbox_used = 0u64;
        for r in &records {
            let used = allocated_bytes(&self.dir(&r.snapshot_id))?;
            node_used = node_used.saturating_add(used);
            if r.sandbox_id == sandbox_id {
                sandbox_used = sandbox_used.saturating_add(used);
            }
        }
        if sandbox_used.saturating_add(projected) > self.sandbox_budget {
            return Err(format!(
                "snapshot of {sandbox_id} refused: per-sandbox budget {} bytes ({SANDBOX_BUDGET_ENV}), \
                 {sandbox_used} used, this one may take {projected}; delete a snapshot first \
                 (nothing is evicted)",
                self.sandbox_budget
            ));
        }
        if node_used.saturating_add(projected) > self.node_budget {
            return Err(format!(
                "snapshot of {sandbox_id} refused: per-node budget {} bytes ({NODE_BUDGET_ENV}), \
                 {node_used} used, this one may take {projected}; delete a snapshot first \
                 (nothing is evicted)",
                self.node_budget
            ));
        }
        Ok(())
    }
}

/// `(per-sandbox, per-node)` budgets from [`SANDBOX_BUDGET_ENV`] /
/// [`NODE_BUDGET_ENV`]. A variable that is set but not a byte count is
/// an error, never the default.
pub fn budgets_from_env() -> Result<(u64, u64), String> {
    let budget = |var: &str, default: u64| -> Result<u64, String> {
        match std::env::var(var) {
            Ok(v) => v
                .trim()
                .parse::<u64>()
                .map_err(|e| format!("{var}={v:?} is not a byte count: {e}")),
            Err(std::env::VarError::NotPresent) => Ok(default),
            Err(e) => Err(format!("{var}: {e}")),
        }
    };
    Ok((
        budget(SANDBOX_BUDGET_ENV, DEFAULT_SANDBOX_BUDGET)?,
        budget(NODE_BUDGET_ENV, DEFAULT_NODE_BUDGET)?,
    ))
}

fn read_record(dir: &Path) -> Result<SnapshotRecord, String> {
    let path = dir.join(RECORD_FILE);
    let bytes = fs::read(&path).map_err(|e| {
        format!(
            "snapshot directory {} has no readable {RECORD_FILE}: {e}",
            dir.display()
        )
    })?;
    serde_json::from_slice(&bytes).map_err(|e| format!("parse {}: {e}", path.display()))
}

fn dir_entries(dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let mut out = Vec::new();
    for ent in fs::read_dir(dir).map_err(|e| format!("read {}: {e}", dir.display()))? {
        let ent = ent.map_err(|e| format!("read {}: {e}", dir.display()))?;
        out.push((ent.file_name().to_string_lossy().into_owned(), ent.path()));
    }
    Ok(out)
}

/// Whether the pid leading `name` (`{pid}-…`) is a live process. A
/// name without one is treated as live: never delete what we cannot
/// attribute.
fn pid_alive(name: &str) -> bool {
    match name.split('-').next().and_then(|p| p.parse::<u32>().ok()) {
        Some(pid) => Path::new(&format!("/proc/{pid}")).exists(),
        None => true,
    }
}

/// The snapshot whose keyframe `memory.bin` is, when it is one. A VM
/// whose fork-source base is a snapshot's keyframe maps that file.
#[must_use]
pub fn keyframe_snapshot_id(memory_bin: &Path) -> Option<String> {
    if memory_bin.file_name()? != "memory.bin" {
        return None;
    }
    let id = memory_bin.parent()?.file_name()?.to_str()?;
    validate_id(id).ok().map(|()| id.to_string())
}

/// A snapshot id is a single path component the daemon minted.
fn validate_id(id: &str) -> Result<(), String> {
    let ok = id
        .strip_prefix("snap-")
        .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()));
    if ok {
        Ok(())
    } else {
        Err(format!("malformed snapshot id {id:?}"))
    }
}

/// Allocated bytes (`st_blocks × 512`) of every file under `path`,
/// not counting live forks' disk copies.
pub fn allocated_bytes(path: &Path) -> Result<u64, String> {
    let md = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if !md.is_dir() {
        return Ok(md.blocks().saturating_mul(512));
    }
    let mut total = 0u64;
    for (name, p) in dir_entries(path)? {
        if !name.starts_with(FORK_DISK_PREFIX) {
            total = total.saturating_add(allocated_bytes(&p)?);
        }
    }
    Ok(total)
}

/// Directory of a pod's image slots in its shim's state directory, and
/// of the copies a snapshot keeps of them.
pub const IMAGE_SLOTS_SUBDIR: &str = "image-slots";

/// Whether `path` is an image slot. The shim deletes its slots with the
/// pod, so a snapshot needs its own copy. Images in the node's image
/// cache stay where they are.
#[must_use]
pub fn is_image_slot(path: &Path) -> bool {
    path.parent().and_then(Path::file_name) == Some(IMAGE_SLOTS_SUBDIR.as_ref())
}

/// Copy the image slot of device `index` into the snapshot directory
/// `dir`. World-readable: a jailed Firecracker reads the copy.
pub fn keep_image_slot(src: &Path, dir: &Path, index: usize) -> Result<PathBuf, String> {
    let slots = dir.join(IMAGE_SLOTS_SUBDIR);
    fs::create_dir_all(&slots).map_err(|e| format!("create {}: {e}", slots.display()))?;
    let dst = slots.join(format!("slot-{index}.img"));
    let _ = fs::remove_file(&dst);
    k7d_bundle::reflink_or_copy(src, &dst)?;
    fs::set_permissions(&dst, fs::Permissions::from_mode(0o644))
        .map_err(|e| format!("chmod {}: {e}", dst.display()))?;
    Ok(dst)
}

/// `FICLONE` `src` into a new file `dst`. Never a byte copy: a
/// snapshot that silently cost a full disk write would blow the budget
/// it was admitted under.
pub fn reflink_new(src: &Path, dst: &Path) -> Result<(), String> {
    let s = fs::File::open(src).map_err(|e| format!("open {}: {e}", src.display()))?;
    let d = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dst)
        .map_err(|e| format!("create {}: {e}", dst.display()))?;
    ficlone(&s, &d).map_err(|e| {
        let _ = fs::remove_file(dst);
        format!(
            "FICLONE {} -> {}: {e} (snapshots need the VM's disks and {ROOT_ENV} on one \
             reflink filesystem)",
            src.display(),
            dst.display()
        )
    })
}

/// `FICLONE` `src` over the existing file `dst`, which must be the same
/// size: rollback replaces a disk's contents in place so every open
/// path to it (the VM's, a data disk's handle) sees the old state.
pub fn reflink_over(src: &Path, dst: &Path) -> Result<(), String> {
    let s = fs::File::open(src).map_err(|e| format!("open {}: {e}", src.display()))?;
    let d = fs::OpenOptions::new()
        .write(true)
        .open(dst)
        .map_err(|e| format!("open {} for write: {e}", dst.display()))?;
    let (sl, dl) = (
        s.metadata()
            .map_err(|e| format!("stat {}: {e}", src.display()))?
            .len(),
        d.metadata()
            .map_err(|e| format!("stat {}: {e}", dst.display()))?
            .len(),
    );
    if sl != dl {
        return Err(format!(
            "disk {} is {dl} bytes but its snapshot clone {} is {sl}; refusing to roll back a resized disk",
            dst.display(),
            src.display()
        ));
    }
    ficlone(&s, &d).map_err(|e| format!("FICLONE {} over {}: {e}", src.display(), dst.display()))
}

fn ficlone(src: &fs::File, dst: &fs::File) -> std::io::Result<()> {
    // SAFETY: both fds are open for the duration of the call; FICLONE
    // takes the source fd as its integer argument.
    let rc = unsafe { libc::ioctl(dst.as_raw_fd(), libc::FICLONE, src.as_raw_fd()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// `n` random bytes from `getrandom(2)` as lowercase hex.
pub fn random_hex(n: usize) -> Result<String, String> {
    Ok(hex(&random_bytes(n)?))
}

/// Prefix of [`content_digest`]. rc1 and rc2 stored `sha256:` over the
/// logical bytes. This prefix is a different format, so a stored rc1
/// or rc2 digest does not compare equal to one computed now.
pub const CONTENT_DIGEST_PREFIX: &str = "sha256-v2:";

/// Block size of [`content_digest`]. An all-zero block is one marker
/// whether the filesystem stored a hole or written zeros.
const DIGEST_BLOCK: u64 = 1024 * 1024;

/// [`CONTENT_DIGEST_PREFIX`] plus 64 hex digits over every file under
/// `dir` except [`RECORD_FILE`], in relative-path order. The record is
/// excluded because it stores this digest.
///
/// Each file contributes its relative path, a NUL, and its logical
/// length as a little-endian `u64`, then one marker per
/// [`DIGEST_BLOCK`] (the last block is shorter). A block whose bytes
/// are all zero contributes a single `0` byte. Any other block
/// contributes `1` and its logical bytes. A hole and a run of written
/// zeros are the same bytes, so they hash the same. Extents are walked
/// so a sparse scratch disk is not read or hashed as a solid run of
/// zeros: that read made `sandbox_snapshot` outlive the caller's
/// deadline, the snapshot object stayed empty, and the retries filled
/// the per-sandbox budget.
pub fn content_digest(dir: &Path) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    let mut files = Vec::new();
    collect_files(dir, dir, &mut files)?;
    files.retain(|rel| rel != RECORD_FILE);
    files.sort();
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; DIGEST_BLOCK as usize];
    for rel in &files {
        hash_file(&mut hasher, rel, &dir.join(rel), &mut buf)?;
    }
    let summed = hasher.finalize();
    Ok(format!("{CONTENT_DIGEST_PREFIX}{}", hex(summed.as_slice())))
}

/// Hash one snapshot file's logical bytes. See [`content_digest`].
fn hash_file(
    hasher: &mut sha2::Sha256,
    rel: &str,
    path: &Path,
    buf: &mut [u8],
) -> Result<(), String> {
    use sha2::Digest;

    let file = fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let len = file
        .metadata()
        .map_err(|e| format!("stat {}: {e}", path.display()))?
        .len();
    hasher.update(rel.as_bytes());
    hasher.update([0u8]);
    hasher.update(len.to_le_bytes());
    let mut pos = 0u64;
    let fd = file.as_raw_fd();
    while pos < len {
        let end = (pos + DIGEST_BLOCK).min(len);
        hash_block(hasher, &file, fd, pos, end, buf, path)?;
        pos = end;
    }
    Ok(())
}

/// Hash `[start, end)` as one block. A hole and written zeros both
/// contribute the zero marker.
fn hash_block(
    hasher: &mut sha2::Sha256,
    file: &fs::File,
    fd: i32,
    start: u64,
    end: u64,
    buf: &mut [u8],
    path: &Path,
) -> Result<(), String> {
    use sha2::Digest;
    use std::os::unix::fs::FileExt;

    let span =
        usize::try_from(end - start).map_err(|e| format!("block at {start} does not fit: {e}"))?;
    if span > buf.len() {
        return Err(format!(
            "block of {span} bytes exceeds the {}-byte digest buffer",
            buf.len()
        ));
    }
    let Some(data) = seek_extent(fd, start, libc::SEEK_DATA, path)? else {
        hasher.update([0u8]);
        return Ok(());
    };
    if data >= end {
        hasher.update([0u8]);
        return Ok(());
    }
    buf[..span].fill(0);
    let mut pos = data;
    let mut nonzero = false;
    while pos < end {
        let hole = seek_extent(fd, pos, libc::SEEK_HOLE, path)?
            .unwrap_or(end)
            .min(end);
        if hole <= pos {
            return Err(format!("extent walk stuck at {pos} in {}", path.display()));
        }
        let mut at = pos;
        while at < hole {
            let idx = usize::try_from(at - start)
                .map_err(|e| format!("offset {at} does not fit: {e}"))?;
            let want = ((hole - at) as usize).min(span - idx);
            let n = file
                .read_at(&mut buf[idx..idx + want], at)
                .map_err(|e| format!("read {} at {at}: {e}", path.display()))?;
            if n == 0 {
                return Err(format!("short read of {} at {at}", path.display()));
            }
            if !nonzero && buf[idx..idx + n].iter().any(|b| *b != 0) {
                nonzero = true;
            }
            at += n as u64;
        }
        pos = hole;
        if pos >= end {
            break;
        }
        match seek_extent(fd, pos, libc::SEEK_DATA, path)? {
            Some(next) if next < end => pos = next,
            _ => break,
        }
    }
    if nonzero {
        hasher.update([1u8]);
        hasher.update(&buf[..span]);
    } else {
        hasher.update([0u8]);
    }
    Ok(())
}

/// `lseek` `SEEK_DATA` or `SEEK_HOLE`. `Ok(None)` is `ENXIO` (no such
/// extent at or after `off`).
fn seek_extent(fd: i32, off: u64, whence: i32, path: &Path) -> Result<Option<u64>, String> {
    let pos = i64::try_from(off).map_err(|e| format!("offset {off} does not fit lseek: {e}"))?;
    // SAFETY: `fd` is an open file this process owns. `lseek` does not
    // dereference a userspace pointer.
    let rc = unsafe { libc::lseek(fd, pos, whence) };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENXIO) {
            return Ok(None);
        }
        return Err(format!("lseek {}: {err}", path.display()));
    }
    Ok(Some(rc as u64))
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<(), String> {
    for (_name, path) in dir_entries(dir)? {
        if path.is_dir() {
            collect_files(root, &path, out)?;
        } else {
            let rel = path.strip_prefix(root).map_err(|e| {
                format!("path {} is outside {}: {e}", path.display(), root.display())
            })?;
            out.push(rel.to_string_lossy().replace('\\', "/"));
        }
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// A random (version 4) UUID.
pub fn random_uuid() -> Result<String, String> {
    let mut b = random_bytes(16)?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex(&b);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}

fn random_bytes(n: usize) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; n];
    let mut filled = 0;
    while filled < n {
        // SAFETY: the pointer and length describe the unfilled tail of
        // `buf`, which lives across the call.
        let rc = unsafe { libc::getrandom(buf[filled..].as_mut_ptr().cast(), n - filled, 0) };
        if rc < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("getrandom: {e}"));
        }
        filled += rc.unsigned_abs();
    }
    Ok(buf)
}

/// Current Unix time in seconds.
pub fn now_unix() -> Result<u64, String> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| format!("system clock before 1970: {e}"))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn tmp_root(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "k7d-snapstore-{tag}-{}-{}",
            std::process::id(),
            random_hex(4).unwrap()
        ));
        let _ = fs::remove_dir_all(&p);
        p
    }

    fn record(id: &str, sandbox: &str, name: &str) -> SnapshotRecord {
        SnapshotRecord {
            snapshot_id: id.into(),
            keyframe_uuid: random_uuid().unwrap(),
            content_digest: String::new(),
            sandbox_id: sandbox.into(),
            pod_uid: Some("uid-1".into()),
            pod_namespace: Some("labs".into()),
            vm_id: "vm-1".into(),
            name: name.into(),
            labels: BTreeMap::from([("k".to_string(), "v".to_string())]),
            backend: Backend::Native,
            created_at_unix: now_unix().unwrap(),
            bytes_mem: 1,
            bytes_disk: 2,
            incremental: false,
            memory_mb: 256,
            vcpus: 1,
            cpu_quota: None,
            cpu_period: None,
            disks: vec![SnapshotDisk {
                index: 0,
                live_path: "/x".into(),
                file: "disk-0".into(),
            }],
            net: Some(SnapshotNet {
                vm_index: 3,
                in_pod: true,
                egress: crate::netjail::EgressPolicy::default(),
            }),
        }
    }

    fn publish_with(store: &SnapshotStore, sandbox: &str, name: &str, payload: usize) -> String {
        let (id, staging) = store.stage().unwrap();
        fs::write(staging.join("memory.bin"), vec![7u8; payload]).unwrap();
        store
            .publish(&staging, &record(&id, sandbox, name))
            .unwrap();
        id
    }

    #[test]
    fn publish_get_list_survive_reopen() {
        let root = tmp_root("reopen");
        let store = SnapshotStore::open(root.clone(), u64::MAX, u64::MAX).unwrap();
        let id = publish_with(&store, "sb-a", "first", 10);
        let again = SnapshotStore::open(root.clone(), u64::MAX, u64::MAX).unwrap();
        let got = again.get(&id).unwrap();
        assert_eq!(got.snapshot_id, id);
        assert_eq!(got.name, "first");
        assert_eq!(got.pod_namespace.as_deref(), Some("labs"));
        assert_eq!(got.net.as_ref().unwrap().vm_index, 3);
        assert_eq!(again.list().unwrap().len(), 1);
        again.remove(&id).unwrap();
        assert!(again.get(&id).unwrap_err().contains("no such snapshot"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn duplicate_name_is_refused_per_sandbox() {
        let root = tmp_root("dup");
        let store = SnapshotStore::open(root.clone(), u64::MAX, u64::MAX).unwrap();
        publish_with(&store, "sb-a", "n", 1);
        let err = store.admit("sb-a", "n", 0).unwrap_err();
        assert!(err.contains("already has a snapshot named"), "{err}");
        store.admit("sb-b", "n", 0).unwrap();
        assert!(store.admit("sb-a", "", 0).unwrap_err().contains("empty"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn budgets_refuse_and_never_evict() {
        let root = tmp_root("budget");
        // Sandbox cap 4 MiB: sb-a's 512 KiB snapshot plus a 4 MiB one
        // exceeds it. Node cap 3 MiB: three 512 KiB snapshots leave no
        // room for a 2 MiB one, and 2 MiB still fits the sandbox cap,
        // so the refusal that fires is the node's.
        let store = SnapshotStore::open(root.clone(), 4 << 20, 3 << 20).unwrap();
        let first = publish_with(&store, "sb-a", "one", 512 << 10);
        let err = store.admit("sb-a", "two", 4 << 20).unwrap_err();
        assert!(err.contains("per-sandbox budget"), "{err}");
        assert!(err.contains(SANDBOX_BUDGET_ENV), "{err}");
        publish_with(&store, "sb-b", "one", 512 << 10);
        publish_with(&store, "sb-c", "one", 512 << 10);
        let err = store.admit("sb-d", "one", 2 << 20).unwrap_err();
        assert!(err.contains("per-node budget"), "{err}");
        assert!(err.contains(NODE_BUDGET_ENV), "{err}");
        assert!(store.get(&first).is_ok(), "refusal must not evict");
        assert_eq!(store.list().unwrap().len(), 3);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn half_written_snapshot_is_never_listed_and_is_cleaned() {
        let root = tmp_root("stage");
        let store = SnapshotStore::open(root.clone(), u64::MAX, u64::MAX).unwrap();
        let (_id, staging) = store.stage().unwrap();
        fs::write(staging.join("memory.bin"), b"x").unwrap();
        assert!(store.list().unwrap().is_empty());
        let dead = root.join(LIVE_SUBDIR).join(format!("{}-vm-1-00", u32::MAX));
        fs::create_dir_all(&dead).unwrap();
        store.clean_stale().unwrap();
        assert!(staging.exists(), "this process's staging dir is live");
        assert!(!dead.exists());
        fs::create_dir(root.join("snap-00")).unwrap();
        let err = store.list().unwrap_err();
        assert!(err.contains("no readable"), "{err}");
        fs::remove_dir_all(root).unwrap();
    }

    /// A delete that removed the record first must not block new snapshots.
    #[test]
    fn clean_stale_finishes_a_partial_delete() {
        let root = std::env::temp_dir().join(format!("k7d-partial-{}", random_hex(8).unwrap()));
        let store = SnapshotStore::open(root.clone(), u64::MAX, u64::MAX).unwrap();
        let partial = root.join("snap-00000000000000a1");
        fs::create_dir_all(&partial).unwrap();
        fs::write(partial.join("memory.bin"), b"ram").unwrap();
        assert!(store.admit("sb-a", "n", 0).is_err());
        store.clean_stale().unwrap();
        assert!(!partial.exists());
        store.admit("sb-a", "n", 0).unwrap();
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn clean_stale_keeps_what_live_daemons_own() {
        let root = tmp_root("owners");
        let store = SnapshotStore::open(root.clone(), u64::MAX, u64::MAX).unwrap();
        let (_id, staging) = store.stage().unwrap();
        let live = store.live_base_dir("vm-1").unwrap();
        let dead_staging = root.join(format!("{STAGING_PREFIX}{}-snap-01", u32::MAX));
        fs::create_dir(&dead_staging).unwrap();
        let id = publish_with(&store, "sb-a", "n", 4096);
        let disks = store.dir(&id).join(DISKS_SUBDIR);
        let mine = disks.join(format!("{FORK_DISK_PREFIX}{}-0", std::process::id()));
        let dead = disks.join(format!("{FORK_DISK_PREFIX}{}-0", u32::MAX));
        fs::create_dir_all(&mine).unwrap();
        fs::create_dir_all(&dead).unwrap();
        fs::write(mine.join("blk0"), vec![1u8; 1 << 20]).unwrap();
        let before = allocated_bytes(&store.dir(&id)).unwrap();
        assert!(before < 1 << 20, "fork disks must not count: {before}");
        store.clean_stale().unwrap();
        assert!(staging.exists() && live.exists() && mine.exists());
        assert!(!dead_staging.exists() && !dead.exists());
        assert_eq!(store.live_fork_disks(&id).unwrap(), vec![mine]);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn content_digest_covers_keyframe_files_not_the_record() {
        let root = tmp_root("digest");
        let store = SnapshotStore::open(root.clone(), u64::MAX, u64::MAX).unwrap();
        let (id, staging) = store.stage().unwrap();
        fs::write(staging.join("memory.bin"), b"ram").unwrap();
        fs::create_dir(staging.join(DISKS_SUBDIR)).unwrap();
        fs::write(staging.join(DISKS_SUBDIR).join("disk-0"), b"disk").unwrap();
        let digest = content_digest(&staging).unwrap();
        assert!(digest.starts_with(CONTENT_DIGEST_PREFIX), "{digest}");
        assert!(!digest.starts_with("sha256:"), "{digest}");
        assert_eq!(digest.len(), CONTENT_DIGEST_PREFIX.len() + 64, "{digest}");
        fs::write(staging.join(RECORD_FILE), b"ignored").unwrap();
        assert_eq!(content_digest(&staging).unwrap(), digest);
        fs::write(staging.join("memory.bin"), b"other").unwrap();
        assert_ne!(content_digest(&staging).unwrap(), digest);
        let _ = id;
        fs::remove_dir_all(root).unwrap();
    }

    /// A multi-gigabyte hole must not be read. Hashing those zeros is
    /// what pushed `sandbox_snapshot` past the caller's deadline.
    #[test]
    fn content_digest_skips_holes() {
        use std::io::{Seek, SeekFrom, Write};

        let root = tmp_root("digest-hole");
        let store = SnapshotStore::open(root.clone(), u64::MAX, u64::MAX).unwrap();
        let (_id, staging) = store.stage().unwrap();
        let path = staging.join("disk.bin");
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        f.set_len(2 << 30).unwrap();
        f.seek(SeekFrom::Start(100)).unwrap();
        f.write_all(&[0xab]).unwrap();
        drop(f);
        let started = std::time::Instant::now();
        let digest = content_digest(&staging).unwrap();
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "sparse digest took {:?}",
            started.elapsed()
        );
        assert!(digest.starts_with(CONTENT_DIGEST_PREFIX), "{digest}");
        let mut f = fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.seek(SeekFrom::Start(100)).unwrap();
        f.write_all(&[0xcd]).unwrap();
        assert_ne!(content_digest(&staging).unwrap(), digest);
        fs::remove_dir_all(root).unwrap();
    }

    /// A hole and the same number of written zero bytes are the same
    /// content, so they produce the same digest.
    #[test]
    fn content_digest_matches_a_hole_with_written_zeros() {
        use std::io::{Seek, SeekFrom, Write};
        use std::os::unix::fs::FileExt;
        use std::os::unix::io::AsRawFd;

        let root = tmp_root("digest-zeros");
        let store = SnapshotStore::open(root.clone(), u64::MAX, u64::MAX).unwrap();
        let (_id, staging) = store.stage().unwrap();
        let hole_dir = staging.join("hole");
        let zero_dir = staging.join("zero");
        fs::create_dir(&hole_dir).unwrap();
        fs::create_dir(&zero_dir).unwrap();
        let payload = vec![0x11u8; 64];

        let hole_path = hole_dir.join("disk.bin");
        let mut hole = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&hole_path)
            .unwrap();
        hole.set_len(DIGEST_BLOCK * 2).unwrap();
        hole.seek(SeekFrom::Start(DIGEST_BLOCK)).unwrap();
        hole.write_all(&payload).unwrap();
        let hole_data = seek_extent(hole.as_raw_fd(), 0, libc::SEEK_DATA, &hole_path)
            .unwrap()
            .expect("payload is stored");
        assert_eq!(hole_data, DIGEST_BLOCK, "the first block must be a hole");

        let zero_path = zero_dir.join("disk.bin");
        let mut zero = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&zero_path)
            .unwrap();
        zero.write_all(&vec![0u8; DIGEST_BLOCK as usize]).unwrap();
        zero.write_all(&payload).unwrap();
        zero.set_len(DIGEST_BLOCK * 2).unwrap();
        let zero_data = seek_extent(zero.as_raw_fd(), 0, libc::SEEK_DATA, &zero_path)
            .unwrap()
            .expect("written zeros are stored");
        assert_eq!(
            zero_data, 0,
            "written zeros must stay a data extent, not a hole"
        );
        let mut probe = [0xffu8; 1];
        zero.read_at(&mut probe, 0).unwrap();
        assert_eq!(probe, [0], "the stored extent must read as zero");

        let hole_digest = content_digest(&hole_dir).unwrap();
        let zero_digest = content_digest(&zero_dir).unwrap();
        assert_eq!(hole_digest, zero_digest);
        assert!(
            hole_digest.starts_with(CONTENT_DIGEST_PREFIX),
            "{hole_digest}"
        );
        zero.seek(SeekFrom::Start(0)).unwrap();
        zero.write_all(&[1u8]).unwrap();
        assert_ne!(content_digest(&zero_dir).unwrap(), zero_digest);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn keyframe_path_names_its_snapshot() {
        let p = Path::new("/r/snap-0abc/memory.bin");
        assert_eq!(keyframe_snapshot_id(p).as_deref(), Some("snap-0abc"));
        assert_eq!(
            keyframe_snapshot_id(Path::new("/r/.live/1-vm/memory.bin")),
            None
        );
        assert_eq!(
            keyframe_snapshot_id(Path::new("/r/snap-0abc/cpu.json")),
            None
        );
    }

    #[test]
    fn ids_are_validated_and_uuid_is_v4() {
        assert!(validate_id("snap-0af3").is_ok());
        for bad in ["", "snap-", "snap-../x", "../snap-00", "snap-zz"] {
            assert!(validate_id(bad).is_err(), "{bad}");
        }
        let u = random_uuid().unwrap();
        assert_eq!(u.len(), 36);
        assert_eq!(&u[14..15], "4");
    }

    #[test]
    fn budget_env_must_be_a_number() {
        std::env::set_var(SANDBOX_BUDGET_ENV, "lots");
        let err = budgets_from_env().unwrap_err();
        std::env::remove_var(SANDBOX_BUDGET_ENV);
        assert!(err.contains("not a byte count"), "{err}");
    }
}
