//! Copy a snapshot to another directory and restore it there.
//!
//! One path covers a VM and a cluster: a cluster is the VM directories
//! under the source. The CPU pair is refused before any payload byte is
//! read. A keyframe is `memory.bin` (holes are not payload). A
//! `delta.pack` is copied only when the destination already has the
//! keyframe generation that pack names, or this same copy is carrying
//! it. The pack is not expanded into a dense `memory.bin`. Chunks come
//! from `k7d-bundle`. A chunk whose digest the destination already has
//! is not written. Disk ranges come from [`disk_delta`].

#![warn(clippy::undocumented_unsafe_blocks)]
#![warn(clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]
#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_sign_loss)]
#![allow(clippy::missing_errors_doc)]
#![allow(clippy::missing_panics_doc)]

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use k7d_bundle::chunk::{plan_file, read_span};
use k7d_bundle::cpu::compare_cpu;
use k7d_bundle::{CpuProfile, DEFAULT_CHUNK_SIZE};
use k7d_proto::guest::Backend;
use k7d_proto::snapshot::{SnapshotDisk, SnapshotRecord};
use serde::{Deserialize, Serialize};

pub mod disk_delta;

use disk_delta::{apply_hole, changed_ranges, Range};

/// File written into a snapshot directory when the snapshot is taken.
///
/// `replicate_copy` and `replicate_restore` read the source stamp from
/// here. The daemon measures the target. Neither stamp is a request field.
pub const STAMP_FILE: &str = "host-stamp.json";

/// Staging directory for `replicate_copy`'s `dst` and `replicate_restore`'s
/// `dir`. Override with [`STAGING_ENV`] in tests.
pub const STAGING_ROOT: &str = "/var/lib/k7d/replicate-staging";

/// Env override for [`STAGING_ROOT`].
pub const STAGING_ENV: &str = "K7D_REPLICATE_STAGING";

/// One host's CPU profile and its KVM or Firecracker version string.
///
/// The version string is `kvm:<KVM_GET_API_VERSION>` or
/// `firecracker:<release>` (`v1.18.0` keeps the `v` from
/// `firecracker --version`). The two sides must be identical.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostStamp {
    /// Profile from `k7d-bundle`.
    pub cpu: CpuProfile,
    /// `kvm:…` or `firecracker:…`. Empty is refused.
    pub vmm: String,
}

/// `STAGING_ROOT`, or `K7D_REPLICATE_STAGING` when that is set.
#[must_use]
pub fn staging_root() -> PathBuf {
    std::env::var_os(STAGING_ENV).map_or_else(|| PathBuf::from(STAGING_ROOT), PathBuf::from)
}

/// Write `stamp` into `dir` as [`STAMP_FILE`].
pub fn write_stamp(dir: &Path, stamp: &HostStamp) -> Result<(), String> {
    let path = dir.join(STAMP_FILE);
    let mut json = serde_json::to_vec_pretty(stamp)
        .map_err(|e| format!("serialize {}: {e}", path.display()))?;
    json.push(b'\n');
    fs::write(&path, json).map_err(|e| format!("write {}: {e}", path.display()))
}

/// Read the stamp a snapshot took with it.
pub fn read_stamp(dir: &Path) -> Result<HostStamp, String> {
    let path = dir.join(STAMP_FILE);
    let bytes = fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("parse {}: {e}", path.display()))
}

/// The stamp shared by every VM under `root`.
///
/// A missing file is an error. Two members that disagree is an error.
pub fn read_tree_stamp(root: &Path) -> Result<HostStamp, String> {
    stamps_of(&members(root)?)
}

/// `path` must be absolute, contain no `..`, and stay inside `root`
/// after symlinks are resolved.
///
/// A symlink whose target leaves `root` is refused. `root` itself is
/// allowed. A final component that does not exist yet is allowed when
/// its existing parent stays inside `root`.
pub fn confine(path: &Path, root: &Path) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err(format!("{} is not an absolute path", path.display()));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("refusing .. in {}", path.display()));
    }
    let root = fs::canonicalize(root).map_err(|e| format!("root {}: {e}", root.display()))?;
    let mut existing = path.to_path_buf();
    let mut tail = Vec::new();
    loop {
        match fs::symlink_metadata(&existing) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let link = fs::read_link(&existing)
                    .map_err(|e| format!("readlink {}: {e}", existing.display()))?;
                if link.components().any(|c| matches!(c, Component::ParentDir)) {
                    return Err(format!(
                        "refusing symlink {} -> {} (..)",
                        existing.display(),
                        link.display()
                    ));
                }
                let target = if link.is_absolute() {
                    link
                } else {
                    existing.parent().unwrap_or(Path::new("/")).join(link)
                };
                let shown = target.display().to_string();
                let target = fs::canonicalize(&target).map_err(|e| {
                    format!("refusing symlink {} -> {shown}: {e}", existing.display())
                })?;
                if target != root && !target.starts_with(&root) {
                    return Err(format!(
                        "refusing symlink {} -> {} outside {}",
                        path.display(),
                        target.display(),
                        root.display()
                    ));
                }
                existing = target;
                break;
            }
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = existing.file_name().map(std::ffi::OsString::from) else {
                    return Err(format!("{} is outside {}", path.display(), root.display()));
                };
                tail.push(name);
                existing = existing.parent().unwrap_or(Path::new("/")).to_path_buf();
            }
            Err(e) => return Err(format!("stat {}: {e}", existing.display())),
        }
    }
    let mut resolved =
        fs::canonicalize(&existing).map_err(|e| format!("realpath {}: {e}", existing.display()))?;
    if resolved != root && !resolved.starts_with(&root) {
        return Err(format!("{} is outside {}", path.display(), root.display()));
    }
    for name in tail.iter().rev() {
        resolved.push(name);
    }
    if resolved != root && !resolved.starts_with(&root) {
        return Err(format!("{} is outside {}", path.display(), root.display()));
    }
    Ok(resolved)
}

/// What [`copy_tree`] wrote and what it left alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyStats {
    /// Bytes written.
    pub sent: u64,
    /// Bytes already present, or disk ranges that still share an extent.
    pub skipped: u64,
    /// Logical hole bytes that were not written.
    pub holes: u64,
    /// VM directories copied. One for a VM, one per member for a cluster.
    pub members: u64,
}

/// Refuse unless both sides are AMD, the same family, the same
/// `k7d-bundle` CPU profile, and the same KVM or Firecracker version.
///
/// Intel to AMD is refused here, and so is Intel to Intel: replication
/// is AMD to AMD only. This does not read a snapshot.
pub fn allow(source: &HostStamp, target: &HostStamp) -> Result<(), String> {
    if source.vmm.is_empty() || target.vmm.is_empty() {
        return Err(format!(
            "vmm version is empty (source {:?}, target {:?})",
            source.vmm, target.vmm
        ));
    }
    if source.cpu.vendor != "AuthenticAMD" || target.cpu.vendor != "AuthenticAMD" {
        return Err(format!(
            "replication is AMD to AMD only, never Intel to AMD\nsource vendor: {}\ntarget vendor: {}",
            source.cpu.vendor, target.cpu.vendor
        ));
    }
    if source.cpu.family != target.cpu.family {
        return Err(format!(
            "cpu family mismatch\nsource family: {}\ntarget family: {}",
            source.cpu.family, target.cpu.family
        ));
    }
    if source.vmm != target.vmm {
        return Err(format!(
            "kvm/firecracker version mismatch\nsource: {}\ntarget: {}",
            source.vmm, target.vmm
        ));
    }
    compare_cpu(&source.cpu, &target.cpu)
}

/// Copy `src` onto `dst`.
///
/// `src` is one VM snapshot (it contains `memory.bin`) or a cluster
/// directory of those. The source stamp is [`STAMP_FILE`] in each VM
/// directory. `local` is the daemon's own measurement. [`allow`] runs
/// before any payload byte is read. A chunk the destination already
/// has, by `k7d-bundle`'s uncompressed digest, is not read for writing.
/// Holes are not written.
pub fn copy_tree(src: &Path, dst: &Path, local: &HostStamp) -> Result<CopyStats, String> {
    let found = members(src)?;
    let source = stamps_of(&found)?;
    allow(&source, local)?;
    let (keyframes, deltas) = split_members(&found);
    // Refuse a bare delta before creating `dst` or reading payload
    // bytes. A keyframe in this same copy counts: it is written first.
    ensure_deltas(&deltas, &keyframes, dst)?;
    let mut stats = CopyStats {
        sent: 0,
        skipped: 0,
        holes: 0,
        members: u64::try_from(found.len()).unwrap_or(u64::MAX),
    };
    for member in &keyframes {
        let into = member_dest(dst, src, member)?;
        add_stats(&mut stats, copy_vm(member, &into)?);
        stamp_identity(member, &into)?;
    }
    for member in &deltas {
        let into = member_dest(dst, src, member)?;
        add_stats(&mut stats, copy_vm(member, &into)?);
    }
    Ok(stats)
}

/// Register each VM under `src` in the snapshot store at `store`.
///
/// Same CPU refusal as [`copy_tree`], then the same copy into a new
/// `snap-` directory per member. A later member that fails removes the
/// ids already published. Fork those ids with [`fork_each`].
pub fn restore(src: &Path, store: &Path, local: &HostStamp) -> Result<Vec<String>, String> {
    let found = members(src)?;
    let source = stamps_of(&found)?;
    allow(&source, local)?;
    let (keyframes, deltas) = split_members(&found);
    ensure_deltas(&deltas, &keyframes, store)?;
    fs::create_dir_all(store).map_err(|e| format!("create {}: {e}", store.display()))?;
    let mut ids = Vec::new();
    for member in found {
        match publish_member(store, &member) {
            Ok(id) => ids.push(id),
            Err(message) => return Err(rollback(store, &ids, message)),
        }
    }
    Ok(ids)
}

fn publish_member(store: &Path, member: &Path) -> Result<String, String> {
    let id = mint_snapshot_id()?;
    let into = store.join(&id);
    let written = (|| {
        copy_vm(member, &into)?;
        stamp_identity(member, &into)?;
        let record = load_record(member, &id)?;
        let json =
            serde_json::to_vec_pretty(&record).map_err(|e| format!("serialize {id}: {e}"))?;
        let path = into.join("snapshot.json");
        fs::write(&path, json).map_err(|e| format!("write {}: {e}", path.display()))?;
        Ok(id)
    })();
    if let Err(message) = &written {
        if into.exists() {
            fs::remove_dir_all(&into)
                .map_err(|e| format!("{message}; remove {}: {e}", into.display()))?;
        }
    }
    written
}

fn rollback(store: &Path, ids: &[String], message: String) -> String {
    let mut extra = Vec::new();
    for id in ids {
        let dir = store.join(id);
        if let Err(e) = fs::remove_dir_all(&dir) {
            extra.push(format!("remove {}: {e}", dir.display()));
        }
    }
    if extra.is_empty() {
        message
    } else {
        format!("{message}; {}", extra.join("; "))
    }
}

fn stamps_of(members: &[PathBuf]) -> Result<HostStamp, String> {
    let mut stamp = None;
    for member in members {
        let got = read_stamp(member)?;
        if let Some(prev) = &stamp {
            if prev != &got {
                return Err(format!(
                    "cluster members disagree on the host stamp\n{} vs\n{}",
                    serde_json::to_string(prev).unwrap_or_else(|e| e.to_string()),
                    serde_json::to_string(&got).unwrap_or_else(|e| e.to_string())
                ));
            }
        } else {
            stamp = Some(got);
        }
    }
    stamp.ok_or_else(|| "snapshot has no VM directory".to_string())
}

/// Call `fork` once per snapshot id, in order.
///
/// A cluster is this loop. An empty list is an error. The first failure
/// names the id and stops the loop.
pub fn fork_each<F>(ids: &[String], mut fork: F) -> Result<Vec<String>, String>
where
    F: FnMut(&str) -> Result<String, String>,
{
    if ids.is_empty() {
        return Err("replicate_fork needs at least one snapshot id".into());
    }
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        if id
            .strip_prefix("snap-")
            .is_none_or(|hex| hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(format!("replicate_fork: malformed snapshot id {id:?}"));
        }
        match fork(id) {
            Ok(vm_id) => out.push(vm_id),
            Err(message) => return Err(format!("replicate_fork {id}: {message}")),
        }
    }
    Ok(out)
}

/// The VM directories under `root`.
///
/// `root` itself when it holds `memory.bin` or `delta.pack`, otherwise
/// each child that does. A child with only `delta.pack` is a delta: it
/// is not a keyframe, and [`copy_tree`] refuses it until the target has
/// the keyframe generation the pack names.
pub fn members(root: &Path) -> Result<Vec<PathBuf>, String> {
    if !root.is_dir() {
        return Err(format!("{} is not a directory", root.display()));
    }
    if is_member(root) {
        return Ok(vec![root.to_path_buf()]);
    }
    let mut kids = Vec::new();
    for entry in fs::read_dir(root).map_err(|e| format!("read {}: {e}", root.display()))? {
        let entry = entry.map_err(|e| format!("read {}: {e}", root.display()))?;
        let path = entry.path();
        if path.is_dir() && is_member(&path) {
            kids.push(path);
        }
    }
    kids.sort();
    if kids.is_empty() {
        return Err(format!(
            "{} is not a VM snapshot and has no VM children",
            root.display()
        ));
    }
    Ok(kids)
}

fn is_member(path: &Path) -> bool {
    path.join("memory.bin").is_file() || path.join("delta.pack").is_file()
}

fn split_members(found: &[PathBuf]) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut keyframes = Vec::new();
    let mut deltas = Vec::new();
    for member in found {
        if member.join("memory.bin").is_file() {
            keyframes.push(member.clone());
        } else {
            deltas.push(member.clone());
        }
    }
    (keyframes, deltas)
}

/// Refuse every bare delta whose keyframe is neither already under
/// `dst` nor among `keyframes` (which the caller writes first).
fn ensure_deltas(deltas: &[PathBuf], keyframes: &[PathBuf], dst: &Path) -> Result<(), String> {
    for member in deltas {
        let pack = member.join("delta.pack");
        let identity = pack_base_identity(&pack)?;
        let on_target = keyframe_ready(dst, identity)?;
        let mut carried = false;
        for keyframe in keyframes {
            if provides(keyframe, identity)? {
                carried = true;
                break;
            }
        }
        if on_target || carried {
            continue;
        }
        return Err(format!(
            "target lacks the keyframe delta {} needs (generation {identity})",
            member.display()
        ));
    }
    Ok(())
}

fn provides(member: &Path, identity: u64) -> Result<bool, String> {
    let memory = member.join("memory.bin");
    if !memory.is_file() {
        return Ok(false);
    }
    memory_matches(&memory, identity)
}

/// `true` when `root` already holds a `memory.bin` for `identity`.
///
/// Identity 0 is the legacy pack: any keyframe satisfies it. A non-zero
/// identity matches `gen-<id>/memory.bin` or a sibling `keyframe.id`.
fn keyframe_ready(root: &Path, identity: u64) -> Result<bool, String> {
    if !root.is_dir() {
        return Ok(false);
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = fs::read_dir(&dir).map_err(|e| format!("read {}: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("read {}: {e}", dir.display()))?;
            let path = entry.path();
            let meta =
                fs::symlink_metadata(&path).map_err(|e| format!("stat {}: {e}", path.display()))?;
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
                continue;
            }
            if meta.is_file()
                && path.file_name().and_then(|name| name.to_str()) == Some("memory.bin")
                && memory_matches(&path, identity)?
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn memory_matches(memory: &Path, identity: u64) -> Result<bool, String> {
    Ok(match memory_identity(memory)? {
        Some(id) => identity == 0 || id == identity,
        None => identity == 0,
    })
}

/// Generation of this `memory.bin`: the `gen-<id>` directory name, or
/// a sibling `keyframe.id`. `None` is an untagged legacy keyframe.
fn memory_identity(memory: &Path) -> Result<Option<u64>, String> {
    let Some(parent) = memory.parent() else {
        return Ok(None);
    };
    if let Some(name) = parent.file_name().and_then(|s| s.to_str()) {
        if let Some(rest) = name.strip_prefix("gen-") {
            if let Ok(id) = rest.parse::<u64>() {
                if id != 0 {
                    return Ok(Some(id));
                }
            }
        }
    }
    let id_path = parent.join("keyframe.id");
    if !id_path.is_file() {
        return Ok(None);
    }
    let text =
        fs::read_to_string(&id_path).map_err(|e| format!("read {}: {e}", id_path.display()))?;
    let id: u64 = text
        .trim()
        .parse()
        .map_err(|_| format!("{} is not a keyframe generation", id_path.display()))?;
    if id == 0 {
        Ok(None)
    } else {
        Ok(Some(id))
    }
}

/// Remember a keyframe's generation when the destination directory is
/// not itself named `gen-<id>` (a `snap-` restore flattens the path).
fn stamp_identity(src: &Path, dst: &Path) -> Result<(), String> {
    let memory = src.join("memory.bin");
    if !memory.is_file() {
        return Ok(());
    }
    let Some(id) = memory_identity(&memory)? else {
        return Ok(());
    };
    let path = dst.join("keyframe.id");
    fs::write(&path, format!("{id}\n")).map_err(|e| format!("write {}: {e}", path.display()))
}

/// Base generation from a K7DL header. The pack is not applied here.
fn pack_base_identity(path: &Path) -> Result<u64, String> {
    let mut file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut header = [0u8; 28];
    file.read_exact(&mut header)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if header[0] != b'K' || header[1] != b'7' || header[2] != b'D' || header[3] != b'L' {
        return Err(format!("{} is not a K7DL delta", path.display()));
    }
    let version = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    if version != 1 {
        return Err(format!(
            "{} has K7DL version {version}, expected 1",
            path.display()
        ));
    }
    Ok(u64::from_le_bytes([
        header[20], header[21], header[22], header[23], header[24], header[25], header[26],
        header[27],
    ]))
}

fn member_dest(dst: &Path, src: &Path, member: &Path) -> Result<PathBuf, String> {
    if member == src {
        Ok(dst.to_path_buf())
    } else {
        let name = member
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("non-utf8 member {}", member.display()))?;
        Ok(dst.join(name))
    }
}

fn copy_vm(src: &Path, dst: &Path) -> Result<CopyStats, String> {
    fs::create_dir_all(dst).map_err(|e| format!("create {}: {e}", dst.display()))?;
    let mut stats = CopyStats {
        sent: 0,
        skipped: 0,
        holes: 0,
        members: 0,
    };
    for file in files_under(src)? {
        let rel = file
            .strip_prefix(src)
            .map_err(|e| format!("strip {}: {e}", file.display()))?;
        add_stats(&mut stats, copy_file(&file, &dst.join(rel))?);
    }
    Ok(stats)
}

fn files_under(root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = fs::read_dir(&dir).map_err(|e| format!("read {}: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("read {}: {e}", dir.display()))?;
            let path = entry.path();
            let meta =
                fs::symlink_metadata(&path).map_err(|e| format!("stat {}: {e}", path.display()))?;
            if meta.file_type().is_symlink() {
                return Err(format!("refusing symlink {}", path.display()));
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                out.push(path);
            } else {
                return Err(format!("refusing non-regular file {}", path.display()));
            }
        }
    }
    out.sort();
    Ok(out)
}

fn copy_file(src: &Path, dst: &Path) -> Result<CopyStats, String> {
    let src_len = fs::metadata(src)
        .map_err(|e| format!("stat {}: {e}", src.display()))?
        .len();
    let src_plan = plan_file(src, DEFAULT_CHUNK_SIZE)?;
    let dest_existed = dst.is_file();
    let dest_plan = if dest_existed {
        Some(plan_file(dst, DEFAULT_CHUNK_SIZE)?)
    } else {
        None
    };
    let disk_ranges = if dest_existed && is_disk(src) {
        let live = File::open(src).map_err(|e| format!("open {}: {e}", src.display()))?;
        let base = File::open(dst).map_err(|e| format!("open {}: {e}", dst.display()))?;
        Some(
            changed_ranges(&live, &base)
                .map_err(|e| format!("disk delta {}: {e}", src.display()))?,
        )
    } else {
        None
    };
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    if dest_existed && !is_disk(src) {
        let dest_len = fs::metadata(dst)
            .map_err(|e| format!("stat {}: {e}", dst.display()))?
            .len();
        if dest_len > src_len {
            return Err(format!(
                "{} is {} bytes and {} is {src_len}; refusing to leave a stale tail",
                dst.display(),
                dest_len,
                src.display()
            ));
        }
    }
    let mut out = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dst)
        .map_err(|e| format!("open {}: {e}", dst.display()))?;
    let dest_len = out
        .metadata()
        .map_err(|e| format!("stat {}: {e}", dst.display()))?
        .len();
    if dest_len < src_len {
        out.set_len(src_len)
            .map_err(|e| format!("set_len {}: {e}", dst.display()))?;
    }
    let mut stats = CopyStats {
        sent: 0,
        skipped: 0,
        holes: 0,
        members: 0,
    };
    for chunk in &src_plan.chunks {
        if chunk.hole {
            stats.holes = stats.holes.saturating_add(chunk.len);
            continue;
        }
        if let Some(ranges) = &disk_ranges {
            if !chunk_in_data(ranges, chunk.offset, chunk.len) {
                stats.skipped = stats.skipped.saturating_add(chunk.len);
                continue;
            }
        }
        if dest_plan.as_ref().is_some_and(|plan| {
            plan.chunks.iter().any(|other| {
                other.offset == chunk.offset
                    && other.len == chunk.len
                    && !other.hole
                    && other.uncompressed_sha256 == chunk.uncompressed_sha256
            })
        }) {
            stats.skipped = stats.skipped.saturating_add(chunk.len);
            continue;
        }
        let bytes = read_span(src, chunk.offset, chunk.len)?;
        out.seek(SeekFrom::Start(chunk.offset))
            .map_err(|e| format!("seek {}: {e}", dst.display()))?;
        out.write_all(&bytes)
            .map_err(|e| format!("write {}: {e}", dst.display()))?;
        stats.sent = stats.sent.saturating_add(chunk.len);
    }
    if let Some(ranges) = &disk_ranges {
        for range in ranges {
            if let Range::Hole { offset, len } = *range {
                apply_hole(&out, offset, len)
                    .map_err(|e| format!("hole {}: {e}", dst.display()))?;
            }
        }
    }
    out.sync_all()
        .map_err(|e| format!("fsync {}: {e}", dst.display()))?;
    Ok(stats)
}

fn is_disk(path: &Path) -> bool {
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    name.starts_with("disk-")
        || path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            == Some("disks")
}

fn chunk_in_data(ranges: &[Range], offset: u64, len: u64) -> bool {
    let end = offset.saturating_add(len);
    ranges.iter().any(|range| match *range {
        Range::Data { offset: at, len: n } => offset < at.saturating_add(n) && end > at,
        Range::Hole { .. } => false,
    })
}

fn add_stats(into: &mut CopyStats, more: CopyStats) {
    into.sent = into.sent.saturating_add(more.sent);
    into.skipped = into.skipped.saturating_add(more.skipped);
    into.holes = into.holes.saturating_add(more.holes);
}

fn mint_snapshot_id() -> Result<String, String> {
    let mut buf = [0u8; 8];
    let mut random = File::open("/dev/urandom").map_err(|e| format!("open /dev/urandom: {e}"))?;
    std::io::Read::read_exact(&mut random, &mut buf)
        .map_err(|e| format!("read /dev/urandom: {e}"))?;
    Ok(format!("snap-{}", k7d_bundle::cpu::hex_bytes(&buf)))
}

fn load_record(member: &Path, id: &str) -> Result<SnapshotRecord, String> {
    let record_path = member.join("snapshot.json");
    if record_path.is_file() {
        let bytes =
            fs::read(&record_path).map_err(|e| format!("read {}: {e}", record_path.display()))?;
        let mut record: SnapshotRecord = serde_json::from_slice(&bytes)
            .map_err(|e| format!("parse {}: {e}", record_path.display()))?;
        record.snapshot_id = id.to_string();
        return Ok(record);
    }
    let fc_path = member.join("fc.json");
    if !fc_path.is_file() {
        return Err(format!(
            "{} has neither snapshot.json nor fc.json",
            member.display()
        ));
    }
    let bytes = fs::read(&fc_path).map_err(|e| format!("read {}: {e}", fc_path.display()))?;
    let fc: FcMeta =
        serde_json::from_slice(&bytes).map_err(|e| format!("parse {}: {e}", fc_path.display()))?;
    if fc.vcpus == 0 {
        return Err(format!("{} has vcpus 0", fc_path.display()));
    }
    let mem = member.join("memory.bin");
    let len = fs::metadata(&mem)
        .map_err(|e| format!("stat {}: {e}", mem.display()))?
        .len();
    let mb = len / (1024 * 1024);
    if len % (1024 * 1024) != 0 || mb != fc.memory_mb {
        return Err(format!(
            "{} is {len} bytes and {} says memory_mb {}",
            mem.display(),
            fc_path.display(),
            fc.memory_mb
        ));
    }
    let digest = format!("sha256:{}", plan_file(&mem, DEFAULT_CHUNK_SIZE)?.sha256);
    let created = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("clock: {e}"))?
        .as_secs();
    Ok(SnapshotRecord {
        snapshot_id: id.to_string(),
        keyframe_uuid: mint_snapshot_id()?.trim_start_matches("snap-").to_string(),
        content_digest: digest,
        sandbox_id: id.to_string(),
        pod_uid: None,
        pod_namespace: None,
        vm_id: id.to_string(),
        name: "replicated".to_string(),
        labels: std::collections::BTreeMap::new(),
        backend: Backend::Firecracker,
        created_at_unix: created,
        bytes_mem: allocated(&mem)?,
        bytes_disk: disk_bytes(member)?,
        incremental: false,
        memory_mb: mb,
        vcpus: fc.vcpus,
        cpu_quota: None,
        cpu_period: None,
        disks: Vec::<SnapshotDisk>::new(),
        net: None,
    })
}

#[derive(Deserialize)]
struct FcMeta {
    memory_mb: u64,
    vcpus: u32,
}

fn allocated(path: &Path) -> Result<u64, String> {
    let meta = fs::metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    Ok(meta.blocks().saturating_mul(512))
}

fn disk_bytes(member: &Path) -> Result<u64, String> {
    let mut total = 0u64;
    for file in files_under(member)? {
        if is_disk(&file) {
            total = total.saturating_add(allocated(&file)?);
        }
    }
    Ok(total)
}

#[cfg(test)]
pub(crate) fn test_dir() -> PathBuf {
    let mut buf = [0u8; 8];
    std::io::Read::read_exact(&mut File::open("/dev/urandom").unwrap(), &mut buf).unwrap();
    let path =
        std::env::temp_dir().join(format!("k7-replicate-{}", k7d_bundle::cpu::hex_bytes(&buf)));
    fs::create_dir(&path).unwrap();
    path
}

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::io::{Seek, SeekFrom, Write};
    use std::os::unix::fs::MetadataExt;

    use super::*;
    use k7d_bundle::Virt;

    fn amd(family: u32, hash: &str) -> HostStamp {
        HostStamp {
            cpu: CpuProfile {
                vendor: "AuthenticAMD".into(),
                family,
                model: 1,
                stepping: 2,
                cpuid_hash: hash.into(),
                kvm_capabilities: vec![1],
                virt: Virt::Metal,
            },
            vmm: "kvm:12".into(),
        }
    }

    fn pair() -> (HostStamp, HostStamp) {
        (amd(25, "aa"), amd(25, "aa"))
    }

    fn memory(dir: &Path, len: u64, byte: u8) {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join("memory.bin"))
            .unwrap();
        file.set_len(len).unwrap();
        file.write_all(&[byte]).unwrap();
        let (source, _) = pair();
        write_stamp(dir, &source).unwrap();
    }

    #[test]
    fn replicate_copy_refuses_intel_to_amd_before_writing() {
        let dir = test_dir();
        let src = dir.join("src");
        let dst = dir.join("dst");
        fs::create_dir(&src).unwrap();
        memory(&src, 4096, 7);
        let mut source = amd(25, "aa");
        source.cpu.vendor = "GenuineIntel".into();
        write_stamp(&src, &source).unwrap();
        let err = copy_tree(&src, &dst, &amd(25, "aa")).unwrap_err();
        assert!(err.contains("GenuineIntel"), "{err}");
        assert!(err.contains("AuthenticAMD"), "{err}");
        assert!(err.contains("never Intel to AMD"), "{err}");
        assert!(!dst.exists(), "copy started after a CPU refusal");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replicate_copy_refuses_intel_to_intel() {
        let mut source = amd(6, "aa");
        source.cpu.vendor = "GenuineIntel".into();
        let mut target = source.clone();
        target.cpu.vendor = "GenuineIntel".into();
        let err = allow(&source, &target).unwrap_err();
        assert!(err.contains("GenuineIntel"), "{err}");
        assert!(err.contains("AMD to AMD only"), "{err}");
    }

    #[test]
    fn replicate_copy_refuses_a_different_family() {
        let err = allow(&amd(25, "aa"), &amd(26, "aa")).unwrap_err();
        assert!(err.contains("family"), "{err}");
        assert!(err.contains("25"), "{err}");
        assert!(err.contains("26"), "{err}");
    }

    #[test]
    fn replicate_copy_refuses_a_different_vmm_version() {
        let (source, mut target) = pair();
        target.vmm = "firecracker:v1.18.0".into();
        let err = allow(&source, &target).unwrap_err();
        assert!(err.contains("kvm:12"), "{err}");
        assert!(err.contains("firecracker:v1.18.0"), "{err}");
    }

    #[test]
    fn replicate_copy_refuses_a_different_cpuid_hash() {
        let err = allow(&amd(25, "aa"), &amd(25, "bb")).unwrap_err();
        assert!(err.contains("aa"), "{err}");
        assert!(err.contains("bb"), "{err}");
    }

    #[test]
    fn replicate_copy_skips_chunks_the_target_has() {
        let dir = test_dir();
        let src = dir.join("src");
        let dst = dir.join("dst");
        fs::create_dir(&src).unwrap();
        let chunk = DEFAULT_CHUNK_SIZE;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(src.join("memory.bin"))
            .unwrap();
        file.write_all(&vec![0x11; chunk as usize]).unwrap();
        file.write_all(&[0x22]).unwrap();
        let (source, target) = pair();
        write_stamp(&src, &source).unwrap();
        let stamp_len = fs::metadata(src.join(STAMP_FILE)).unwrap().len();
        let first = copy_tree(&src, &dst, &target).unwrap();
        assert_eq!(first.sent, chunk + 1 + stamp_len, "{first:?}");
        file.seek(SeekFrom::Start(0)).unwrap();
        file.write_all(&[0x33]).unwrap();
        file.sync_all().unwrap();
        let second = copy_tree(&src, &dst, &target).unwrap();
        assert_eq!(second.sent, chunk, "resent the unchanged tail: {second:?}");
        assert_eq!(second.skipped, 1 + stamp_len, "{second:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replicate_copy_leaves_holes_unallocated() {
        let dir = test_dir();
        let src = dir.join("src");
        let dst = dir.join("dst");
        fs::create_dir(&src).unwrap();
        memory(&src, DEFAULT_CHUNK_SIZE * 2, 9);
        let (_, target) = pair();
        let stats = copy_tree(&src, &dst, &target).unwrap();
        assert!(stats.holes >= DEFAULT_CHUNK_SIZE, "{stats:?}");
        let got = fs::metadata(dst.join("memory.bin")).unwrap();
        assert_eq!(got.len(), DEFAULT_CHUNK_SIZE * 2);
        let allocated = got.blocks().saturating_mul(512);
        assert!(
            allocated < DEFAULT_CHUNK_SIZE * 2,
            "hole was allocated: {allocated} logical {}",
            got.len()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replicate_copy_skips_a_disk_the_target_already_has() {
        let dir = test_dir();
        let src = dir.join("src");
        fs::create_dir(&src).unwrap();
        memory(&src, 4096, 1);
        fs::write(src.join("disk-0"), vec![0xab; 8192]).unwrap();
        let dst = dir.join("dst");
        let (_, target) = pair();
        let first = copy_tree(&src, &dst, &target).unwrap();
        assert!(first.sent >= 8192, "{first:?}");
        let second = copy_tree(&src, &dst, &target).unwrap();
        assert_eq!(second.sent, 0, "resent a disk the target has: {second:?}");
        assert!(second.skipped >= 8192, "{second:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replicate_copy_loops_a_cluster() {
        let dir = test_dir();
        let src = dir.join("src");
        fs::create_dir_all(src.join("a")).unwrap();
        fs::create_dir_all(src.join("b")).unwrap();
        memory(&src.join("a"), 4096, 1);
        memory(&src.join("b"), 4096, 2);
        let dst = dir.join("dst");
        let (_, target) = pair();
        let stats = copy_tree(&src, &dst, &target).unwrap();
        assert_eq!(stats.members, 2);
        assert!(dst.join("a/memory.bin").is_file());
        assert!(dst.join("b/memory.bin").is_file());
        assert_eq!(fs::read(dst.join("b/memory.bin")).unwrap()[..1], [2]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replicate_restore_publishes_one_id_per_member() {
        let dir = test_dir();
        let src = dir.join("src");
        fs::create_dir_all(src.join("vm")).unwrap();
        let vm = src.join("vm");
        memory(&vm, 1024 * 1024, 4);
        fs::write(
            vm.join("fc.json"),
            r#"{"memory_mb":1,"vcpus":2,"other":true}"#,
        )
        .unwrap();
        fs::write(vm.join("vmstate"), b"state").unwrap();
        let store = dir.join("store");
        let (_, target) = pair();
        let ids = restore(&src, &store, &target).unwrap();
        assert_eq!(ids.len(), 1);
        assert!(ids[0].starts_with("snap-"));
        let published = store.join(&ids[0]);
        assert!(published.join("memory.bin").is_file());
        assert!(published.join("vmstate").is_file());
        let record: SnapshotRecord =
            serde_json::from_slice(&fs::read(published.join("snapshot.json")).unwrap()).unwrap();
        assert_eq!(record.snapshot_id, ids[0]);
        assert_eq!(record.backend, Backend::Firecracker);
        assert_eq!(record.vcpus, 2);
        assert_eq!(record.memory_mb, 1);
        assert!(record.content_digest.starts_with("sha256:"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replicate_fork_loops_snapshot_ids_and_stops_on_the_first_error() {
        let ids = vec![
            "snap-aa".to_string(),
            "snap-bb".to_string(),
            "snap-cc".to_string(),
        ];
        let mut seen = Vec::new();
        let err = fork_each(&ids, |id| {
            seen.push(id.to_string());
            if id == "snap-bb" {
                Err("disk missing".into())
            } else {
                Ok(format!("vm-{id}"))
            }
        })
        .unwrap_err();
        assert_eq!(seen, vec!["snap-aa".to_string(), "snap-bb".to_string()]);
        assert!(err.contains("snap-bb"), "{err}");
        assert!(err.contains("disk missing"), "{err}");
        let ok = fork_each(&["snap-aa".into(), "snap-bb".into()], |id| {
            Ok(format!("vm-{id}"))
        })
        .unwrap();
        assert_eq!(ok, vec!["vm-snap-aa".to_string(), "vm-snap-bb".to_string()]);
        assert!(fork_each(&[], |_| Ok("x".into()))
            .unwrap_err()
            .contains("at least one"));
        assert!(fork_each(&["not-a-snap".into()], |_| Ok("x".into()))
            .unwrap_err()
            .contains("malformed"));
    }

    fn write_pack(dir: &Path, identity: u64, page: u8) {
        let mut header = [0u8; 28];
        header[0..4].copy_from_slice(b"K7DL");
        header[4..8].copy_from_slice(&1u32.to_le_bytes());
        header[8..12].copy_from_slice(&1u32.to_le_bytes());
        header[12..20].copy_from_slice(&4096u64.to_le_bytes());
        header[20..28].copy_from_slice(&identity.to_le_bytes());
        let mut body = header.to_vec();
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&[page; 4096]);
        fs::write(dir.join("delta.pack"), body).unwrap();
        let (source, _) = pair();
        write_stamp(dir, &source).unwrap();
    }

    #[test]
    fn replicate_copy_keyframe_and_delta_stays_sparse_and_byte_identical() {
        let dir = test_dir();
        let src = dir.join("src");
        fs::create_dir_all(src.join("gen-7")).unwrap();
        fs::create_dir_all(src.join("child")).unwrap();
        memory(&src.join("gen-7"), DEFAULT_CHUNK_SIZE * 2, 9);
        write_pack(&src.join("child"), 7, 0x44);
        let dst = dir.join("dst");
        let (_, target) = pair();
        let stats = copy_tree(&src, &dst, &target).unwrap();
        assert_eq!(stats.members, 2);
        assert!(stats.holes >= DEFAULT_CHUNK_SIZE, "{stats:?}");
        assert!(
            stats.sent < DEFAULT_CHUNK_SIZE * 2,
            "dense dump of the keyframe: {stats:?}"
        );
        let src_mem = fs::read(src.join("gen-7/memory.bin")).unwrap();
        let dst_mem = fs::read(dst.join("gen-7/memory.bin")).unwrap();
        assert_eq!(src_mem, dst_mem);
        assert_eq!(
            fs::read(src.join("child/delta.pack")).unwrap(),
            fs::read(dst.join("child/delta.pack")).unwrap()
        );
        let got = fs::metadata(dst.join("gen-7/memory.bin")).unwrap();
        assert_eq!(got.len(), DEFAULT_CHUNK_SIZE * 2);
        let allocated = got.blocks().saturating_mul(512);
        assert!(
            allocated < DEFAULT_CHUNK_SIZE * 2,
            "keyframe was allocated dense: {allocated}"
        );
        let again = copy_tree(&src, &dst, &target).unwrap();
        assert_eq!(again.sent, 0, "resent a keyframe the target has: {again:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replicate_copy_refuses_a_delta_when_the_target_lacks_its_keyframe() {
        let dir = test_dir();
        let src = dir.join("src");
        fs::create_dir_all(&src).unwrap();
        write_pack(&src, 7, 0x11);
        let dst = dir.join("dst");
        let (_, target) = pair();
        let err = copy_tree(&src, &dst, &target).unwrap_err();
        assert!(err.contains("lacks the keyframe"), "{err}");
        assert!(err.contains("generation 7"), "{err}");
        assert!(
            !dst.join("delta.pack").exists(),
            "delta was written without its keyframe"
        );
        fs::create_dir_all(dst.join("gen-8")).unwrap();
        memory(&dst.join("gen-8"), 4096, 1);
        let err = copy_tree(&src, &dst, &target).unwrap_err();
        assert!(err.contains("generation 7"), "{err}");
        assert!(!dst.join("delta.pack").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replicate_copy_sends_only_the_delta_when_the_target_has_the_keyframe() {
        let dir = test_dir();
        let key = dir.join("key");
        fs::create_dir_all(key.join("gen-7")).unwrap();
        memory(&key.join("gen-7"), DEFAULT_CHUNK_SIZE * 2, 3);
        let dst = dir.join("dst");
        let (_, target) = pair();
        copy_tree(&key, &dst, &target).unwrap();
        let delta = dir.join("delta");
        fs::create_dir_all(&delta).unwrap();
        write_pack(&delta, 7, 0x55);
        let stats = copy_tree(&delta, &dst, &target).unwrap();
        let pack_len = fs::metadata(delta.join("delta.pack")).unwrap().len();
        let stamp_len = fs::metadata(delta.join(STAMP_FILE)).unwrap().len();
        assert_eq!(
            stats.sent,
            pack_len + stamp_len,
            "sent more than the pack and its stamp: {stats:?}"
        );
        assert!(stats.sent < DEFAULT_CHUNK_SIZE, "{stats:?}");
        assert_eq!(
            fs::read(dst.join("delta.pack")).unwrap(),
            fs::read(delta.join("delta.pack")).unwrap()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replicate_restore_and_fork_a_keyframe_plus_delta() {
        let dir = test_dir();
        let src = dir.join("src");
        fs::create_dir_all(src.join("gen-7")).unwrap();
        let vm = src.join("gen-7");
        memory(&vm, 1024 * 1024, 4);
        write_pack(&vm, 7, 0x21);
        fs::write(
            vm.join("fc.json"),
            r#"{"memory_mb":1,"vcpus":2,"other":true}"#,
        )
        .unwrap();
        fs::write(vm.join("vmstate"), b"state").unwrap();
        let store = dir.join("store");
        let (_, target) = pair();
        let ids = restore(&src, &store, &target).unwrap();
        assert_eq!(ids.len(), 1);
        let published = store.join(&ids[0]);
        assert_eq!(
            fs::read(published.join("memory.bin")).unwrap(),
            fs::read(vm.join("memory.bin")).unwrap()
        );
        assert_eq!(
            fs::read(published.join("delta.pack")).unwrap(),
            fs::read(vm.join("delta.pack")).unwrap()
        );
        assert_eq!(
            fs::read_to_string(published.join("keyframe.id"))
                .unwrap()
                .trim(),
            "7"
        );
        let forked = fork_each(&ids, |id| Ok(format!("vm-{id}"))).unwrap();
        assert_eq!(forked, vec![format!("vm-{}", ids[0])]);
        let bare = dir.join("bare");
        fs::create_dir_all(&bare).unwrap();
        write_pack(&bare, 9, 0x01);
        let err = restore(&bare, &store, &target).unwrap_err();
        assert!(err.contains("lacks the keyframe"), "{err}");
        assert!(err.contains("generation 9"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replicate_copy_refuses_a_snapshot_with_no_stamp() {
        let dir = test_dir();
        let src = dir.join("src");
        fs::create_dir(&src).unwrap();
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(src.join("memory.bin"))
            .unwrap()
            .set_len(4096)
            .unwrap();
        let (_, target) = pair();
        let err = copy_tree(&src, &dir.join("dst"), &target).unwrap_err();
        assert!(err.contains(STAMP_FILE), "{err}");
        assert!(!dir.join("dst").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replicate_copy_allows_hosts_that_differ_only_by_apic_id() {
        use k7d_bundle::cpu::{cpuid_hash, prepare_profile_leaves, CpuidLeaf};
        let mut here = vec![
            CpuidLeaf {
                function: 1,
                index: 0,
                flags: 0,
                eax: 0,
                ebx: 0x050c_0800,
                ecx: 0x76f8_3203,
                edx: 0,
            },
            CpuidLeaf {
                function: 0xB,
                index: 0,
                flags: 1,
                eax: 0,
                ebx: 0,
                ecx: 0,
                edx: 5,
            },
        ];
        let mut there = here.clone();
        there[0].ebx = 0x030c_0800;
        there[1].edx = 3;
        prepare_profile_leaves(&mut here);
        prepare_profile_leaves(&mut there);
        let source_hash = cpuid_hash(&here, 0);
        let target_hash = cpuid_hash(&there, 0);
        assert_eq!(source_hash, target_hash);
        let dir = test_dir();
        let src = dir.join("src");
        fs::create_dir(&src).unwrap();
        memory(&src, 4096, 1);
        let source = amd(25, &source_hash);
        write_stamp(&src, &source).unwrap();
        let stats = copy_tree(&src, &dir.join("dst"), &amd(25, &target_hash)).unwrap();
        assert_eq!(stats.members, 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replicate_restore_removes_published_members_when_a_later_one_fails() {
        let dir = test_dir();
        let src = dir.join("src");
        fs::create_dir_all(src.join("a")).unwrap();
        fs::create_dir_all(src.join("b")).unwrap();
        let a = src.join("a");
        memory(&a, 1024 * 1024, 4);
        fs::write(a.join("fc.json"), r#"{"memory_mb":1,"vcpus":1}"#).unwrap();
        memory(&src.join("b"), 4096, 1);
        let store = dir.join("store");
        let (_, target) = pair();
        let err = restore(&src, &store, &target).unwrap_err();
        assert!(err.contains("neither snapshot.json nor fc.json"), "{err}");
        let left: Vec<_> = fs::read_dir(&store)
            .unwrap()
            .map(|ent| ent.unwrap().file_name())
            .collect();
        assert!(left.is_empty(), "published member left behind: {left:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn confine_refuses_dotdot_symlinks_and_paths_outside_the_root() {
        let dir = test_dir();
        let root = dir.join("root");
        let outside = dir.join("outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let dotted = PathBuf::from(format!("{}/a/../../outside", root.display()));
        let err = confine(&dotted, &root).unwrap_err();
        assert!(err.contains(".."), "{err}");
        let err = confine(&outside, &root).unwrap_err();
        assert!(err.contains("outside"), "{err}");
        let err = confine(Path::new("snap"), &root).unwrap_err();
        assert!(err.contains("absolute"), "{err}");
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        let err = confine(&root.join("link"), &root).unwrap_err();
        assert!(err.contains("outside"), "{err}");
        let inside = root.join("snap");
        let allowed = confine(&inside, &root).unwrap();
        assert!(allowed.starts_with(fs::canonicalize(&root).unwrap()));
        std::os::unix::fs::symlink(&inside, root.join("inside-link")).unwrap();
        fs::create_dir(&inside).unwrap();
        let via = confine(&root.join("inside-link"), &root).unwrap();
        assert_eq!(via, fs::canonicalize(&inside).unwrap());
        let _ = fs::remove_dir_all(&dir);
    }
}
