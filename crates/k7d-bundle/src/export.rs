//! Flatten a Part A snapshot into an export directory, and check one
//! on the way back in.
//!
//! The export directory is the hold: it appears only after `manifest.json`
//! is in place. `delta.pack` is never copied. A snapshot with no
//! `memory.bin` is refused rather than reconstructed from a delta.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use k7d_proto::bundle::{
    check_chunk_size, BundleFile, BundleFileKind, BundleManifest, CpuProfile, SCHEMA_VERSION,
};
use k7d_proto::snapshot::SnapshotRecord;
use serde::Deserialize;

use crate::chunk::{self, check_span};
use crate::cpu::compare_cpu;

const MANIFEST_FILE: &str = "manifest.json";
const DELTA_PACK: &str = "delta.pack";

/// A host file the snapshot points at (kernel, initrd, erofs image).
pub struct HostFile {
    /// Which digest rule applies.
    pub kind: BundleFileKind,
    /// File to read.
    pub src: PathBuf,
    /// Sha256 of a base image's or the Docker payload's bytes, its
    /// name in the image cache. Empty for the kernel and the initrd.
    pub cache_key: Option<String>,
}

/// What [`write_export`] needs. The snapshot id is `record.snapshot_id`.
pub struct ExportRequest<'a> {
    /// Published Part A snapshot directory.
    pub snapshot_dir: &'a Path,
    /// That directory's record. Its id is the export's id.
    pub record: &'a SnapshotRecord,
    /// Final export directory (`…/exports/{snapshot_id}`).
    pub export_dir: &'a Path,
    /// Host profile to record.
    pub profile: &'a CpuProfile,
    /// Kernel, initrd, and erofs images, already classified.
    pub host_files: &'a [HostFile],
    /// Image cache. The export's `vm_state.json` and `fc.json` name
    /// every read-only image by the sha256 of its bytes in this
    /// directory. A shim slot's `/tmp` path exists only on the
    /// exporting node, and a `walk-…` or `sha256-…` cache name can
    /// hold other bytes on another node.
    pub images_dir: &'a Path,
    /// Chunk size, 4 MiB to 16 MiB.
    pub chunk_size: u64,
}

/// Kernel, initrd, and read-only images named by the snapshot's
/// `vm_state.json` or `fc.json`.
///
/// The daemon passes this list to [`write_export`]. A directory with
/// neither file, or with both, is an error.
pub fn snapshot_host_files(
    snapshot_dir: &Path,
    images_dir: &Path,
) -> Result<Vec<HostFile>, String> {
    let vm_state = snapshot_dir.join("vm_state.json");
    let fc = snapshot_dir.join("fc.json");
    if vm_state.is_file() && fc.is_file() {
        return Err(format!(
            "{} has both vm_state.json and fc.json",
            snapshot_dir.display()
        ));
    }
    let mut hosts = Vec::new();
    if vm_state.is_file() {
        let meta: NativeMeta = read_json(&vm_state)?;
        push_kernel_initrd(&mut hosts, &meta.kernel_path, meta.initrd_path.as_ref())?;
        for disk in meta.block_devices {
            if disk.readonly {
                hosts.push(classify_image(
                    images_dir,
                    &disk.host_path,
                    disk.mount.as_ref(),
                )?);
            }
        }
    } else if fc.is_file() {
        let meta: FcMeta = read_json(&fc)?;
        push_kernel_initrd(&mut hosts, &meta.kernel, meta.initrd.as_ref())?;
        for drive in meta.drives {
            if drive.read_only {
                hosts.push(classify_image(images_dir, &drive.host_path, None)?);
            }
        }
    } else {
        return Err(format!(
            "{} has neither vm_state.json nor fc.json",
            snapshot_dir.display()
        ));
    }
    hosts.into_iter().map(host_file_from).collect()
}

fn host_file_from(host: ReferencedHost) -> Result<HostFile, String> {
    let cache_key = match host.kind {
        BundleFileKind::BaseImage | BundleFileKind::DockerPayload
            if is_shim_image_slot(&host.path) =>
        {
            Some(host.digest)
        }
        BundleFileKind::BaseImage | BundleFileKind::DockerPayload => {
            Some(chunk::plan_file(&host.path, crate::DEFAULT_CHUNK_SIZE)?.sha256)
        }
        BundleFileKind::Kernel | BundleFileKind::Initrd | BundleFileKind::Snapshot => None,
    };
    Ok(HostFile {
        kind: host.kind,
        src: host.path,
        cache_key,
    })
}

/// Write the export view and return the manifest now on disk.
pub fn write_export(req: &ExportRequest<'_>) -> Result<BundleManifest, String> {
    check_chunk_size(req.chunk_size)?;
    if req.record.snapshot_id.is_empty() {
        return Err("snapshot record has an empty snapshot_id".into());
    }
    let id = &req.record.snapshot_id;
    if req.export_dir.exists() {
        return Err(format!(
            "snapshot {id} already has an export hold at {}; snapshot_export_release it first",
            req.export_dir.display()
        ));
    }
    let parent = req
        .export_dir
        .parent()
        .ok_or_else(|| format!("export path {} has no parent", req.export_dir.display()))?;
    fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    let staging_path = parent.join(format!(".staging-{id}"));
    if staging_path.exists() {
        fs::remove_dir_all(&staging_path)
            .map_err(|e| format!("remove {}: {e}", staging_path.display()))?;
    }
    fs::create_dir(&staging_path).map_err(|e| format!("create {}: {e}", staging_path.display()))?;
    set_mode(&staging_path, 0o750)?;
    let staging = RmDir::new(staging_path);
    let mut renames = BTreeMap::new();
    for host in req.host_files {
        if !matches!(
            host.kind,
            BundleFileKind::BaseImage | BundleFileKind::DockerPayload
        ) {
            continue;
        }
        let key = host
            .cache_key
            .as_deref()
            .filter(|k| !k.is_empty())
            .ok_or_else(|| format!("{} has no image-cache key", host.src.display()))?;
        renames.insert(host.src.clone(), cache_path(req.images_dir, host.kind, key));
    }
    let mut described = Vec::new();
    let mut saw_memory = false;
    copy_snapshot_files(
        req.snapshot_dir,
        staging.path(),
        req.chunk_size,
        &renames,
        &mut described,
        &mut saw_memory,
    )?;
    if !saw_memory {
        return Err(format!(
            "snapshot {id} has no memory.bin; refusing to ship a delta.pack chain"
        ));
    }
    // The bundle path is the content digest, so two empty slots of one
    // size are one file.
    let mut shipped = BTreeSet::new();
    for host in req.host_files {
        let rel = host_rel_path(host)?;
        if shipped.insert(rel.clone()) {
            described.push(copy_host_file(staging.path(), host, rel, req.chunk_size)?);
        }
    }
    let manifest = BundleManifest {
        schema_version: SCHEMA_VERSION,
        snapshot_id: id.clone(),
        chunk_size: req.chunk_size,
        cpu_profile: req.profile.clone(),
        backend: req.record.backend,
        record: req.record.clone(),
        files: described,
        zstd_level: k7d_proto::bundle::ZSTD_LEVEL,
        media_type_raw: k7d_proto::bundle::MEDIA_TYPE_CHUNK.to_string(),
        media_type_zstd: k7d_proto::bundle::MEDIA_TYPE_CHUNK_ZSTD.to_string(),
        hmac_annotation: k7d_proto::bundle::HMAC_ANNOTATION.to_string(),
        media_type_config: k7d_proto::bundle::MEDIA_TYPE_CONFIG.to_string(),
    };
    write_manifest(staging.path(), &manifest)?;
    set_export_modes(staging.path())?;
    let final_path = req.export_dir.to_path_buf();
    fs::rename(staging.path(), &final_path).map_err(|e| {
        format!(
            "publish export {} -> {}: {e}",
            staging.path().display(),
            final_path.display()
        )
    })?;
    staging.forget();
    Ok(manifest)
}

/// Check `dir` against `local` and the host files the snapshot names.
///
/// CPU profiles are compared before any chunk bytes are hashed.
pub fn verify_bundle(
    dir: &Path,
    local: &CpuProfile,
    images_dir: &Path,
) -> Result<BundleManifest, String> {
    let (bytes, manifest) = read_manifest(dir)?;
    let _ = bytes;
    if manifest.schema_version != SCHEMA_VERSION {
        return Err(format!(
            "bundle schema_version {} != {SCHEMA_VERSION}",
            manifest.schema_version
        ));
    }
    check_chunk_size(manifest.chunk_size)?;
    if manifest.snapshot_id != manifest.record.snapshot_id {
        return Err(format!(
            "bundle snapshot_id {} != record {}",
            manifest.snapshot_id, manifest.record.snapshot_id
        ));
    }
    if manifest.backend != manifest.record.backend {
        return Err(format!(
            "bundle backend {:?} != record {:?}",
            manifest.backend, manifest.record.backend
        ));
    }
    compare_cpu(local, &manifest.cpu_profile)?;
    let hosts = referenced_hosts(dir, images_dir, &manifest)?;
    for file in &manifest.files {
        let path = resolve_payload(dir, images_dir, file)?;
        if file.chunks.is_empty() && file_len(&path)? != 0 {
            return Err(format!(
                "{} has no chunks but is {} bytes",
                path.display(),
                file_len(&path)?
            ));
        }
        check_coverage(&path, file)?;
        for chunk in &file.chunks {
            check_span(&path, chunk)?;
        }
        // The chunks above cover every byte of a snapshot file.
        if file.kind == BundleFileKind::Snapshot {
            continue;
        }
        // An image's digest is its cache name, so it must be the
        // sha256 of these bytes.
        let plan = chunk::plan_file(&path, manifest.chunk_size)?;
        if plan.sha256 != file.digest {
            return Err(format!(
                "{} sha256 {} != manifest {}",
                path.display(),
                plan.sha256,
                file.digest
            ));
        }
    }
    for host in &hosts {
        let bundled = manifest
            .files
            .iter()
            .find(|f| f.kind == host.kind && f.digest == host.digest)
            .ok_or_else(|| {
                format!(
                    "host {} ({:?} {}) is not in the bundle",
                    host.path.display(),
                    host.kind,
                    host.digest
                )
            })?;
        let resolved = resolve_payload(dir, images_dir, bundled)?;
        if host.path == resolved {
            continue;
        }
        // A cache image this host lacks is in the bundle, its sha256
        // checked above. `install_images` puts it at `host.path`.
        let carried = matches!(
            host.kind,
            BundleFileKind::BaseImage | BundleFileKind::DockerPayload
        ) && resolved.starts_with(dir)
            && host.path == image_cache_path(images_dir, bundled);
        if carried && !host.path.exists() {
            continue;
        }
        check_same_bytes(&host.path, &resolved, bundled)?;
    }
    Ok(manifest)
}

/// Copy every base image and Docker payload of `manifest` that is not
/// yet in `images_dir` from the bundle in `dir`, named by its sha256.
/// Run after [`verify_bundle`]. Returns the files it created.
///
/// A cache file of that name is reused only when its sha256 matches.
/// One that does not is refused, never replaced: another snapshot may
/// be using it.
pub fn install_images(
    dir: &Path,
    images_dir: &Path,
    manifest: &BundleManifest,
) -> Result<Vec<PathBuf>, String> {
    let mut installed = Vec::new();
    let result = (|| {
        for file in &manifest.files {
            if !matches!(
                file.kind,
                BundleFileKind::BaseImage | BundleFileKind::DockerPayload
            ) {
                continue;
            }
            let dst = image_cache_path(images_dir, file);
            if dst.exists() {
                check_cached(&dst, file, manifest.chunk_size)?;
                continue;
            }
            let src = dir.join(&file.path);
            fs::create_dir_all(images_dir)
                .map_err(|e| format!("create {}: {e}", images_dir.display()))?;
            let tmp = images_dir.join(format!(".{}.import-{}", file.digest, std::process::id()));
            let _ = fs::remove_file(&tmp);
            reflink_or_copy(&src, &tmp)?;
            let linked = set_mode(&tmp, 0o644).and_then(|()| {
                fs::hard_link(&tmp, &dst)
                    .map_err(|e| format!("install {} -> {}: {e}", src.display(), dst.display()))
            });
            let _ = fs::remove_file(&tmp);
            match linked {
                Ok(()) => installed.push(dst),
                Err(_) if dst.exists() => check_cached(&dst, file, manifest.chunk_size)?,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    })();
    match result {
        Ok(()) => Ok(installed),
        Err(e) => {
            for path in &installed {
                let _ = fs::remove_file(path);
            }
            Err(e)
        }
    }
}

fn check_cached(path: &Path, file: &BundleFile, chunk_size: u64) -> Result<(), String> {
    let sha256 = chunk::plan_file(path, chunk_size)?.sha256;
    if sha256 != file.digest {
        return Err(format!(
            "image cache file {} has sha256 {sha256}, not its name; refusing to replace it",
            path.display()
        ));
    }
    Ok(())
}

struct ReferencedHost {
    kind: BundleFileKind,
    path: PathBuf,
    digest: String,
}

fn referenced_hosts(
    dir: &Path,
    images_dir: &Path,
    manifest: &BundleManifest,
) -> Result<Vec<ReferencedHost>, String> {
    let snapshot_files: Vec<&BundleFile> = manifest
        .files
        .iter()
        .filter(|f| f.kind == BundleFileKind::Snapshot)
        .collect();
    let mut out = Vec::new();
    for file in snapshot_files {
        let path = dir.join(&file.path);
        if file.path == "vm_state.json" {
            let meta: NativeMeta = read_json(&path)?;
            push_kernel_initrd(&mut out, &meta.kernel_path, meta.initrd_path.as_ref())?;
            for disk in meta.block_devices {
                if disk.readonly {
                    out.push(classify_image(
                        images_dir,
                        &disk.host_path,
                        disk.mount.as_ref(),
                    )?);
                }
            }
        } else if file.path == "fc.json" {
            let meta: FcMeta = read_json(&path)?;
            push_kernel_initrd(&mut out, &meta.kernel, meta.initrd.as_ref())?;
            for drive in meta.drives {
                if drive.read_only {
                    out.push(classify_image(images_dir, &drive.host_path, None)?);
                }
            }
        }
    }
    Ok(out)
}

fn push_kernel_initrd(
    out: &mut Vec<ReferencedHost>,
    kernel: &Path,
    initrd: Option<&PathBuf>,
) -> Result<(), String> {
    let kernel_digest = chunk::plan_file(kernel, crate::DEFAULT_CHUNK_SIZE)?.sha256;
    out.push(ReferencedHost {
        kind: BundleFileKind::Kernel,
        path: kernel.to_path_buf(),
        digest: kernel_digest,
    });
    if let Some(initrd) = initrd {
        let digest = chunk::plan_file(initrd, crate::DEFAULT_CHUNK_SIZE)?.sha256;
        out.push(ReferencedHost {
            kind: BundleFileKind::Initrd,
            path: initrd.clone(),
            digest,
        });
    }
    Ok(())
}

fn classify_image(
    images_dir: &Path,
    path: &Path,
    mount: Option<&NativeMount>,
) -> Result<ReferencedHost, String> {
    let mount_point = mount.map(|m| m.guest_mount.as_str());
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("image path {} is not utf-8", path.display()))?;
    if path.parent() != Some(images_dir) {
        // A k7 pod's extra images ride shim slots, not the cache.
        // The slot file name is not a cache key, so the digest is the
        // sha256 of the slot bytes. Any other host path stays refused.
        if is_shim_image_slot(path) {
            return classify_shim_slot(path);
        }
        return Err(format!(
            "read-only image {} is not in {}; it has no image-cache digest",
            path.display(),
            images_dir.display()
        ));
    }
    if mount_point == Some("/run/k7d/docker-tools") || name.starts_with("docker-payload-") {
        let key = name
            .strip_prefix("docker-payload-")
            .and_then(|rest| rest.strip_suffix(".erofs"))
            .ok_or_else(|| {
                format!(
                    "docker payload {} is not named docker-payload-<content-hash>.erofs",
                    path.display()
                )
            })?;
        return Ok(ReferencedHost {
            kind: BundleFileKind::DockerPayload,
            path: path.to_path_buf(),
            digest: key.to_string(),
        });
    }
    let key = name.strip_suffix(".erofs").unwrap_or(name);
    Ok(ReferencedHost {
        kind: BundleFileKind::BaseImage,
        path: path.to_path_buf(),
        digest: key.to_string(),
    })
}

/// True for `…/k7d-shim-<id>/image-slots/slot-<n>.img`, and for the copy
/// a snapshot keeps at `…/snap-<id>/image-slots/slot-<n>.img`.
///
/// The shim declares those backing files at sandbox create. The path
/// is not under the image cache and the file name is not a digest.
fn is_shim_image_slot(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let Some(index) = name
        .strip_prefix("slot-")
        .and_then(|rest| rest.strip_suffix(".img"))
    else {
        return false;
    };
    if index.is_empty() || !index.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Some(slots_dir) = path.parent() else {
        return false;
    };
    if slots_dir.file_name().and_then(|n| n.to_str()) != Some("image-slots") {
        return false;
    }
    let Some(state_dir) = slots_dir.parent() else {
        return false;
    };
    let Some(state_name) = state_dir.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    ["k7d-shim-", "snap-"]
        .iter()
        .any(|p| state_name.len() > p.len() && state_name.starts_with(p))
}

/// Record a shim slot as a base image keyed by the sha256 of its bytes.
fn classify_shim_slot(path: &Path) -> Result<ReferencedHost, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("stat shim image slot {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "shim image slot {} is not a regular file",
            path.display()
        ));
    }
    let digest = chunk::plan_file(path, crate::DEFAULT_CHUNK_SIZE)?.sha256;
    Ok(ReferencedHost {
        kind: BundleFileKind::BaseImage,
        path: path.to_path_buf(),
        digest,
    })
}

fn check_same_bytes(host: &Path, bundled: &Path, file: &BundleFile) -> Result<(), String> {
    for chunk in &file.chunks {
        check_span(host, chunk).map_err(|e| format!("host {} vs bundle: {e}", host.display()))?;
        let _ = bundled;
    }
    Ok(())
}

fn resolve_payload(dir: &Path, images_dir: &Path, file: &BundleFile) -> Result<PathBuf, String> {
    let local = dir.join(&file.path);
    if local.is_file() {
        return Ok(local);
    }
    if matches!(
        file.kind,
        BundleFileKind::BaseImage | BundleFileKind::DockerPayload
    ) {
        let candidate = image_cache_path(images_dir, file);
        if candidate.is_file() {
            return Ok(candidate);
        }
        let spec_path = images_dir.join(&file.digest);
        if spec_path.is_file() {
            return Ok(spec_path);
        }
        return Err(format!(
            "missing {} and {} for digest {}",
            local.display(),
            candidate.display(),
            file.digest
        ));
    }
    Err(format!("missing {}", local.display()))
}

pub fn image_cache_path(images_dir: &Path, file: &BundleFile) -> PathBuf {
    cache_path(images_dir, file.kind, &file.digest)
}

fn cache_path(images_dir: &Path, kind: BundleFileKind, key: &str) -> PathBuf {
    match kind {
        BundleFileKind::DockerPayload => images_dir.join(format!("docker-payload-{key}.erofs")),
        _ => images_dir.join(format!("{key}.erofs")),
    }
}

fn check_coverage(path: &Path, file: &BundleFile) -> Result<(), String> {
    let len = file_len(path)?;
    let mut offset = 0u64;
    for chunk in &file.chunks {
        if chunk.offset != offset {
            return Err(format!(
                "{} chunk at {} leaves a gap or an overlap (expected {offset})",
                file.path, chunk.offset
            ));
        }
        offset = offset.saturating_add(chunk.len);
    }
    if offset != len {
        return Err(format!(
            "{} chunks cover {offset} bytes but the file is {len}",
            file.path
        ));
    }
    Ok(())
}

fn file_len(path: &Path) -> Result<u64, String> {
    Ok(fs::metadata(path)
        .map_err(|e| format!("stat {}: {e}", path.display()))?
        .len())
}

fn copy_snapshot_files(
    src: &Path,
    dst: &Path,
    chunk_size: u64,
    renames: &BTreeMap<PathBuf, PathBuf>,
    out: &mut Vec<BundleFile>,
    saw_memory: &mut bool,
) -> Result<(), String> {
    let mut rels = Vec::new();
    collect_files(src, src, &mut rels)?;
    rels.sort();
    for rel in rels {
        if rel == DELTA_PACK || rel.ends_with(&format!("/{DELTA_PACK}")) {
            continue;
        }
        // Shipped as images, under their digests.
        if rel.starts_with("image-slots/") {
            continue;
        }
        if rel == "memory.bin" {
            *saw_memory = true;
        }
        let from = src.join(&rel);
        let to = dst.join(&rel);
        if let Some(parent) = to.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
        reflink_or_copy(&from, &to)?;
        if rel == "vm_state.json" || rel == "fc.json" {
            rename_images(&to, renames)?;
        }
        set_mode(&to, 0o640)?;
        let plan = chunk::plan_sparse(&to, chunk_size)?;
        out.push(BundleFile {
            kind: BundleFileKind::Snapshot,
            path: rel,
            digest: plan.sha256,
            chunks: plan.chunks,
        });
    }
    Ok(())
}

fn copy_host_file(
    staging: &Path,
    host: &HostFile,
    rel: String,
    chunk_size: u64,
) -> Result<BundleFile, String> {
    let dst = staging.join(&rel);
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    reflink_or_copy(&host.src, &dst)?;
    set_mode(&dst, 0o640)?;
    let plan = chunk::plan_file(&dst, chunk_size)?;
    if host.kind == BundleFileKind::Snapshot {
        return Err("a host file cannot have snapshot kind".into());
    }
    if let Some(key) = &host.cache_key {
        if *key != plan.sha256 {
            return Err(format!(
                "{} has sha256 {}, not its image-cache key {key}",
                host.src.display(),
                plan.sha256
            ));
        }
    }
    Ok(BundleFile {
        kind: host.kind,
        path: rel,
        digest: plan.sha256,
        chunks: plan.chunks,
    })
}

fn host_rel_path(host: &HostFile) -> Result<String, String> {
    match host.kind {
        BundleFileKind::Kernel => Ok("externals/kernel".into()),
        BundleFileKind::Initrd => Ok("externals/initrd".into()),
        BundleFileKind::BaseImage => {
            let key = host
                .cache_key
                .as_deref()
                .filter(|k| !k.is_empty())
                .ok_or("base image has no cache key")?;
            Ok(format!("externals/base/{key}.erofs"))
        }
        BundleFileKind::DockerPayload => {
            let key = host
                .cache_key
                .as_deref()
                .filter(|k| !k.is_empty())
                .ok_or("docker payload has no content hash")?;
            Ok(format!("externals/docker-payload-{key}.erofs"))
        }
        BundleFileKind::Snapshot => Err("snapshot files are not host files".into()),
    }
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<(), String> {
    let rd = fs::read_dir(dir).map_err(|e| format!("read {}: {e}", dir.display()))?;
    for ent in rd {
        let ent = ent.map_err(|e| format!("read {}: {e}", dir.display()))?;
        let name = ent.file_name();
        let name = name
            .to_str()
            .ok_or_else(|| format!("{} has a non-utf-8 name", ent.path().display()))?;
        if name.starts_with('.') {
            return Err(format!(
                "snapshot contains hidden entry {}; refusing to guess whether it is payload",
                ent.path().display()
            ));
        }
        let path = ent.path();
        let meta =
            fs::symlink_metadata(&path).map_err(|e| format!("stat {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "snapshot contains symlink {}; refusing to follow it",
                path.display()
            ));
        }
        if meta.is_dir() {
            collect_files(root, &path, out)?;
            continue;
        }
        if !meta.is_file() {
            return Err(format!(
                "snapshot entry {} is not a regular file",
                path.display()
            ));
        }
        let rel = path
            .strip_prefix(root)
            .map_err(|_| format!("{} is outside {}", path.display(), root.display()))?;
        out.push(rel.to_string_lossy().replace('\\', "/"));
    }
    Ok(())
}

/// Reflink `src` onto a new `dst`. Copy only when the filesystem
/// refuses the clone (`EXDEV` or `EOPNOTSUPP`). Any other error is returned.
///
/// The copy keeps holes. The export root and `/tmp` are ext4 on the
/// nodes, and `fs::copy` there allocates every byte of a sparse disk
/// or an empty image slot.
pub fn reflink_or_copy(src: &Path, dst: &Path) -> Result<(), String> {
    let from = File::open(src).map_err(|e| format!("open {}: {e}", src.display()))?;
    let to = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dst)
        .map_err(|e| format!("create {}: {e}", dst.display()))?;
    // SAFETY: both fds stay open for the ioctl. FICLONE clones extents
    // from `from` onto the empty `to`.
    let rc = unsafe { libc::ioctl(to.as_raw_fd(), libc::FICLONE, from.as_raw_fd()) };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    let result = match err.raw_os_error() {
        Some(libc::EXDEV) | Some(libc::EOPNOTSUPP) => sparse_copy(&from, &to).map_err(|e| {
            format!(
                "FICLONE {} -> {} failed ({err}); copy failed too: {e}",
                src.display(),
                dst.display()
            )
        }),
        _ => Err(format!(
            "FICLONE {} -> {}: {err}",
            src.display(),
            dst.display()
        )),
    };
    if result.is_err() {
        drop(to);
        let _ = fs::remove_file(dst);
    }
    result
}

const COPY_BUF: usize = 1 << 20;

/// Copy the data extents of `from` into the empty `to` and give it the
/// same length. All-zero blocks inside an extent are not written.
fn sparse_copy(from: &File, to: &File) -> std::io::Result<()> {
    let len = from.metadata()?.len();
    to.set_len(len)?;
    let mut buf = vec![0u8; COPY_BUF];
    let mut offset = 0u64;
    while offset < len {
        let Some(start) = seek(from, offset, libc::SEEK_DATA)? else {
            break;
        };
        let end = seek(from, start, libc::SEEK_HOLE)?.map_or(len, |hole| hole.min(len));
        let mut at = start;
        while at < end {
            let n = usize::try_from(end - at).map_or(COPY_BUF, |left| left.min(COPY_BUF));
            from.read_exact_at(&mut buf[..n], at)?;
            if buf[..n].iter().any(|b| *b != 0) {
                to.write_all_at(&buf[..n], at)?;
            }
            at += n as u64;
        }
        offset = end;
    }
    Ok(())
}

/// `lseek` with `SEEK_DATA` or `SEEK_HOLE`. `None` past the last data.
/// A filesystem without either is one data extent: `offset` itself for
/// `SEEK_DATA`, and `None` for `SEEK_HOLE`, which the caller reads as EOF.
fn seek(file: &File, offset: u64, whence: libc::c_int) -> std::io::Result<Option<u64>> {
    let at = i64::try_from(offset).map_err(|_| std::io::Error::other("offset exceeds i64"))?;
    // SAFETY: `file` is open for the duration of the lseek. Reads use
    // `pread`, so moving the file offset changes nothing else.
    let rc = unsafe { libc::lseek(file.as_raw_fd(), at, whence) };
    if rc >= 0 {
        return Ok(Some(rc as u64));
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ENXIO) => Ok(None),
        Some(libc::EINVAL) if whence == libc::SEEK_DATA => Ok(Some(offset)),
        Some(libc::EINVAL) => Ok(None),
        _ => Err(err),
    }
}

pub(crate) fn manifest_bytes(manifest: &BundleManifest) -> Result<Vec<u8>, String> {
    let mut bytes =
        serde_json::to_vec_pretty(manifest).map_err(|e| format!("serialize manifest: {e}"))?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn write_manifest(dir: &Path, manifest: &BundleManifest) -> Result<(), String> {
    let bytes = manifest_bytes(manifest)?;
    let path = dir.join(MANIFEST_FILE);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .open(&path)
        .map_err(|e| format!("create {}: {e}", path.display()))?;
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    Ok(())
}

fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("chmod {mode:o} {}: {e}", path.display()))
}

/// Hold directories 0750, files 0640. Group `k7d` is the export caller.
fn set_export_modes(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.is_dir() {
        set_mode(path, 0o750)?;
        for entry in fs::read_dir(path).map_err(|e| format!("read {}: {e}", path.display()))? {
            let entry = entry.map_err(|e| format!("read {}: {e}", path.display()))?;
            set_export_modes(&entry.path())?;
        }
    } else if meta.is_file() {
        set_mode(path, 0o640)?;
    }
    Ok(())
}

/// Replace `manifest.json` with `manifest` and return those bytes.
///
/// Push uses this so the HMAC covers the encoding values that were
/// actually used, and the export directory matches the uploaded config.
pub(crate) fn rewrite_manifest(dir: &Path, manifest: &BundleManifest) -> Result<Vec<u8>, String> {
    let bytes = manifest_bytes(manifest)?;
    let path = dir.join(MANIFEST_FILE);
    if fs::read(&path).is_ok_and(|now| now == bytes) {
        return Ok(bytes);
    }
    let mut file = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    Ok(bytes)
}

pub fn read_manifest(dir: &Path) -> Result<(Vec<u8>, BundleManifest), String> {
    let path = dir.join(MANIFEST_FILE);
    let bytes = fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let manifest =
        serde_json::from_slice(&bytes).map_err(|e| format!("parse {}: {e}", path.display()))?;
    Ok((bytes, manifest))
}

/// Replace each read-only drive path in `vm_state.json` or `fc.json`
/// that `renames` maps. Other fields are kept as they are.
fn rename_images(path: &Path, renames: &BTreeMap<PathBuf, PathBuf>) -> Result<(), String> {
    if renames.is_empty() {
        return Ok(());
    }
    let mut meta: serde_json::Value = read_json(path)?;
    let mut renamed = false;
    for (list, flag) in [("block_devices", "readonly"), ("drives", "read_only")] {
        let Some(drives) = meta.get_mut(list).and_then(|v| v.as_array_mut()) else {
            continue;
        };
        for drive in drives {
            if drive.get(flag).and_then(serde_json::Value::as_bool) != Some(true) {
                continue;
            }
            let Some(host) = drive.get("host_path").and_then(|v| v.as_str()) else {
                continue;
            };
            if let Some(to) = renames.get(Path::new(host)) {
                let to = to
                    .to_str()
                    .ok_or_else(|| format!("image cache path {} is not utf-8", to.display()))?;
                drive["host_path"] = serde_json::Value::from(to);
                renamed = true;
            }
        }
    }
    if !renamed {
        return Ok(());
    }
    let bytes = serde_json::to_vec_pretty(&meta)
        .map_err(|e| format!("serialize {}: {e}", path.display()))?;
    fs::write(path, bytes).map_err(|e| format!("write {}: {e}", path.display()))
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, String> {
    let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("parse {}: {e}", path.display()))
}

#[derive(Deserialize)]
struct NativeMeta {
    kernel_path: PathBuf,
    #[serde(default)]
    initrd_path: Option<PathBuf>,
    #[serde(default)]
    block_devices: Vec<NativeDisk>,
}

#[derive(Deserialize)]
struct NativeDisk {
    host_path: PathBuf,
    #[serde(default)]
    readonly: bool,
    #[serde(default)]
    mount: Option<NativeMount>,
}

#[derive(Deserialize)]
struct NativeMount {
    guest_mount: String,
}

#[derive(Deserialize)]
struct FcMeta {
    kernel: PathBuf,
    #[serde(default)]
    initrd: Option<PathBuf>,
    #[serde(default)]
    drives: Vec<FcDrive>,
}

#[derive(Deserialize)]
struct FcDrive {
    host_path: PathBuf,
    #[serde(default)]
    read_only: bool,
}

/// Deletes `path` on drop unless [`RmDir::forget`] ran.
struct RmDir {
    path: Option<PathBuf>,
}

impl RmDir {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn path(&self) -> &Path {
        self.path.as_deref().unwrap_or(Path::new(""))
    }

    fn forget(mut self) {
        self.path.take();
    }
}

impl Drop for RmDir {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_dir_all(path);
        }
    }
}
