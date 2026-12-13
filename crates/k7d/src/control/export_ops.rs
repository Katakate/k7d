//! `snapshot_export`, `snapshot_import`, and `snapshot_export_release`.
//!
//! The daemon writes the flattened view and registers an imported
//! snapshot. It does not take credentials and it does not open a
//! network connection. The mover does that.

use std::fs;
use std::path::{Path, PathBuf};

use k7d_bundle::{
    reflink_or_copy, snapshot_host_files, verify_bundle, write_export, BundleFileKind,
    BundleManifest, ExportRequest, DEFAULT_CHUNK_SIZE, EXPORT_ROOT,
};
use k7d_proto::control::Response;

use crate::cpu_profile;
use crate::erofs::DEFAULT_CACHE_DIR;
use crate::sandbox_snapshot::SnapshotStore;

use super::sandbox_ops::snap_ops;
use super::Daemon;

/// `$K7D_EXPORT_ROOT`, or [`EXPORT_ROOT`] when that variable is unset.
pub(super) fn export_root() -> PathBuf {
    std::env::var_os("K7D_EXPORT_ROOT").map_or_else(|| PathBuf::from(EXPORT_ROOT), PathBuf::from)
}

/// Directory whose presence is the export hold for `snapshot_id`.
pub(super) fn hold_path(snapshot_id: &str) -> PathBuf {
    export_root().join(snapshot_id)
}

impl Daemon {
    /// `snapshot_export`. Chunk size is 4 MiB: the request has no size field.
    pub(super) fn snapshot_export(snapshot_id: &str) -> Response {
        let _ops = snap_ops();
        match do_export(snapshot_id) {
            Ok(manifest) => Response::SnapshotExported {
                snapshot_id: snapshot_id.to_string(),
                manifest,
            },
            Err(message) => Response::Error { message },
        }
    }

    /// `snapshot_import`.
    pub(super) fn snapshot_import(dir: &str) -> Response {
        let _ops = snap_ops();
        match do_import(Path::new(dir)) {
            Ok(snapshot_id) => Response::SnapshotImported { snapshot_id },
            Err(message) => Response::Error { message },
        }
    }

    /// `snapshot_export_release`.
    pub(super) fn snapshot_export_release(snapshot_id: &str) -> Response {
        let _ops = snap_ops();
        let path = hold_path(snapshot_id);
        if !path.is_dir() {
            return Response::Error {
                message: format!("no export hold for {snapshot_id} at {}", path.display()),
            };
        }
        match fs::remove_dir_all(&path) {
            Ok(()) => Response::Ok,
            Err(e) => Response::Error {
                message: format!("remove export hold {}: {e}", path.display()),
            },
        }
    }
}

fn do_export(snapshot_id: &str) -> Result<BundleManifest, String> {
    let store = SnapshotStore::from_env()?;
    let record = store.get(snapshot_id)?;
    let dest = hold_path(snapshot_id);
    if dest.exists() {
        return Err(format!(
            "snapshot {snapshot_id} already has an export hold at {}",
            dest.display()
        ));
    }
    let profile = cpu_profile::publish(Path::new(k7d_bundle::CPU_PROFILE_PATH))?;
    let images = Path::new(DEFAULT_CACHE_DIR);
    let host_files = snapshot_host_files(&store.dir(snapshot_id), images)?;
    write_export(&ExportRequest {
        snapshot_dir: &store.dir(snapshot_id),
        record: &record,
        export_dir: &dest,
        profile: &profile,
        host_files: &host_files,
        chunk_size: DEFAULT_CHUNK_SIZE,
    })
}

fn do_import(dir: &Path) -> Result<String, String> {
    let profile = cpu_profile::collect()?;
    let images = Path::new(DEFAULT_CACHE_DIR);
    let manifest = verify_bundle(dir, &profile, images)?;
    let store = SnapshotStore::from_env()?;
    match store.get(&manifest.snapshot_id) {
        Ok(_) => {
            return Err(format!("snapshot {} already exists", manifest.snapshot_id));
        }
        Err(message) if message.starts_with("no such snapshot") => {}
        Err(message) => return Err(message),
    }
    let projected = projected_bytes(dir, &manifest)?;
    store.admit(
        &manifest.record.sandbox_id,
        &manifest.record.name,
        projected,
    )?;
    let (_id, staging) = store.stage()?;
    let copied = copy_snapshot(&staging, dir, &manifest);
    if let Err(e) = copied {
        let _ = fs::remove_dir_all(&staging);
        return Err(e);
    }
    match store.publish(&staging, &manifest.record) {
        Ok(_) => Ok(manifest.snapshot_id),
        Err(e) => {
            let _ = fs::remove_dir_all(&staging);
            Err(e)
        }
    }
}

fn projected_bytes(dir: &Path, manifest: &BundleManifest) -> Result<u64, String> {
    let mut total = 0u64;
    for file in &manifest.files {
        if file.kind != BundleFileKind::Snapshot || file.path == "snapshot.json" {
            continue;
        }
        let meta =
            fs::metadata(dir.join(&file.path)).map_err(|e| format!("stat {}: {e}", file.path))?;
        total = total.saturating_add(meta.len());
    }
    Ok(total)
}

fn copy_snapshot(staging: &Path, dir: &Path, manifest: &BundleManifest) -> Result<(), String> {
    for file in &manifest.files {
        if file.kind != BundleFileKind::Snapshot || file.path == "snapshot.json" {
            continue;
        }
        let dst = staging.join(&file.path);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
        reflink_or_copy(&dir.join(&file.path), &dst)?;
    }
    Ok(())
}
