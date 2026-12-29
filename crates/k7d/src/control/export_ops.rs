//! `snapshot_export`, `snapshot_import`, and `snapshot_export_release`.
//!
//! The daemon writes the flattened view and registers an imported
//! snapshot. It does not take credentials and it does not open a
//! network connection. The mover does that.

use std::collections::BTreeMap;
use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use k7d_bundle::export::read_manifest;
use k7d_bundle::{
    install_images, reflink_or_copy, snapshot_host_files, verify_bundle, write_export,
    BundleFileKind, BundleManifest, ExportRequest, DEFAULT_CHUNK_SIZE, EXPORT_ROOT,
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

type ExportResult = Result<BundleManifest, String>;

/// One export in progress. Callers that arrive while it runs wait on
/// `done` and get a clone of its result.
#[derive(Default)]
struct Running {
    result: Mutex<Option<ExportResult>>,
    done: Condvar,
}

/// Exports in progress, by snapshot id. A client that times out and
/// retries must not start a second copy behind `SNAP_OPS`.
static RUNNING: Mutex<BTreeMap<String, Arc<Running>>> = Mutex::new(BTreeMap::new());

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Run `do_export(snapshot_id)` under `SNAP_OPS`, or join the one that
/// is already running for that id.
fn export_joined(snapshot_id: &str) -> ExportResult {
    let (running, leader) = {
        let mut map = lock(&RUNNING);
        if let Some(running) = map.get(snapshot_id) {
            (Arc::clone(running), false)
        } else {
            let running = Arc::new(Running::default());
            map.insert(snapshot_id.to_string(), Arc::clone(&running));
            (running, true)
        }
    };
    if !leader {
        log::info!("snapshot_export {snapshot_id}: joining the export already running");
        let mut slot = lock(&running.result);
        loop {
            if let Some(result) = slot.as_ref() {
                return result.clone();
            }
            slot = running
                .done
                .wait(slot)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let _ops = snap_ops();
        do_export(snapshot_id)
    }))
    .unwrap_or_else(|_| Err(format!("snapshot_export {snapshot_id} panicked")));
    *lock(&running.result) = Some(result.clone());
    running.done.notify_all();
    lock(&RUNNING).remove(snapshot_id);
    result
}

impl Daemon {
    /// `snapshot_export`. Chunk size is 4 MiB: the request has no size field.
    ///
    /// A request for a snapshot whose export is running waits for it. A
    /// request for a snapshot that already has a hold gets that hold's
    /// manifest. Neither starts a second copy.
    pub(super) fn snapshot_export(snapshot_id: &str) -> Response {
        match export_joined(snapshot_id) {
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
    export_from(
        &SnapshotStore::from_env()?,
        snapshot_id,
        &hold_path(snapshot_id),
        Path::new(DEFAULT_CACHE_DIR),
        || cpu_profile::publish(Path::new(k7d_bundle::CPU_PROFILE_PATH)),
    )
}

/// `profile` runs only when a new hold is written.
fn export_from(
    store: &SnapshotStore,
    snapshot_id: &str,
    dest: &Path,
    images: &Path,
    profile: impl FnOnce() -> Result<k7d_proto::bundle::CpuProfile, String>,
) -> Result<BundleManifest, String> {
    let record = store.get(snapshot_id)?;
    if dest.exists() {
        // The hold appears only once manifest.json is in it.
        let (_, manifest) = read_manifest(dest)
            .map_err(|e| format!("snapshot {snapshot_id} has an export hold: {e}"))?;
        if manifest.snapshot_id != snapshot_id {
            return Err(format!(
                "export hold {} is for {}, not {snapshot_id}",
                dest.display(),
                manifest.snapshot_id
            ));
        }
        return Ok(manifest);
    }
    let profile = profile()?;
    let host_files = snapshot_host_files(&store.dir(snapshot_id), images)?;
    write_export(&ExportRequest {
        snapshot_dir: &store.dir(snapshot_id),
        record: &record,
        export_dir: dest,
        profile: &profile,
        host_files: &host_files,
        images_dir: images,
        chunk_size: DEFAULT_CHUNK_SIZE,
    })
}

fn do_import(dir: &Path) -> Result<String, String> {
    let profile = cpu_profile::collect()?;
    import_into(
        &SnapshotStore::from_env()?,
        dir,
        &profile,
        Path::new(DEFAULT_CACHE_DIR),
    )
}

fn import_into(
    store: &SnapshotStore,
    dir: &Path,
    profile: &k7d_proto::bundle::CpuProfile,
    images: &Path,
) -> Result<String, String> {
    let manifest = verify_bundle(dir, profile, images)?;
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
    let installed = install_images(dir, images, &manifest)?;
    let staged = store.stage().and_then(|(_id, staging)| {
        let done = copy_snapshot(&staging, dir, &manifest)
            .and_then(|()| retarget_writable(&staging, &store.dir(&manifest.snapshot_id)))
            .and_then(|()| store.publish(&staging, &manifest.record).map(|_| ()));
        if done.is_err() {
            let _ = fs::remove_dir_all(&staging);
        }
        done
    });
    if let Err(e) = staged {
        for path in &installed {
            let _ = fs::remove_file(path);
        }
        return Err(e);
    }
    Ok(manifest.snapshot_id)
}

/// Point each writable drive in an imported `fc.json` at the copy in
/// this node's snapshot dir: the exporting node's path is not here.
fn retarget_writable(staging: &Path, published: &Path) -> Result<(), String> {
    let path = staging.join(crate::fc::SUSPEND_META);
    if !path.exists() {
        return Ok(());
    }
    let bytes = fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut meta: crate::fc::SuspendMeta =
        serde_json::from_slice(&bytes).map_err(|e| format!("parse {}: {e}", path.display()))?;
    for drive in meta.drives.iter_mut().filter(|d| !d.read_only) {
        let name = drive
            .host_path
            .file_name()
            .filter(|n| staging.join(n).is_file())
            .ok_or_else(|| {
                format!(
                    "snapshot_import: writable drive {} is not in the bundle",
                    drive.host_path.display()
                )
            })?;
        drive.host_path = published.join(name);
    }
    super::sandbox_ops::write_fc_meta(&path, &meta)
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

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use k7d_proto::bundle::{CpuProfile, Virt};
    use k7d_proto::guest::Backend;
    use k7d_proto::snapshot::SnapshotRecord;

    use super::*;

    /// Points the snapshot store and the export root at a scratch dir.
    struct Roots {
        dir: PathBuf,
        saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
    }

    impl Roots {
        fn new(tag: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("k7d-export-ops-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(dir.join("snaps")).unwrap();
            let mut saved = Vec::new();
            for (key, sub) in [
                (crate::sandbox_snapshot::ROOT_ENV, "snaps"),
                ("K7D_EXPORT_ROOT", "exports"),
            ] {
                saved.push((key, std::env::var_os(key)));
                std::env::set_var(key, dir.join(sub));
            }
            Self { dir, saved }
        }

        fn snap(&self, id: &str) -> PathBuf {
            let dir = self.dir.join("snaps").join(id);
            fs::create_dir_all(&dir).unwrap();
            dir
        }
    }

    impl Drop for Roots {
        fn drop(&mut self) {
            for (key, value) in self.saved.drain(..) {
                match value {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn record(id: &str, backend: Backend) -> SnapshotRecord {
        SnapshotRecord {
            snapshot_id: id.to_string(),
            keyframe_uuid: "11111111-2222-4333-8444-555555555555".to_string(),
            content_digest: String::new(),
            sandbox_id: "sb".to_string(),
            pod_uid: None,
            pod_namespace: None,
            vm_id: "vm".to_string(),
            name: id.to_string(),
            labels: BTreeMap::new(),
            backend,
            created_at_unix: 1,
            bytes_mem: 12,
            bytes_disk: 0,
            incremental: false,
            memory_mb: 8,
            vcpus: 1,
            cpu_quota: None,
            cpu_period: None,
            disks: vec![],
            net: None,
        }
    }

    fn profile() -> CpuProfile {
        CpuProfile {
            vendor: "AuthenticAMD".to_string(),
            family: 25,
            model: 97,
            stepping: 2,
            cpuid_hash: "abc".to_string(),
            kvm_capabilities: vec![1],
            virt: Virt::Metal,
        }
    }

    fn drive(name: &str, host_path: PathBuf, read_only: bool) -> crate::fc::SuspendDrive {
        crate::fc::SuspendDrive {
            name: name.to_string(),
            host_path,
            read_only,
        }
    }

    /// A published Firecracker snapshot in `store` with a writable
    /// `disk-scratch` after `drives`.
    fn fc_snapshot(
        store: &SnapshotStore,
        id: &str,
        kernel: &Path,
        mut drives: Vec<crate::fc::SuspendDrive>,
    ) {
        let snap = store.dir(id);
        fs::create_dir_all(&snap).unwrap();
        fs::write(snap.join("memory.bin"), b"memory-bytes").unwrap();
        fs::write(snap.join("vmstate"), b"vmstate-bytes").unwrap();
        fs::write(snap.join("disk-scratch"), b"scratch-bytes").unwrap();
        drives.push(drive("scratch", snap.join("disk-scratch"), false));
        let meta = crate::fc::SuspendMeta {
            memory_mb: 8,
            vcpus: 1,
            kernel: kernel.to_path_buf(),
            initrd: None,
            cmdline: "console=ttyS0".to_string(),
            cpu_quota_us: None,
            cpu_period_us: None,
            track_dirty_pages: true,
            drives,
            guest_mac: None,
            dilation: 1,
            captured_unix_ms: 1,
            pci: false,
            firecracker_version: Some("v1.18.0".to_string()),
            agent_token: Some("token".to_string()),
        };
        fs::write(
            snap.join(crate::fc::SUSPEND_META),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();
        fs::write(
            snap.join("snapshot.json"),
            serde_json::to_vec(&record(id, Backend::Firecracker)).unwrap(),
        )
        .unwrap();
    }

    fn imported_meta(store: &SnapshotStore, id: &str) -> crate::fc::SuspendMeta {
        let bytes = fs::read(store.dir(id).join(crate::fc::SUSPEND_META)).unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn message(resp: Response) -> String {
        match resp {
            Response::Error { message } => message,
            other => panic!("expected an error, got {other:?}"),
        }
    }

    /// The leader blocks reading a FIFO `snapshot.json`, which holds
    /// `SNAP_OPS`. A retry that queued on the mutex instead of joining
    /// would open the FIFO again and block with no writer.
    #[test]
    fn retry_joins_a_running_export() {
        let roots = Roots::new("join");
        let id = "snap-00000000000000a1";
        let fifo = roots.snap(id).join("snapshot.json");
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c_path` is a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let open_writer = || {
            fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&fifo)
        };

        let (tx_first, rx_first) = mpsc::channel();
        let first = std::thread::spawn(move || tx_first.send(Daemon::snapshot_export(id)));
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut writer = loop {
            if let Ok(w) = open_writer() {
                break w;
            }
            assert!(
                Instant::now() < deadline,
                "first export never opened the record"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        let (tx_retry, rx_retry) = mpsc::channel();
        let retry = std::thread::spawn(move || tx_retry.send(Daemon::snapshot_export(id)));
        std::thread::sleep(Duration::from_millis(300));
        writer.write_all(b"not a record").unwrap();
        drop(writer);

        let first_err = message(rx_first.recv_timeout(Duration::from_secs(10)).unwrap());
        assert!(first_err.contains("parse"), "{first_err}");
        let joined = rx_retry.recv_timeout(Duration::from_secs(5));
        if joined.is_err() {
            drop(open_writer());
        }
        let retry_err = message(joined.expect("the retry started a second export"));
        assert_eq!(retry_err, first_err);
        first.join().unwrap().unwrap();
        retry.join().unwrap().unwrap();
        assert!(lock(&RUNNING).is_empty());
    }

    /// A retry that arrives after the export published its hold gets
    /// that hold's manifest, not a refusal.
    #[test]
    fn retry_after_publish_returns_the_hold() {
        let roots = Roots::new("held");
        let id = "snap-00000000000000b2";
        let snap = roots.snap(id);
        let record = record(id, Backend::Native);
        fs::write(snap.join("memory.bin"), b"memory-bytes").unwrap();
        fs::write(
            snap.join("snapshot.json"),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();
        let written = write_export(&ExportRequest {
            snapshot_dir: &snap,
            record: &record,
            export_dir: &hold_path(id),
            profile: &profile(),
            host_files: &[],
            images_dir: &roots.dir.join("images"),
            chunk_size: DEFAULT_CHUNK_SIZE,
        })
        .unwrap();

        match Daemon::snapshot_export(id) {
            Response::SnapshotExported {
                snapshot_id,
                manifest,
            } => {
                assert_eq!(snapshot_id, id);
                assert_eq!(manifest, written);
            }
            other => panic!("retry of a held export was refused: {other:?}"),
        }
    }

    /// Node A exports a Firecracker snapshot whose image slots sit in
    /// A's shim `/tmp` dir. Node B, with its own state dir and an empty
    /// image cache, imports the copied hold. Its `fc.json` must name
    /// the slots by digest in B's cache and the writable drive in B's
    /// snapshot dir, so resume stages each into the jail's `/img/` and
    /// `/disk/` paths that Firecracker recorded.
    #[test]
    fn export_on_one_node_imports_on_another() {
        let roots = Roots::new("xnode");
        let base = &roots.dir;
        let budget = 1 << 40;
        let store_a = SnapshotStore::open(base.join("a/snapshots"), budget, budget).unwrap();
        let store_b = SnapshotStore::open(base.join("b/state/snapshots"), budget, budget).unwrap();
        let images = base.join("images");
        fs::create_dir_all(&images).unwrap();
        let kernel = base.join("vmlinux");
        fs::write(&kernel, b"kernel-bytes").unwrap();
        let shim = std::env::temp_dir().join(format!("k7d-shim-xnode-{}", std::process::id()));
        let slots: Vec<PathBuf> = (0..2)
            .map(|n| shim.join("image-slots").join(format!("slot-{n}.img")))
            .collect();
        fs::create_dir_all(shim.join("image-slots")).unwrap();
        for (n, slot) in slots.iter().enumerate() {
            fs::write(slot, format!("slot-{n}-bytes")).unwrap();
        }

        let id = "snap-00000000000000c3";
        fc_snapshot(
            &store_a,
            id,
            &kernel,
            vec![
                drive("slot-0", slots[0].clone(), true),
                drive("slot-1", slots[1].clone(), true),
            ],
        );

        let hold = base.join("a/exports").join(id);
        export_from(&store_a, id, &hold, &images, || Ok(profile())).unwrap();
        let incoming = base.join("b/incoming").join(id);
        fs::create_dir_all(incoming.parent().unwrap()).unwrap();
        fs::rename(&hold, &incoming).unwrap();
        fs::remove_dir_all(&shim).unwrap();
        fs::remove_dir_all(base.join("a")).unwrap();
        fs::remove_dir_all(&images).unwrap();
        fs::create_dir_all(&images).unwrap();

        assert_eq!(
            import_into(&store_b, &incoming, &profile(), &images).unwrap(),
            id
        );
        let published = store_b.dir(id);
        let imported = imported_meta(&store_b, id);
        assert_eq!(imported.agent_token.as_deref(), Some("token"));
        for (n, d) in imported.drives[..2].iter().enumerate() {
            assert_eq!(d.name, format!("slot-{n}"));
            assert_eq!(d.host_path.parent(), Some(images.as_path()));
            assert_eq!(
                fs::read(&d.host_path).unwrap(),
                format!("slot-{n}-bytes").as_bytes()
            );
        }
        assert_ne!(imported.drives[0].host_path, imported.drives[1].host_path);
        assert_eq!(imported.drives[2].host_path, published.join("disk-scratch"));
        assert_eq!(
            fs::read(&imported.drives[2].host_path).unwrap(),
            b"scratch-bytes"
        );
    }

    /// `walk-<hash>` hashes the rootfs tree, not the erofs bytes, so
    /// two nodes can cache different images under one name. B's file
    /// must stay as it is, and the imported snapshot must name A's
    /// image by the sha256 of its bytes.
    #[test]
    fn colliding_cache_names_import_by_content() {
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::MetadataExt;

        let roots = Roots::new("collide");
        let base = &roots.dir;
        let budget = 1 << 40;
        let store_a = SnapshotStore::open(base.join("a/snapshots"), budget, budget).unwrap();
        let store_b = SnapshotStore::open(base.join("b/state/snapshots"), budget, budget).unwrap();
        let images = base.join("images");
        fs::create_dir_all(&images).unwrap();
        let kernel = base.join("vmlinux");
        fs::write(&kernel, b"kernel-bytes").unwrap();
        let walk = images.join(format!("walk-8d0d8fad{}.erofs", "0".repeat(56)));
        let docker = images.join(format!("docker-payload-walk-{}.erofs", "1".repeat(64)));
        fs::write(&walk, b"walk-image-on-a").unwrap();
        fs::write(&docker, b"docker-payload-on-a").unwrap();

        let id = "snap-00000000000000d4";
        fc_snapshot(
            &store_a,
            id,
            &kernel,
            vec![
                drive("rootfs", walk.clone(), true),
                drive("docker", docker.clone(), true),
            ],
        );
        let hold = base.join("a/exports").join(id);
        export_from(&store_a, id, &hold, &images, || Ok(profile())).unwrap();
        let incoming = base.join("b/incoming").join(id);
        fs::create_dir_all(incoming.parent().unwrap()).unwrap();
        fs::rename(&hold, &incoming).unwrap();
        fs::remove_dir_all(base.join("a")).unwrap();
        fs::write(&walk, b"walk-image-on-b").unwrap();
        fs::write(&docker, b"docker-payload-on-b").unwrap();
        let stamp = |p: &Path| {
            let m = fs::metadata(p).unwrap();
            (m.ino(), m.modified().unwrap())
        };
        let kept = [
            (&walk, &b"walk-image-on-b"[..], stamp(&walk)),
            (&docker, &b"docker-payload-on-b"[..], stamp(&docker)),
        ];

        assert_eq!(
            import_into(&store_b, &incoming, &profile(), &images).unwrap(),
            id
        );
        for (path, bytes, was) in kept {
            assert_eq!(fs::read(path).unwrap(), bytes, "{}", path.display());
            assert_eq!(stamp(path), was, "{} was replaced", path.display());
        }
        let content = |bytes: &[u8]| format!("{:x}", Sha256::digest(bytes));
        let imported = imported_meta(&store_b, id);
        let want = [
            (
                images.join(format!("{}.erofs", content(b"walk-image-on-a"))),
                &b"walk-image-on-a"[..],
            ),
            (
                images.join(format!(
                    "docker-payload-{}.erofs",
                    content(b"docker-payload-on-a")
                )),
                &b"docker-payload-on-a"[..],
            ),
        ];
        for (d, (path, bytes)) in imported.drives.iter().zip(&want) {
            assert_eq!(&d.host_path, path, "drive {}", d.name);
            assert_eq!(fs::read(path).unwrap(), *bytes);
        }
        assert_eq!(
            imported.drives[2].host_path,
            store_b.dir(id).join("disk-scratch")
        );
    }
}
