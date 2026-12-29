//! Snapshot-bundle checks that do not need KVM: holes, digests, HMAC,
//! CPU refusal before a chunk download, and a second push uploading
//! only the chunk that changed.

use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use k7d_proto::bundle::{BundleFileKind, CpuProfile, Virt, DEFAULT_CHUNK_SIZE};
use k7d_proto::guest::Backend;
use k7d_proto::snapshot::SnapshotRecord;
use sha2::{Digest, Sha256};

use crate::chunk::plan_file;
use crate::cpu::{compare_cpu, hex_bytes};
use crate::export::{
    reflink_or_copy, snapshot_host_files, verify_bundle, write_export, ExportRequest, HostFile,
};
use crate::mover::{delete_all, gc, pull, push, verify, Encoding, Layout, PullRequest};
use crate::store::{BlobStore, MemoryStore, Op};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn tmp() -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("k7d-bundle-{}-{n}", std::process::id()));
    fs::create_dir_all(&path).unwrap();
    path
}

fn profile(vendor: &str, hash: &str) -> CpuProfile {
    CpuProfile {
        vendor: vendor.to_string(),
        family: 25,
        model: 97,
        stepping: 2,
        cpuid_hash: hash.to_string(),
        kvm_capabilities: vec![1],
        virt: Virt::Metal,
    }
}

fn record(id: &str) -> SnapshotRecord {
    SnapshotRecord {
        snapshot_id: id.to_string(),
        keyframe_uuid: "11111111-2222-4333-8444-555555555555".to_string(),
        content_digest: String::new(),
        sandbox_id: "sb".to_string(),
        pod_uid: None,
        pod_namespace: None,
        vm_id: "vm".to_string(),
        name: "before-write".to_string(),
        labels: Default::default(),
        backend: Backend::Native,
        created_at_unix: 1,
        bytes_mem: 16,
        bytes_disk: 4,
        incremental: true,
        memory_mb: 8,
        vcpus: 1,
        cpu_quota: None,
        cpu_period: None,
        disks: vec![],
        net: None,
    }
}

fn encoding() -> Encoding {
    Encoding {
        zstd_level: 1,
        media_type_config: "test/config".to_string(),
        media_type_zstd: "test/zstd".to_string(),
        media_type_raw: "test/raw".to_string(),
        hmac_annotation: "test.hmac".to_string(),
    }
}

struct Fixture {
    root: PathBuf,
    snapshot: PathBuf,
    images: PathBuf,
    kernel: PathBuf,
    image: PathBuf,
    image_key: String,
}

impl Fixture {
    fn new(memory: &[u8]) -> Self {
        let root = tmp();
        let snapshot = root.join("snap");
        let images = root.join("images");
        fs::create_dir_all(&snapshot).unwrap();
        fs::create_dir_all(&images).unwrap();
        fs::write(snapshot.join("memory.bin"), memory).unwrap();
        fs::write(snapshot.join("delta.pack"), b"K7DL-not-shipped").unwrap();
        fs::create_dir_all(snapshot.join("disks")).unwrap();
        fs::write(snapshot.join("disks").join("disk-0"), b"disk").unwrap();
        let kernel = root.join("vmlinux");
        fs::write(&kernel, b"kernel-bytes").unwrap();
        let image_key = hex_bytes(&Sha256::digest(b"erofs-bytes"));
        let image = images.join(format!("{image_key}.erofs"));
        fs::write(&image, b"erofs-bytes").unwrap();
        let vm_state = format!(
            r#"{{"kernel_path":"{}","block_devices":[{{"host_path":"{}","readonly":true,"mount":{{"guest_mount":"/run/k7d/rootfs-0","fstype":"erofs"}}}}]}}"#,
            kernel.display(),
            image.display()
        );
        fs::write(snapshot.join("vm_state.json"), vm_state).unwrap();
        fs::write(snapshot.join("snapshot.json"), b"{{\"snapshot_id\":\"x\"}}").unwrap();
        Self {
            root,
            snapshot,
            images,
            kernel,
            image,
            image_key,
        }
    }

    fn export(&self, id: &str) -> PathBuf {
        let rec = record(id);
        let export_dir = self.root.join("exports").join(id);
        let host = vec![
            HostFile {
                kind: BundleFileKind::Kernel,
                src: self.kernel.clone(),
                cache_key: None,
            },
            HostFile {
                kind: BundleFileKind::BaseImage,
                src: self.image.clone(),
                cache_key: Some(self.image_key.clone()),
            },
        ];
        write_export(&ExportRequest {
            snapshot_dir: &self.snapshot,
            record: &rec,
            export_dir: &export_dir,
            profile: &profile("AuthenticAMD", "abc"),
            host_files: &host,
            images_dir: &self.images,
            chunk_size: DEFAULT_CHUNK_SIZE,
        })
        .unwrap();
        export_dir
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn all_zero_chunk_is_a_hole_and_is_not_hashed() {
    let dir = tmp();
    let path = dir.join("zeros");
    fs::write(&path, vec![0u8; DEFAULT_CHUNK_SIZE as usize]).unwrap();
    let plan = plan_file(&path, DEFAULT_CHUNK_SIZE).unwrap();
    assert_eq!(plan.chunks.len(), 1);
    assert!(plan.chunks[0].hole);
    assert!(plan.chunks[0].uncompressed_sha256.is_none());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn one_changed_page_changes_only_that_chunk() {
    let dir = tmp();
    let first = vec![0x11u8; (DEFAULT_CHUNK_SIZE * 2) as usize];
    let mut second = first.clone();
    let at = (DEFAULT_CHUNK_SIZE as usize) + 100;
    second[at] = 0x22;
    let a = dir.join("a");
    let b = dir.join("b");
    fs::write(&a, &first).unwrap();
    fs::write(&b, &second).unwrap();
    let pa = plan_file(&a, DEFAULT_CHUNK_SIZE).unwrap();
    let pb = plan_file(&b, DEFAULT_CHUNK_SIZE).unwrap();
    assert_eq!(pa.chunks.len(), 2);
    assert_eq!(
        pa.chunks[0].uncompressed_sha256,
        pb.chunks[0].uncompressed_sha256
    );
    assert_ne!(
        pa.chunks[1].uncompressed_sha256,
        pb.chunks[1].uncompressed_sha256
    );
    let _ = first;
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn chunk_size_outside_the_spec_is_refused() {
    let dir = tmp();
    let path = dir.join("f");
    fs::write(&path, b"x").unwrap();
    let err = plan_file(&path, 1024).unwrap_err();
    assert!(err.contains("4 MiB"), "{err}");
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn export_flattens_and_import_matches_bytes() {
    let fix = Fixture::new(b"memory-bytes");
    let dir = fix.export("snap-aa");
    let manifest = verify_bundle(&dir, &profile("AuthenticAMD", "abc"), &fix.images).unwrap();
    assert_eq!(manifest.snapshot_id, "snap-aa");
    assert!(
        manifest.files.iter().all(|f| f.path != "delta.pack"),
        "delta.pack was shipped: {:?}",
        manifest.files.iter().map(|f| &f.path).collect::<Vec<_>>()
    );
    assert_eq!(fs::read(dir.join("memory.bin")).unwrap(), b"memory-bytes");
    let dir_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o750, "export hold dir mode {dir_mode:o}");
    let file_mode = fs::metadata(dir.join("memory.bin"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(file_mode, 0o640, "export file mode {file_mode:o}");
    let manifest_mode = fs::metadata(dir.join("manifest.json"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(manifest_mode, 0o640, "manifest mode {manifest_mode:o}");
    let again = write_export(&ExportRequest {
        snapshot_dir: &fix.snapshot,
        record: &record("snap-aa"),
        export_dir: &dir,
        profile: &profile("AuthenticAMD", "abc"),
        host_files: &[],
        images_dir: &fix.images,
        chunk_size: DEFAULT_CHUNK_SIZE,
    })
    .unwrap_err();
    assert!(again.contains("export hold"), "{again}");
}

#[test]
fn tampered_chunk_and_foreign_cpu_are_refused() {
    let fix = Fixture::new(b"memory-bytes");
    let dir = fix.export("snap-bb");
    let mut memory = fs::read(dir.join("memory.bin")).unwrap();
    memory[0] ^= 0xff;
    fs::write(dir.join("memory.bin"), &memory).unwrap();
    let err = verify_bundle(&dir, &profile("AuthenticAMD", "abc"), &fix.images).unwrap_err();
    assert!(err.contains("uncompressed sha256"), "{err}");

    let fix = Fixture::new(b"memory-bytes");
    let dir = fix.export("snap-cc");
    fs::remove_file(&fix.kernel).unwrap();
    let err = verify_bundle(&dir, &profile("GenuineIntel", "abc"), &fix.images).unwrap_err();
    assert!(err.contains("cpu profile mismatch"), "{err}");
    assert!(err.contains("AuthenticAMD"), "{err}");
    assert!(err.contains("GenuineIntel"), "{err}");
    assert!(!err.contains("kernel"), "{err}");
}

#[test]
fn kernel_mismatch_is_refused() {
    let fix = Fixture::new(b"memory-bytes");
    let dir = fix.export("snap-dd");
    fs::write(&fix.kernel, b"other-kernel").unwrap();
    let err = verify_bundle(&dir, &profile("AuthenticAMD", "abc"), &fix.images).unwrap_err();
    assert!(
        err.contains("not in the bundle") || err.contains("sha256"),
        "{err}"
    );
}

#[test]
fn push_is_tenant_scoped_and_uploads_the_manifest_last() {
    let fix = Fixture::new(b"memory-bytes");
    let dir = fix.export("snap-ee");
    let store = MemoryStore::new();
    let layout = Layout {
        prefix: "p".to_string(),
        tenant: "tenant-a".to_string(),
    };
    let outcome = push(&store, &layout, &dir, &encoding(), b"tenant-key").unwrap();
    assert!(outcome.chunks_uploaded > 0);
    let ops = store.ops();
    let last = ops.last().unwrap();
    match last {
        Op::Put(key) => assert!(key.ends_with("/manifests/snap-ee"), "{key}"),
        other => panic!("last op was {other:?}"),
    }
    assert!(ops
        .iter()
        .any(|op| matches!(op, Op::Put(key) if key.contains("/tenants/tenant-a/blobs/"))));
    let other = Layout {
        prefix: "p".to_string(),
        tenant: "tenant-b".to_string(),
    };
    let a_blob = ops.iter().find_map(|op| match op {
        Op::Put(key) if key.contains("/blobs/") => Some(key.clone()),
        _ => None,
    });
    let a_blob = a_blob.unwrap();
    let hex = a_blob.rsplit('/').next().unwrap();
    assert!(store.head(&other.blob_key(hex)).unwrap().is_none());
}

#[test]
fn second_push_uploads_only_the_changed_chunk() {
    let fix = Fixture::new(b"memory-bytes");
    let first = fix.export("snap-f1");
    let store = MemoryStore::new();
    let layout = Layout {
        prefix: String::new(),
        tenant: "t".to_string(),
    };
    push(&store, &layout, &first, &encoding(), b"k").unwrap();
    fs::write(fix.snapshot.join("memory.bin"), b"memory-BYTES").unwrap();
    let second_dir = fix.root.join("exports").join("snap-f2");
    let host = vec![
        HostFile {
            kind: BundleFileKind::Kernel,
            src: fix.kernel.clone(),
            cache_key: None,
        },
        HostFile {
            kind: BundleFileKind::BaseImage,
            src: fix.image.clone(),
            cache_key: Some(fix.image_key.clone()),
        },
    ];
    write_export(&ExportRequest {
        snapshot_dir: &fix.snapshot,
        record: &record("snap-f2"),
        export_dir: &second_dir,
        profile: &profile("AuthenticAMD", "abc"),
        host_files: &host,
        images_dir: &fix.images,
        chunk_size: DEFAULT_CHUNK_SIZE,
    })
    .unwrap();
    let outcome = push(&store, &layout, &second_dir, &encoding(), b"k").unwrap();
    assert_eq!(
        outcome.chunks_uploaded, 1,
        "skipped {}",
        outcome.chunks_skipped
    );
    assert!(outcome.chunks_skipped >= 1);
}

/// Forged CPU profile: after the mark, the store log is exactly the
/// OCI manifest GET and the config GET. No chunk GET or HEAD follows.
#[test]
fn pull_refuses_a_forged_cpu_before_any_chunk_get() {
    let fix = Fixture::new(b"memory-bytes");
    let dir = fix.export("snap-cpu");
    let store = MemoryStore::new();
    let layout = Layout {
        prefix: "p".to_string(),
        tenant: "t".to_string(),
    };
    push(&store, &layout, &dir, &encoding(), b"k").unwrap();
    let manifest_key = layout.manifest_key("snap-cpu");
    let oci = store.get(&manifest_key).unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&oci).unwrap();
    let config_digest = value["config"]["digest"].as_str().unwrap().to_string();
    let hex = config_digest.strip_prefix("sha256:").unwrap();
    let config_key = layout.blob_key(hex);
    let mut config: serde_json::Value =
        serde_json::from_slice(&store.get(&config_key).unwrap()).unwrap();
    config["cpu_profile"]["vendor"] = serde_json::Value::String("GenuineIntel".into());
    let forged = serde_json::to_vec(&config).unwrap();
    let forged_hex = hex_bytes(&Sha256::digest(&forged));
    let config_key = layout.blob_key(&forged_hex);
    store.put(&config_key, &forged).unwrap();
    value["config"]["digest"] = serde_json::json!(format!("sha256:{forged_hex}"));
    value["config"]["size"] = serde_json::json!(forged.len());
    let mac = crate::hmac::hmac_sha256(b"k", &forged).unwrap();
    value["annotations"]["test.hmac"] = serde_json::json!(hex_bytes(&mac));
    store
        .put(&manifest_key, &serde_json::to_vec(&value).unwrap())
        .unwrap();
    store.ops(); // keep the log, then clear by remembering the length
    let mark = store.ops().len();
    let dest = fix.root.join("pulled");
    let err = pull(
        &store,
        &layout,
        &encoding(),
        b"k",
        &PullRequest {
            dest: &dest,
            snapshot_id: "snap-cpu",
            local_profile: Some(&profile("AuthenticAMD", "abc")),
            images_dir: &fix.images,
            cache_dir: Some(&fix.root.join("chunks")),
            cache_limit_bytes: 64 * 1024 * 1024,
        },
    )
    .unwrap_err();
    assert!(err.contains("GenuineIntel"), "{err}");
    assert!(err.contains("AuthenticAMD"), "{err}");
    assert_eq!(
        &store.ops()[mark..],
        &[Op::Get(manifest_key), Op::Get(config_key.clone())],
        "store ops after the CPU failure must be the manifest get and the config get"
    );
}

#[test]
fn tampered_hmac_or_chunk_fails_pull() {
    let fix = Fixture::new(b"memory-bytes");
    let dir = fix.export("snap-mac");
    let store = MemoryStore::new();
    let layout = Layout {
        prefix: "p".to_string(),
        tenant: "t".to_string(),
    };
    push(&store, &layout, &dir, &encoding(), b"k").unwrap();
    let manifest_key = layout.manifest_key("snap-mac");
    let mut oci = store.get(&manifest_key).unwrap();
    oci[10] ^= 0x01;
    store.put(&manifest_key, &oci).unwrap();
    let err = pull(
        &store,
        &layout,
        &encoding(),
        b"k",
        &PullRequest {
            dest: &fix.root.join("nope"),
            snapshot_id: "snap-mac",
            local_profile: Some(&profile("AuthenticAMD", "abc")),
            images_dir: &fix.images,
            cache_dir: Some(&fix.root.join("chunks")),
            cache_limit_bytes: 1024 * 1024,
        },
    )
    .unwrap_err();
    assert!(
        err.contains("HMAC") || err.contains("parse") || err.contains("sha256"),
        "{err}"
    );
}

#[test]
fn pull_round_trip_is_byte_identical_and_skips_a_present_base_image() {
    let fix = Fixture::new(b"memory-bytes");
    let dir = fix.export("snap-rt");
    let store = MemoryStore::new();
    let layout = Layout {
        prefix: "p".to_string(),
        tenant: "t".to_string(),
    };
    push(&store, &layout, &dir, &encoding(), b"k").unwrap();
    let dest = fix.root.join("back");
    let outcome = pull(
        &store,
        &layout,
        &encoding(),
        b"k",
        &PullRequest {
            dest: &dest,
            snapshot_id: "snap-rt",
            local_profile: Some(&profile("AuthenticAMD", "abc")),
            images_dir: &fix.images,
            cache_dir: Some(&fix.root.join("chunks")),
            cache_limit_bytes: 64 * 1024 * 1024,
        },
    )
    .unwrap();
    assert_eq!(fs::read(dest.join("memory.bin")).unwrap(), b"memory-bytes");
    assert_eq!(fs::read(dest.join("disks/disk-0")).unwrap(), b"disk");
    assert!(outcome.chunks_skipped >= 1, "base image was fetched");
    verify(&store, &layout, &encoding(), b"k").unwrap();
}

#[test]
fn gc_keeps_referenced_and_young_blobs() {
    let fix = Fixture::new(b"memory-bytes");
    let dir = fix.export("snap-gc");
    let store = MemoryStore::new();
    store.set_clock(SystemTime::UNIX_EPOCH);
    let layout = Layout {
        prefix: "p".to_string(),
        tenant: "t".to_string(),
    };
    push(&store, &layout, &dir, &encoding(), b"k").unwrap();
    let old = layout.blob_key(&"ab".repeat(32));
    store.put(&old, b"stale").unwrap();
    store.set_clock(SystemTime::UNIX_EPOCH + Duration::from_secs(10_000));
    let young = layout.blob_key(&"cd".repeat(32));
    store.put(&young, b"fresh").unwrap();
    let deleted = gc(
        &store,
        &layout,
        Duration::from_secs(3600),
        SystemTime::UNIX_EPOCH + Duration::from_secs(10_000),
    )
    .unwrap();
    assert_eq!(deleted, 1);
    assert!(store.head(&old).unwrap().is_none());
    assert!(store.head(&young).unwrap().is_some());
    verify(&store, &layout, &encoding(), b"k").unwrap();
}

#[test]
fn delete_all_removes_one_tenant_and_a_pull_needs_no_cache_or_profile() {
    let fix = Fixture::new(b"memory-bytes");
    let dir = fix.export("snap-one");
    let store = MemoryStore::new();
    let layout = |tenant: &str| Layout {
        prefix: "p".to_string(),
        tenant: tenant.to_string(),
    };
    push(&store, &layout("snap-one"), &dir, &encoding(), b"k").unwrap();
    push(&store, &layout("other"), &dir, &encoding(), b"k").unwrap();
    let pulled = |tenant: &str, name: &str| {
        pull(
            &store,
            &layout(tenant),
            &encoding(),
            b"k",
            &PullRequest {
                dest: &fix.root.join(name),
                snapshot_id: "snap-one",
                local_profile: None,
                images_dir: Path::new("/nonexistent"),
                cache_dir: None,
                cache_limit_bytes: 0,
            },
        )
    };
    pulled("snap-one", "a").unwrap();
    for file in ["manifest.json", "memory.bin"] {
        assert_eq!(
            fs::read(dir.join(file)).unwrap(),
            fs::read(fix.root.join("a").join(file)).unwrap(),
            "{file}"
        );
    }
    assert!(delete_all(&store, &layout("snap-one")).unwrap() > 0);
    assert_eq!(delete_all(&store, &layout("snap-one")).unwrap(), 0);
    pulled("snap-one", "b").unwrap_err();
    pulled("other", "c").unwrap();
}

#[test]
fn push_without_a_media_type_does_not_upload() {
    let fix = Fixture::new(b"memory-bytes");
    let dir = fix.export("snap-gap");
    let store = MemoryStore::new();
    let mut encoding = encoding();
    encoding.media_type_zstd.clear();
    let err = push(
        &store,
        &Layout {
            prefix: "p".into(),
            tenant: "t".into(),
        },
        &dir,
        &encoding,
        b"k",
    )
    .unwrap_err();
    assert!(err.contains("is empty"), "{err}");
    assert!(store.ops().is_empty(), "{:?}", store.ops());
}

#[test]
fn push_without_a_tenant_does_not_touch_the_store() {
    let fix = Fixture::new(b"memory-bytes");
    let dir = fix.export("snap-tenant");
    let store = MemoryStore::new();
    let err = push(
        &store,
        &Layout {
            prefix: "p".into(),
            tenant: String::new(),
        },
        &dir,
        &encoding(),
        b"k",
    )
    .unwrap_err();
    assert!(err.contains("tenant is empty"), "{err}");
    assert!(store.ops().is_empty(), "{:?}", store.ops());
}

#[test]
fn push_records_the_encoding_in_the_config() {
    let fix = Fixture::new(b"memory-bytes");
    let dir = fix.export("snap-enc");
    let store = MemoryStore::new();
    let layout = Layout {
        prefix: "p".into(),
        tenant: "t".into(),
    };
    push(&store, &layout, &dir, &Encoding::standard(), b"k").unwrap();
    let oci = store.get(&layout.manifest_key("snap-enc")).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&oci).unwrap();
    let digest = value["config"]["digest"].as_str().unwrap();
    let hex = digest.strip_prefix("sha256:").unwrap();
    let config: serde_json::Value =
        serde_json::from_slice(&store.get(&layout.blob_key(hex)).unwrap()).unwrap();
    assert_eq!(config["zstd_level"], 3);
    assert_eq!(config["media_type_raw"], crate::MEDIA_TYPE_CHUNK);
    assert_eq!(config["media_type_zstd"], crate::MEDIA_TYPE_CHUNK_ZSTD);
    assert_eq!(config["hmac_annotation"], crate::HMAC_ANNOTATION);
    assert_eq!(config["media_type_config"], crate::MEDIA_TYPE_CONFIG);
    assert_eq!(
        value["annotations"][crate::HMAC_ANNOTATION]
            .as_str()
            .unwrap()
            .len(),
        64
    );
}

#[test]
fn cache_cap_is_twenty_percent_of_the_filesystem() {
    let dir = tmp();
    let cap = crate::cache_cap_bytes(&dir).unwrap();
    let c_path = std::ffi::CString::new(dir.as_os_str().as_bytes()).unwrap();
    // SAFETY: `libc::statvfs` is a plain C struct. Zero is a valid bit pattern.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `stat` is a valid out-pointer and `c_path` is a C string.
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    assert_eq!(rc, 0);
    let total = u128::from(stat.f_blocks) * u128::from(stat.f_frsize);
    assert_eq!(u128::from(cap), total / 5);
}

#[test]
fn incompressible_chunk_is_stored_raw() {
    let raw = vec![0x5au8; 64];
    let (stored, media) = crate::mover::encode_chunk(&raw, &encoding()).unwrap();
    assert_eq!(media, "test/zstd");
    assert!(stored.len() < raw.len());
    let (again, media) = crate::mover::encode_chunk(&stored, &encoding()).unwrap();
    assert_eq!(media, "test/raw");
    assert_eq!(again, stored);
}

#[test]
fn compare_cpu_prints_both_sides() {
    let err = compare_cpu(
        &profile("AuthenticAMD", "aa"),
        &profile("GenuineIntel", "bb"),
    )
    .unwrap_err();
    assert!(err.contains("aa") && err.contains("bb"), "{err}");
}

#[test]
fn shim_image_slot_is_exported_and_digest_is_recorded() {
    let root = tmp();
    let snapshot = root.join("snap");
    let images = root.join("images");
    fs::create_dir_all(&snapshot).unwrap();
    fs::create_dir_all(&images).unwrap();
    fs::write(snapshot.join("memory.bin"), b"memory-bytes").unwrap();
    let kernel = root.join("vmlinux");
    fs::write(&kernel, b"kernel-bytes").unwrap();
    let slot_dir = std::env::temp_dir()
        .join(format!("k7d-shim-export-{}", std::process::id()))
        .join("image-slots");
    fs::create_dir_all(&slot_dir).unwrap();
    let slot = slot_dir.join("slot-0.img");
    fs::write(&slot, b"slot-erofs-bytes").unwrap();
    let vm_state = format!(
        r#"{{"kernel_path":"{}","block_devices":[{{"host_path":"{}","readonly":true}}]}}"#,
        kernel.display(),
        slot.display()
    );
    fs::write(snapshot.join("vm_state.json"), vm_state).unwrap();

    let hosts = snapshot_host_files(&snapshot, &images).unwrap();
    let digest = plan_file(&slot, DEFAULT_CHUNK_SIZE).unwrap().sha256;
    let slot_host = hosts
        .iter()
        .find(|h| h.src == slot)
        .expect("slot host file");
    assert_eq!(slot_host.kind, BundleFileKind::BaseImage);
    assert_eq!(slot_host.cache_key.as_deref(), Some(digest.as_str()));

    let export_dir = root.join("exports").join("snap-slot");
    write_export(&ExportRequest {
        snapshot_dir: &snapshot,
        record: &record("snap-slot"),
        export_dir: &export_dir,
        profile: &profile("AuthenticAMD", "abc"),
        host_files: &hosts,
        images_dir: &images,
        chunk_size: DEFAULT_CHUNK_SIZE,
    })
    .unwrap();
    let manifest = verify_bundle(&export_dir, &profile("AuthenticAMD", "abc"), &images).unwrap();
    let recorded = manifest
        .files
        .iter()
        .find(|f| f.kind == BundleFileKind::BaseImage)
        .expect("base image in manifest");
    assert_eq!(recorded.digest, digest);
    assert_eq!(
        fs::read(export_dir.join(&recorded.path)).unwrap(),
        b"slot-erofs-bytes"
    );

    let _ = fs::remove_dir_all(slot_dir.parent().unwrap());
    let _ = fs::remove_dir_all(root);
}

/// A snapshot's own copy of an image slot ships once, as an image.
#[test]
fn a_snapshots_image_slot_is_exported_once() {
    let root = tmp();
    let snapshot = root.join("snap-kept");
    let images = root.join("images");
    fs::create_dir_all(snapshot.join("image-slots")).unwrap();
    fs::create_dir_all(&images).unwrap();
    fs::write(snapshot.join("memory.bin"), b"memory-bytes").unwrap();
    let kernel = root.join("vmlinux");
    fs::write(&kernel, b"kernel-bytes").unwrap();
    let slot = snapshot.join("image-slots/slot-2.img");
    fs::write(&slot, b"slot-bytes").unwrap();
    let vm_state = format!(
        r#"{{"kernel_path":"{}","block_devices":[{{"host_path":"{}","readonly":true}}]}}"#,
        kernel.display(),
        slot.display()
    );
    fs::write(snapshot.join("vm_state.json"), vm_state).unwrap();

    let export_dir = root.join("exports").join("snap-kept");
    let manifest = write_export(&ExportRequest {
        snapshot_dir: &snapshot,
        record: &record("snap-kept"),
        export_dir: &export_dir,
        profile: &profile("AuthenticAMD", "abc"),
        host_files: &snapshot_host_files(&snapshot, &images).unwrap(),
        images_dir: &images,
        chunk_size: DEFAULT_CHUNK_SIZE,
    })
    .unwrap();
    let digest = plan_file(&slot, DEFAULT_CHUNK_SIZE).unwrap().sha256;
    let holding: Vec<_> = manifest
        .files
        .iter()
        .filter(|f| f.digest == digest)
        .collect();
    assert_eq!(holding.len(), 1, "{holding:?}");
    assert_eq!(holding[0].kind, BundleFileKind::BaseImage);
    fs::remove_dir_all(&snapshot).unwrap();
    verify_bundle(&export_dir, &profile("AuthenticAMD", "abc"), &images).unwrap();
    let _ = fs::remove_dir_all(root);
}

#[test]
fn arbitrary_host_path_outside_cache_and_slot_is_refused() {
    let root = tmp();
    let snapshot = root.join("snap");
    let images = root.join("images");
    fs::create_dir_all(&snapshot).unwrap();
    fs::create_dir_all(&images).unwrap();
    fs::write(snapshot.join("memory.bin"), b"memory-bytes").unwrap();
    let kernel = root.join("vmlinux");
    fs::write(&kernel, b"kernel-bytes").unwrap();
    let stray = root.join("not-a-slot.img");
    fs::write(&stray, b"stray-bytes").unwrap();
    let vm_state = format!(
        r#"{{"kernel_path":"{}","block_devices":[{{"host_path":"{}","readonly":true}}]}}"#,
        kernel.display(),
        stray.display()
    );
    fs::write(snapshot.join("vm_state.json"), vm_state).unwrap();

    let err = match snapshot_host_files(&snapshot, &images) {
        Ok(_) => panic!("arbitrary host path was accepted"),
        Err(err) => err,
    };
    assert!(
        err.contains("no image-cache digest"),
        "arbitrary path must stay refused: {err}"
    );
    assert!(err.contains(&stray.display().to_string()), "{err}");

    let _ = fs::remove_dir_all(root);
}

/// Two empty slots of one size have one digest and one bundle path.
#[test]
fn identical_shim_slots_ship_once() {
    let root = tmp();
    let snapshot = root.join("snap");
    let images = root.join("images");
    fs::create_dir_all(&snapshot).unwrap();
    fs::create_dir_all(&images).unwrap();
    fs::write(snapshot.join("memory.bin"), b"memory-bytes").unwrap();
    let kernel = root.join("vmlinux");
    fs::write(&kernel, b"kernel-bytes").unwrap();
    let slot_dir = std::env::temp_dir()
        .join(format!("k7d-shim-twin-{}", std::process::id()))
        .join("image-slots");
    fs::create_dir_all(&slot_dir).unwrap();
    let slots = [slot_dir.join("slot-0.img"), slot_dir.join("slot-1.img")];
    for slot in &slots {
        fs::File::create(slot).unwrap().set_len(1 << 20).unwrap();
    }
    let vm_state = format!(
        r#"{{"kernel_path":"{}","block_devices":[{{"host_path":"{}","readonly":true}},{{"host_path":"{}","readonly":true}}]}}"#,
        kernel.display(),
        slots[0].display(),
        slots[1].display()
    );
    fs::write(snapshot.join("vm_state.json"), vm_state).unwrap();

    let hosts = snapshot_host_files(&snapshot, &images).unwrap();
    let export_dir = root.join("exports").join("snap-twin");
    let manifest = write_export(&ExportRequest {
        snapshot_dir: &snapshot,
        record: &record("snap-twin"),
        export_dir: &export_dir,
        profile: &profile("AuthenticAMD", "abc"),
        host_files: &hosts,
        images_dir: &images,
        chunk_size: DEFAULT_CHUNK_SIZE,
    })
    .unwrap();
    let digest = plan_file(&slots[0], DEFAULT_CHUNK_SIZE).unwrap().sha256;
    let bases: Vec<_> = manifest
        .files
        .iter()
        .filter(|f| f.kind == BundleFileKind::BaseImage)
        .collect();
    assert_eq!(bases.len(), 1, "{bases:?}");
    assert_eq!(bases[0].digest, digest);
    verify_bundle(&export_dir, &profile("AuthenticAMD", "abc"), &images).unwrap();

    let _ = fs::remove_dir_all(slot_dir.parent().unwrap());
    let _ = fs::remove_dir_all(root);
}

/// The slot's `/tmp` path exists only on the exporting node. The
/// export names it by digest in the image cache, and a host without it
/// verifies the bundle and installs the slot there.
#[test]
fn slot_is_named_by_digest_and_installed_where_it_is_missing() {
    let root = tmp();
    let snapshot = root.join("snap");
    let images = root.join("images");
    fs::create_dir_all(&snapshot).unwrap();
    fs::create_dir_all(&images).unwrap();
    fs::write(snapshot.join("memory.bin"), b"memory-bytes").unwrap();
    let kernel = root.join("vmlinux");
    fs::write(&kernel, b"kernel-bytes").unwrap();
    let shim = std::env::temp_dir().join(format!("k7d-shim-move-{}", std::process::id()));
    let slot = shim.join("image-slots").join("slot-0.img");
    fs::create_dir_all(slot.parent().unwrap()).unwrap();
    fs::write(&slot, b"slot-bytes").unwrap();
    let vm_state = format!(
        r#"{{"kernel_path":"{}","memory_size":8,"block_devices":[{{"host_path":"{}","readonly":true}}]}}"#,
        kernel.display(),
        slot.display()
    );
    fs::write(snapshot.join("vm_state.json"), vm_state).unwrap();
    let hosts = snapshot_host_files(&snapshot, &images).unwrap();
    let export_dir = root.join("exports").join("snap-move");
    write_export(&ExportRequest {
        snapshot_dir: &snapshot,
        record: &record("snap-move"),
        export_dir: &export_dir,
        profile: &profile("AuthenticAMD", "abc"),
        host_files: &hosts,
        images_dir: &images,
        chunk_size: DEFAULT_CHUNK_SIZE,
    })
    .unwrap();
    let digest = plan_file(&slot, DEFAULT_CHUNK_SIZE).unwrap().sha256;
    let cached = images.join(format!("{digest}.erofs"));
    let meta: serde_json::Value =
        serde_json::from_slice(&fs::read(export_dir.join("vm_state.json")).unwrap()).unwrap();
    assert_eq!(
        meta["block_devices"][0]["host_path"],
        cached.display().to_string()
    );
    assert_eq!(meta["memory_size"], 8, "other fields are kept");

    fs::remove_dir_all(&shim).unwrap();
    let manifest = verify_bundle(&export_dir, &profile("AuthenticAMD", "abc"), &images).unwrap();
    let installed = crate::install_images(&export_dir, &images, &manifest).unwrap();
    assert_eq!(installed, vec![cached.clone()]);
    assert_eq!(fs::read(&cached).unwrap(), b"slot-bytes");
    verify_bundle(&export_dir, &profile("AuthenticAMD", "abc"), &images).unwrap();
    assert!(crate::install_images(&export_dir, &images, &manifest)
        .unwrap()
        .is_empty());

    let _ = fs::remove_dir_all(root);
}

/// A cache file whose bytes are not the sha256 in its name is refused,
/// not replaced: a snapshot on this node may be using it.
#[test]
fn cache_file_with_other_bytes_is_not_replaced() {
    let fix = Fixture::new(b"memory-bytes");
    let dir = fix.export("snap-keep");
    let manifest = verify_bundle(&dir, &profile("AuthenticAMD", "abc"), &fix.images).unwrap();
    fs::write(&fix.image, b"other-bytes").unwrap();
    let err = verify_bundle(&dir, &profile("AuthenticAMD", "abc"), &fix.images).unwrap_err();
    assert!(err.contains(&fix.image.display().to_string()), "{err}");
    let err = crate::install_images(&dir, &fix.images, &manifest).unwrap_err();
    assert!(err.contains("refusing to replace"), "{err}");
    assert_eq!(fs::read(&fix.image).unwrap(), b"other-bytes");
}

/// `/tmp` is not reflink on the nodes, so this takes the copy fallback.
/// A sparse disk and an empty slot must not become fully allocated.
#[test]
fn copy_fallback_keeps_holes() {
    use std::os::unix::fs::{FileExt, MetadataExt};
    let dir = tmp();
    let len = 64u64 << 20;
    let sparse = dir.join("sparse");
    let file = fs::File::create(&sparse).unwrap();
    file.set_len(len).unwrap();
    file.write_all_at(b"head", 0).unwrap();
    file.write_all_at(b"tail", len - 4).unwrap();
    drop(file);
    let zeros = dir.join("zeros");
    fs::write(&zeros, vec![0u8; 8 << 20]).unwrap();

    for src in [&sparse, &zeros] {
        let dst = dir.join(format!(
            "{}.copy",
            src.file_name().unwrap().to_string_lossy()
        ));
        reflink_or_copy(src, &dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), fs::read(src).unwrap());
        let allocated = fs::metadata(&dst).unwrap().blocks() * 512;
        assert!(
            allocated <= 1 << 20,
            "{} copied with {allocated} bytes allocated",
            src.display()
        );
    }
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn holes_are_not_uploaded() {
    let dir = tmp();
    let path = dir.join("sparse");
    let mut file = fs::File::create(&path).unwrap();
    file.write_all(&vec![0u8; DEFAULT_CHUNK_SIZE as usize])
        .unwrap();
    file.write_all(&[0x01u8; 16]).unwrap();
    let plan = plan_file(&path, DEFAULT_CHUNK_SIZE).unwrap();
    assert!(plan.chunks[0].hole);
    assert!(!plan.chunks[1].hole);
    let _ = fs::remove_dir_all(dir);
}

/// Needs a server: `K7D_TEST_S3=http://127.0.0.1:7070`, bucket `bkt`, keys
/// `ak` and `sksksksk`.
#[cfg(feature = "net")]
#[test]
#[ignore = "needs an S3 server"]
fn an_s3_server_stores_a_bundle() {
    let mut memory = vec![0u8; 24 << 20];
    for (i, byte) in memory[4 << 20..13 << 20].iter_mut().enumerate() {
        *byte = (i * 7 + i / 251) as u8;
    }
    let fix = Fixture::new(&memory);
    let dir = fix.export("snap-s3");
    let store = crate::s3::S3Store::new(crate::s3::S3Config {
        endpoint: std::env::var("K7D_TEST_S3").expect("K7D_TEST_S3"),
        region: "us-east-1".into(),
        bucket: "bkt".into(),
        access_key: "ak".into(),
        secret_key: "sksksksk".into(),
        session_token: None,
    })
    .unwrap();
    let layout = Layout {
        prefix: "p".into(),
        tenant: "snap-s3".into(),
    };
    push(&store, &layout, &dir, &Encoding::standard(), b"hmackey").unwrap();
    verify(&store, &layout, &Encoding::standard(), b"hmackey").unwrap();
}

/// A sandbox's writable disk is 8 GiB with a few MiB of data. Its holes are
/// neither read nor hashed.
#[test]
fn a_mostly_empty_disk_is_planned_and_checked_quickly() {
    let dir = tmp();
    let path = dir.join("scratch.img");
    let file = std::fs::File::create(&path).unwrap();
    file.set_len(8 << 30).unwrap();
    std::os::unix::fs::FileExt::write_all_at(&file, b"data", 5 << 30).unwrap();
    let began = std::time::Instant::now();
    let plan = crate::chunk::plan_sparse(&path, DEFAULT_CHUNK_SIZE).unwrap();
    for chunk in &plan.chunks {
        crate::chunk::check_span(&path, chunk).unwrap();
    }
    assert!(began.elapsed().as_secs() < 2, "{:?}", began.elapsed());
    assert_eq!(plan.chunks.iter().filter(|c| !c.hole).count(), 1);
    std::os::unix::fs::FileExt::write_all_at(&file, b"more", 1 << 30).unwrap();
    let again = crate::chunk::plan_sparse(&path, DEFAULT_CHUNK_SIZE).unwrap();
    assert_ne!(again.sha256, plan.sha256);
    let hole = plan.chunks.iter().find(|c| c.offset == 1 << 30).unwrap();
    assert!(crate::chunk::check_span(&path, hole).is_err());
    fs::remove_dir_all(&dir).unwrap();
}
