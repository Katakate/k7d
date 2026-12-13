//! Snapshot-bundle checks that do not need KVM: holes, digests, HMAC,
//! CPU refusal before a chunk download, and a second push uploading
//! only the chunk that changed.

use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use k7d_proto::bundle::{BundleFileKind, CpuProfile, Virt, DEFAULT_CHUNK_SIZE};
use k7d_proto::guest::Backend;
use k7d_proto::snapshot::SnapshotRecord;
use sha2::{Digest, Sha256};

use crate::chunk::plan_file;
use crate::cpu::{compare_cpu, hex_bytes};
use crate::export::{verify_bundle, write_export, ExportRequest, HostFile};
use crate::mover::{gc, pull, push, verify, Encoding, Layout, PullRequest};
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
        let image = images.join("rootkey.erofs");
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
                cache_key: Some("rootkey".to_string()),
            },
        ];
        write_export(&ExportRequest {
            snapshot_dir: &self.snapshot,
            record: &rec,
            export_dir: &export_dir,
            profile: &profile("AuthenticAMD", "abc"),
            host_files: &host,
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
    let again = write_export(&ExportRequest {
        snapshot_dir: &fix.snapshot,
        record: &record("snap-aa"),
        export_dir: &dir,
        profile: &profile("AuthenticAMD", "abc"),
        host_files: &[],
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
            cache_key: Some("rootkey".to_string()),
        },
    ];
    write_export(&ExportRequest {
        snapshot_dir: &fix.snapshot,
        record: &record("snap-f2"),
        export_dir: &second_dir,
        profile: &profile("AuthenticAMD", "abc"),
        host_files: &host,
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
            local_profile: &profile("AuthenticAMD", "abc"),
            images_dir: &fix.images,
            cache_dir: &fix.root.join("chunks"),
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
            local_profile: &profile("AuthenticAMD", "abc"),
            images_dir: &fix.images,
            cache_dir: &fix.root.join("chunks"),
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
            local_profile: &profile("AuthenticAMD", "abc"),
            images_dir: &fix.images,
            cache_dir: &fix.root.join("chunks"),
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
