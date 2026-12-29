//! Export bundle config.
//!
//! This is the config blob of an OCI artifact whose `artifactType` is
//! [`ARTIFACT_TYPE`]. The chunk size, the hole record, and the digests
//! are the ones that section already named. The zstd level, the chunk
//! media types, and the HMAC annotation are the values decided for a
//! single shared format; a caller may override them, and the manifest
//! records the values that were used.

use serde::{Deserialize, Serialize};

use crate::guest::Backend;
use crate::snapshot::SnapshotRecord;

/// `artifactType` of a snapshot bundle.
pub const ARTIFACT_TYPE: &str = "application/vnd.katakate.k7d.snapshot.v1";

/// Config `schema_version`. The `v1` of [`ARTIFACT_TYPE`]. Any other
/// value is refused.
pub const SCHEMA_VERSION: u32 = 1;

/// Default fixed-offset chunk size: 4 MiB.
pub const DEFAULT_CHUNK_SIZE: u64 = 4 * 1024 * 1024;

/// Smallest accepted chunk size: 4 MiB.
pub const MIN_CHUNK_SIZE: u64 = 4 * 1024 * 1024;

/// Largest accepted chunk size: 16 MiB.
pub const MAX_CHUNK_SIZE: u64 = 16 * 1024 * 1024;

/// Where the daemon writes an export view.
pub const EXPORT_ROOT: &str = "/var/lib/k7d/exports";

/// Node-local chunk cache, one directory per tenant.
pub const CHUNK_CACHE_ROOT: &str = "/var/lib/k7d/chunks";

/// Erofs image cache. The base-image digest is the cache key under here.
pub const IMAGES_DIR: &str = "/var/lib/k7d/images";

/// Host CPU profile the mover reads without opening the control socket.
pub const CPU_PROFILE_PATH: &str = "/run/k7d/cpu_profile.json";

/// zstd level used when the caller does not override it.
pub const ZSTD_LEVEL: i32 = 3;

/// `mediaType` of a chunk stored uncompressed.
pub const MEDIA_TYPE_CHUNK: &str = "application/vnd.k7d.chunk.v1";

/// `mediaType` of a chunk zstd shrank.
pub const MEDIA_TYPE_CHUNK_ZSTD: &str = "application/vnd.k7d.chunk.v1+zstd";

/// OCI manifest annotation whose value is the hex HMAC-SHA256 of the
/// config blob.
pub const HMAC_ANNOTATION: &str = "org.k7d.bundle.hmac";

/// `mediaType` of the config descriptor. This is the OCI image spec's
/// config type, not a k7d type.
pub const MEDIA_TYPE_CONFIG: &str = "application/vnd.oci.image.config.v1+json";

/// Default chunk-cache cap: this percent of the filesystem that holds
/// the cache. A flag may pass a byte count instead.
pub const CACHE_CAP_PERCENT: u64 = 20;

/// `virt` in a [`CpuProfile`]: `metal` or `nested`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Virt {
    /// The host is not itself a guest.
    Metal,
    /// The host CPUID hypervisor bit is set.
    Nested,
}

/// Host CPU profile recorded in a bundle and in [`CPU_PROFILE_PATH`].
///
/// Compares `vendor` and `cpuid_hash` for exact equality.
/// AMD and Intel never match. The other fields are part of the profile
/// the error prints; they are not a second, quieter match rule.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuProfile {
    /// CPUID vendor string (`GenuineIntel`, `AuthenticAMD`, …).
    pub vendor: String,
    /// Display family.
    pub family: u32,
    /// Display model.
    pub model: u32,
    /// Stepping.
    pub stepping: u32,
    /// Hex sha256 of the guest-visible CPUID leaves and the XSAVE mask,
    /// after host APIC ids are cleared: leaf 1 `ebx` bits 31:24, leaf
    /// `0xB` and `0x1F` `edx`, and leaf `0x8000001E` `eax` and `ebx`.
    /// The preimage is not named by the spec; `k7d-bundle` documents the
    /// bytes it hashes.
    pub cpuid_hash: String,
    /// KVM capabilities this host reported, ascending.
    pub kvm_capabilities: Vec<u32>,
    /// `metal` or `nested`.
    pub virt: Virt,
}

/// What a file in the bundle is.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BundleFileKind {
    /// A file from the snapshot directory (memory, device state, a
    /// writable disk). Never a `delta.pack`.
    Snapshot,
    /// Guest kernel. `digest` is the sha256 of the file.
    Kernel,
    /// Guest initrd. `digest` is the sha256 of the file.
    Initrd,
    /// Erofs image. `digest` is the sha256 of its bytes, and
    /// [`IMAGES_DIR`]`/<digest>.erofs` is its name on import.
    BaseImage,
    /// Docker payload. `digest` is the sha256 of its bytes, and
    /// [`IMAGES_DIR`]`/docker-payload-<digest>.erofs` is its name on
    /// import.
    DockerPayload,
}

/// One fixed-offset piece of a [`BundleFile`].
///
/// A hole is `{offset, len, hole: true}` and has no digest, because
/// those bytes are not stored.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkRecord {
    /// Byte offset in the file.
    pub offset: u64,
    /// Length. The last chunk of a file may be shorter than the bundle's
    /// chunk size.
    pub len: u64,
    /// All-zero, or a sparse hole. Never uploaded.
    pub hole: bool,
    /// Hex sha256 of the uncompressed bytes. Absent when `hole` is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uncompressed_sha256: Option<String>,
}

/// One file the bundle describes.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleFile {
    /// Role of the file.
    pub kind: BundleFileKind,
    /// Path relative to the export directory. Not an absolute host path.
    pub path: String,
    /// File digest. Meaning depends on [`BundleFileKind`].
    pub digest: String,
    /// Fixed-offset chunks covering the file from offset 0 with no gaps.
    pub chunks: Vec<ChunkRecord>,
}

/// k7d manifest JSON: the OCI config blob.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleManifest {
    /// [`SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Part A snapshot id (`snap-` + hex).
    pub snapshot_id: String,
    /// Fixed-offset chunk size, 4 MiB to 16 MiB.
    pub chunk_size: u64,
    /// Host profile at export.
    pub cpu_profile: CpuProfile,
    /// Engine that wrote the snapshot. Import refuses the other one.
    pub backend: Backend,
    /// The Part A record, registered again on import under the same id.
    pub record: SnapshotRecord,
    /// Payload files, snapshot files first, then kernel, initrd, images.
    pub files: Vec<BundleFile>,
    /// zstd level used for chunks that shrank. A chunk that did not
    /// shrink is raw; this level was still the one passed to zstd.
    pub zstd_level: i32,
    /// `mediaType` of a raw chunk.
    pub media_type_raw: String,
    /// `mediaType` of a zstd chunk.
    pub media_type_zstd: String,
    /// Annotation on the OCI manifest that carries the HMAC.
    pub hmac_annotation: String,
    /// `mediaType` of this config blob in the OCI manifest.
    pub media_type_config: String,
}

/// Refuse a chunk size outside the spec's 4 MiB..=16 MiB range.
pub fn check_chunk_size(chunk_size: u64) -> Result<(), String> {
    if (MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        Ok(())
    } else {
        Err(format!(
            "chunk size {chunk_size} is outside 4 MiB..=16 MiB ({MIN_CHUNK_SIZE}..={MAX_CHUNK_SIZE})"
        ))
    }
}
