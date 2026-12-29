//! Snapshot bundles.
//!
//! Decided there, and implemented here: an OCI artifact of type
//! [`k7d_proto::bundle::ARTIFACT_TYPE`], fixed-offset chunks (4 MiB by
//! default, 4..=16 MiB), all-zero and sparse holes omitted, keyframes
//! shipped as a full `memory.bin` with no `delta.pack`, and a mover
//! that uploads only missing chunks inside one tenant.
//!
//! The shared format is zstd level [`k7d_proto::bundle::ZSTD_LEVEL`],
//! chunk media types [`k7d_proto::bundle::MEDIA_TYPE_CHUNK`] and
//! [`k7d_proto::bundle::MEDIA_TYPE_CHUNK_ZSTD`], and HMAC annotation
//! [`k7d_proto::bundle::HMAC_ANNOTATION`]. A flag overrides one of
//! those, and the uploaded config records the values that were used.
//! The chunk cache defaults to [`k7d_proto::bundle::CACHE_CAP_PERCENT`]
//! percent of the filesystem that holds it.

#![warn(clippy::undocumented_unsafe_blocks)]

pub mod chunk;
pub mod cpu;
pub mod export;
pub mod hmac;
pub mod mover;
pub mod store;

#[cfg(feature = "net")]
pub mod oci;
#[cfg(feature = "net")]
pub mod s3;

pub use export::{
    install_images, reflink_or_copy, snapshot_host_files, verify_bundle, write_export,
    ExportRequest, HostFile,
};
pub use k7d_proto::bundle::{
    check_chunk_size, BundleFile, BundleFileKind, BundleManifest, ChunkRecord, CpuProfile, Virt,
    ARTIFACT_TYPE, CACHE_CAP_PERCENT, CHUNK_CACHE_ROOT, CPU_PROFILE_PATH, DEFAULT_CHUNK_SIZE,
    EXPORT_ROOT, HMAC_ANNOTATION, IMAGES_DIR, MAX_CHUNK_SIZE, MEDIA_TYPE_CHUNK,
    MEDIA_TYPE_CHUNK_ZSTD, MEDIA_TYPE_CONFIG, MIN_CHUNK_SIZE, SCHEMA_VERSION, ZSTD_LEVEL,
};
pub use mover::{
    cache_cap_bytes, delete_all, gc, pull, push, verify, Encoding, Layout, PullOutcome,
    PullRequest, PushOutcome,
};
pub use store::{BlobStore, MemoryStore};

#[cfg(test)]
mod tests;
