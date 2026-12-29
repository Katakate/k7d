//! `push`, `pull`, `gc`, and `verify` against a [`BlobStore`].
//!
//! Object keys are the tenant-scoped layout written down for the mover
//! (`{prefix}/tenants/{tenant}/blobs/sha256/{digest}` and
//! `…/manifests/{snapshot}`). This module does not derive HMAC keys,
//! require SSE, or encrypt chunks. Those are Part D2.
//!
//! The OCI manifest is uploaded last. Chunk bytes are fetched only
//! after the config's CPU profile matches the local one.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::{Duration, SystemTime};

use k7d_proto::bundle::{
    BundleFile, BundleFileKind, BundleManifest, CpuProfile, ARTIFACT_TYPE, CACHE_CAP_PERCENT,
    HMAC_ANNOTATION, MEDIA_TYPE_CHUNK, MEDIA_TYPE_CHUNK_ZSTD, MEDIA_TYPE_CONFIG, ZSTD_LEVEL,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::chunk::read_span;
use crate::cpu::{compare_cpu, hex_bytes};
use crate::export::{self, image_cache_path};
use crate::hmac::{hmac_sha256, verify_hmac_hex};
use crate::store::{BlobInfo, BlobStore};

/// OCI image manifest media type. This is the OCI image spec, not a
/// k7d type. The artifact type is [`ARTIFACT_TYPE`].
const OCI_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";

/// zstd level and the media types written into the bundle config.
///
/// [`Encoding::standard`] is the shared format. A caller may override
/// a field; the uploaded config records the values that were used.
#[derive(Clone)]
pub struct Encoding {
    /// zstd level passed to the compressor. A chunk that does not
    /// shrink is stored raw.
    pub zstd_level: i32,
    /// `mediaType` of the config blob.
    pub media_type_config: String,
    /// `mediaType` of a chunk zstd actually shrank.
    pub media_type_zstd: String,
    /// `mediaType` of a chunk stored raw.
    pub media_type_raw: String,
    /// Annotation on the OCI manifest whose value is the hex HMAC.
    pub hmac_annotation: String,
}

impl Encoding {
    /// The shared format: zstd level 3 and the decided media types.
    pub fn standard() -> Self {
        Self {
            zstd_level: ZSTD_LEVEL,
            media_type_config: MEDIA_TYPE_CONFIG.to_string(),
            media_type_zstd: MEDIA_TYPE_CHUNK_ZSTD.to_string(),
            media_type_raw: MEDIA_TYPE_CHUNK.to_string(),
            hmac_annotation: HMAC_ANNOTATION.to_string(),
        }
    }

    /// Refuse an empty override, level 0, or two chunk types that match.
    pub fn check(&self) -> Result<(), String> {
        let fields = [
            ("OCI config mediaType", self.media_type_config.as_str()),
            ("zstd chunk mediaType", self.media_type_zstd.as_str()),
            ("raw chunk mediaType", self.media_type_raw.as_str()),
            ("HMAC annotation key", self.hmac_annotation.as_str()),
        ];
        for (name, value) in fields {
            if value.is_empty() {
                return Err(format!("{name} is empty"));
            }
        }
        if self.zstd_level == 0 {
            return Err("zstd level 0 is not a level; the format uses 3".into());
        }
        if self.media_type_raw == self.media_type_zstd {
            return Err(
                "zstd and raw chunk media types are the same, so a layer cannot say which it is"
                    .into(),
            );
        }
        Ok(())
    }
}

/// Tenant-scoped object layout.
pub struct Layout {
    /// Leading key prefix. May be empty.
    pub prefix: String,
    /// Tenant name. Empty is refused: dedup does not cross tenants.
    pub tenant: String,
}

impl Layout {
    /// Refuse a missing tenant before any object key is built.
    ///
    /// Dedup is per tenant. A push with no tenant would store blobs
    /// that a later tenant scope could not attribute.
    pub fn require_tenant(&self) -> Result<(), String> {
        if self.tenant.is_empty() {
            return Err("tenant is empty; dedup scope is per tenant".into());
        }
        if self.tenant.contains('/') || self.prefix.contains("//") {
            return Err(format!(
                "tenant {:?} or prefix {:?} is not a single path segment",
                self.tenant, self.prefix
            ));
        }
        Ok(())
    }

    fn root(&self) -> String {
        let prefix = self.prefix.trim_matches('/');
        if prefix.is_empty() {
            format!("tenants/{}", self.tenant)
        } else {
            format!("{prefix}/tenants/{}", self.tenant)
        }
    }

    /// Blob object key.
    pub fn blob_key(&self, digest_hex: &str) -> String {
        format!("{}/blobs/sha256/{digest_hex}", self.root())
    }

    /// Manifest object key. Uploaded last.
    pub fn manifest_key(&self, snapshot_id: &str) -> String {
        format!("{}/manifests/{snapshot_id}", self.root())
    }

    fn blob_prefix(&self) -> String {
        format!("{}/blobs/sha256/", self.root())
    }

    fn manifest_prefix(&self) -> String {
        format!("{}/manifests/", self.root())
    }
}

/// Counts from [`push`].
#[derive(Debug)]
pub struct PushOutcome {
    /// Chunk blobs uploaded.
    pub chunks_uploaded: u64,
    /// Chunk blobs already present in this tenant.
    pub chunks_skipped: u64,
    /// All-zero or sparse chunks, which are not stored.
    pub holes: u64,
}

/// Counts from [`pull`].
#[derive(Debug)]
pub struct PullOutcome {
    /// Chunk blobs downloaded.
    pub chunks_fetched: u64,
    /// Chunk blobs found in the tenant cache or already on the node
    /// as a base image.
    pub chunks_skipped: u64,
}

/// What [`pull`] reads besides the store.
pub struct PullRequest<'a> {
    /// Directory to write the flattened view into.
    pub dest: &'a Path,
    /// Snapshot id, the manifest object name.
    pub snapshot_id: &'a str,
    /// Profile of this node, compared before any chunk download. `None`
    /// leaves the comparison to `snapshot_import`.
    pub local_profile: Option<&'a CpuProfile>,
    /// `/var/lib/k7d/images`, or a test stand-in.
    pub images_dir: &'a Path,
    /// `/var/lib/k7d/chunks`, or a test stand-in. `None` keeps no copy
    /// of the chunks.
    pub cache_dir: Option<&'a Path>,
    /// Cap on the tenant cache. Zero is refused.
    pub cache_limit_bytes: u64,
}

/// Upload `dir`'s bundle. The manifest object is the last put.
///
/// An empty `layout.tenant` is refused before any store operation.
pub fn push(
    store: &dyn BlobStore,
    layout: &Layout,
    dir: &Path,
    encoding: &Encoding,
    hmac_key: &[u8],
) -> Result<PushOutcome, String> {
    layout.require_tenant()?;
    encoding.check()?;
    if hmac_key.is_empty() {
        return Err("HMAC key is empty".into());
    }
    let (_on_disk, mut manifest) = export::read_manifest(dir)?;
    manifest.zstd_level = encoding.zstd_level;
    manifest.media_type_raw = encoding.media_type_raw.clone();
    manifest.media_type_zstd = encoding.media_type_zstd.clone();
    manifest.hmac_annotation = encoding.hmac_annotation.clone();
    manifest.media_type_config = encoding.media_type_config.clone();
    let config = export::rewrite_manifest(dir, &manifest)?;
    if manifest.snapshot_id.is_empty() {
        return Err("bundle has an empty snapshot_id".into());
    }
    let mut uploaded = 0u64;
    let mut skipped = 0u64;
    let mut holes = 0u64;
    let mut layers = Vec::new();
    for file in &manifest.files {
        let path = dir.join(&file.path);
        for chunk in &file.chunks {
            if chunk.hole {
                holes += 1;
                continue;
            }
            let raw = read_span(&path, chunk.offset, chunk.len)?;
            let expect = chunk.uncompressed_sha256.as_deref().ok_or_else(|| {
                format!(
                    "{} offset {} has no uncompressed sha256",
                    file.path, chunk.offset
                )
            })?;
            let got = hex_bytes(&Sha256::digest(&raw));
            if got != expect {
                return Err(format!(
                    "{} offset {}: uncompressed sha256 {got} != {expect}",
                    file.path, chunk.offset
                ));
            }
            let (stored, media) = encode_chunk(&raw, encoding)?;
            let digest = sha256_hex(&stored);
            let key = layout.blob_key(&digest);
            if store.head(&key)?.is_some() {
                skipped += 1;
            } else {
                store.put(&key, &stored)?;
                uploaded += 1;
            }
            layers.push(OciDescriptor {
                media_type: media,
                digest: format!("sha256:{digest}"),
                size: stored.len() as u64,
            });
        }
    }
    let config_digest = sha256_hex(&config);
    let config_key = layout.blob_key(&config_digest);
    if store.head(&config_key)?.is_none() {
        store.put(&config_key, &config)?;
    }
    let mac = hex_bytes(&hmac_sha256(hmac_key, &config)?);
    let mut annotations = BTreeMap::new();
    annotations.insert(encoding.hmac_annotation.clone(), mac);
    let oci = OciManifest {
        schema_version: 2,
        media_type: OCI_MANIFEST_MEDIA_TYPE.to_string(),
        artifact_type: ARTIFACT_TYPE.to_string(),
        config: OciDescriptor {
            media_type: encoding.media_type_config.clone(),
            digest: format!("sha256:{config_digest}"),
            size: config.len() as u64,
        },
        layers,
        annotations,
    };
    let oci_bytes = serde_json::to_vec(&oci).map_err(|e| format!("serialize OCI manifest: {e}"))?;
    store.put(&layout.manifest_key(&manifest.snapshot_id), &oci_bytes)?;
    Ok(PushOutcome {
        chunks_uploaded: uploaded,
        chunks_skipped: skipped,
        holes,
    })
}

/// Download a bundle into `req.dest`.
///
/// The manifest and the config are fetched first. A CPU mismatch
/// returns before any chunk `get`.
pub fn pull(
    store: &dyn BlobStore,
    layout: &Layout,
    encoding: &Encoding,
    hmac_key: &[u8],
    req: &PullRequest<'_>,
) -> Result<PullOutcome, String> {
    layout.require_tenant()?;
    encoding.check()?;
    if hmac_key.is_empty() {
        return Err("HMAC key is empty".into());
    }
    if req.cache_dir.is_some() && req.cache_limit_bytes == 0 {
        return Err(
            "cache_limit_bytes is 0; the default cap is 20% of the filesystem, and an explicit 0 is refused"
                .into(),
        );
    }
    let oci_bytes = store.get(&layout.manifest_key(req.snapshot_id))?;
    let oci: OciManifest =
        serde_json::from_slice(&oci_bytes).map_err(|e| format!("parse OCI manifest: {e}"))?;
    if oci.artifact_type != ARTIFACT_TYPE {
        return Err(format!(
            "artifactType {} != {ARTIFACT_TYPE}",
            oci.artifact_type
        ));
    }
    let config = fetch_checked(store, layout, &oci.config)?;
    let mac = oci
        .annotations
        .get(&encoding.hmac_annotation)
        .ok_or_else(|| {
            format!(
                "OCI manifest has no HMAC annotation {:?}",
                encoding.hmac_annotation
            )
        })?;
    verify_hmac_hex(hmac_key, &config, mac)?;
    let manifest: BundleManifest =
        serde_json::from_slice(&config).map_err(|e| format!("parse bundle config: {e}"))?;
    require_recorded(encoding, &manifest)?;
    if manifest.snapshot_id != req.snapshot_id {
        return Err(format!(
            "config snapshot_id {} != requested {}",
            manifest.snapshot_id, req.snapshot_id
        ));
    }
    if let Some(local) = req.local_profile {
        compare_cpu(local, &manifest.cpu_profile)?;
    }
    if req.dest.exists() {
        return Err(format!("import dir {} already exists", req.dest.display()));
    }
    fs::create_dir_all(req.dest).map_err(|e| format!("create {}: {e}", req.dest.display()))?;
    let mut fetched = 0u64;
    let mut skipped = 0u64;
    let mut layer_i = 0usize;
    for file in &manifest.files {
        if local_image_matches(req.images_dir, file)? {
            let stored = file.chunks.iter().filter(|c| !c.hole).count() as u64;
            skipped += stored;
            layer_i += stored as usize;
            continue;
        }
        let path = req.dest.join(&file.path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
        let len = file.chunks.iter().map(|c| c.len).sum();
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| format!("create {}: {e}", path.display()))?;
        out.set_len(len)
            .map_err(|e| format!("set_len {}: {e}", path.display()))?;
        for chunk in &file.chunks {
            if chunk.hole {
                continue;
            }
            let descriptor = oci.layers.get(layer_i).ok_or_else(|| {
                format!("OCI manifest has fewer layers than stored chunks (need layer {layer_i})")
            })?;
            layer_i += 1;
            let digest_hex = digest_hex(&descriptor.digest)?;
            let cached = req
                .cache_dir
                .map(|dir| cache_path(dir, &layout.tenant, digest_hex));
            let stored = match cached {
                Some(path) if path.is_file() && sha256_file(&path)? == digest_hex => {
                    skipped += 1;
                    fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?
                }
                _ => {
                    let bytes = fetch_checked(store, layout, descriptor)?;
                    if let Some(dir) = req.cache_dir {
                        remember_cache(
                            dir,
                            &layout.tenant,
                            digest_hex,
                            &bytes,
                            req.cache_limit_bytes,
                        )?;
                    }
                    fetched += 1;
                    bytes
                }
            };
            let raw = decode_chunk(&stored, &descriptor.media_type, encoding)?;
            let expect = chunk.uncompressed_sha256.as_deref().ok_or_else(|| {
                format!(
                    "{} offset {} has no uncompressed sha256",
                    file.path, chunk.offset
                )
            })?;
            let got = hex_bytes(&Sha256::digest(&raw));
            if got != expect {
                return Err(format!(
                    "{} offset {}: uncompressed sha256 {got} != {expect}",
                    file.path, chunk.offset
                ));
            }
            out.seek(SeekFrom::Start(chunk.offset))
                .map_err(|e| format!("seek {}: {e}", path.display()))?;
            out.write_all(&raw)
                .map_err(|e| format!("write {}: {e}", path.display()))?;
        }
        let _ = file.kind;
    }
    if layer_i != oci.layers.len() {
        return Err(format!(
            "OCI manifest has {} layers but the config stored {layer_i} chunks",
            oci.layers.len()
        ));
    }
    let manifest_path = req.dest.join("manifest.json");
    fs::write(&manifest_path, &config)
        .map_err(|e| format!("write {}: {e}", manifest_path.display()))?;
    Ok(PullOutcome {
        chunks_fetched: fetched,
        chunks_skipped: skipped,
    })
}

/// Delete unreferenced blobs in the tenant older than `grace`.
///
/// Manifests are the mark set. A blob that is not older than `grace`
/// stays, even when nothing references it.
pub fn gc(
    store: &dyn BlobStore,
    layout: &Layout,
    grace: Duration,
    now: SystemTime,
) -> Result<u64, String> {
    layout.require_tenant()?;
    let marked = marked_digests(store, layout)?;
    let mut deleted = 0u64;
    for key in store.list(&layout.blob_prefix())? {
        let hex = key
            .rsplit('/')
            .next()
            .ok_or_else(|| format!("blob key {key} has no digest"))?;
        if marked.contains(hex) {
            continue;
        }
        let info = store
            .head(&key)?
            .ok_or_else(|| format!("listed blob {key} disappeared"))?;
        if is_older(&info, now, grace)? {
            store.delete(&key)?;
            deleted += 1;
        }
    }
    Ok(deleted)
}

/// Delete everything the tenant stores, manifests first, so that an
/// interrupted call leaves no manifest that names a deleted blob.
pub fn delete_all(store: &dyn BlobStore, layout: &Layout) -> Result<u64, String> {
    layout.require_tenant()?;
    let mut deleted = 0u64;
    for prefix in [layout.manifest_prefix(), layout.blob_prefix()] {
        for key in store.list(&prefix)? {
            store.delete(&key)?;
            deleted += 1;
        }
    }
    Ok(deleted)
}

/// Every manifest's config and layers exist. Also checks each config's HMAC.
pub fn verify(
    store: &dyn BlobStore,
    layout: &Layout,
    encoding: &Encoding,
    hmac_key: &[u8],
) -> Result<(), String> {
    layout.require_tenant()?;
    encoding.check()?;
    if hmac_key.is_empty() {
        return Err("HMAC key is empty".into());
    }
    let manifests = store.list(&layout.manifest_prefix())?;
    if manifests.is_empty() {
        return Err(format!(
            "tenant {} has no manifests under {}",
            layout.tenant,
            layout.manifest_prefix()
        ));
    }
    for key in manifests {
        let bytes = store.get(&key)?;
        let oci: OciManifest =
            serde_json::from_slice(&bytes).map_err(|e| format!("parse {key}: {e}"))?;
        let config = fetch_checked(store, layout, &oci.config)?;
        let mac = oci
            .annotations
            .get(&encoding.hmac_annotation)
            .ok_or_else(|| format!("{key} has no HMAC annotation"))?;
        verify_hmac_hex(hmac_key, &config, mac).map_err(|err| format!("{key}: {err}"))?;
        let manifest: BundleManifest =
            serde_json::from_slice(&config).map_err(|e| format!("parse {key}: {e}"))?;
        require_recorded(encoding, &manifest).map_err(|err| format!("{key}: {err}"))?;
        for layer in &oci.layers {
            let digest_hex = digest_hex(&layer.digest)?;
            let blob = layout.blob_key(digest_hex);
            if store.head(&blob)?.is_none() {
                return Err(format!(
                    "{key} references {digest_hex}, which is not in the tenant"
                ));
            }
        }
    }
    Ok(())
}

fn marked_digests(store: &dyn BlobStore, layout: &Layout) -> Result<BTreeSet<String>, String> {
    let mut marked = BTreeSet::new();
    for key in store.list(&layout.manifest_prefix())? {
        let bytes = store.get(&key)?;
        let oci: OciManifest =
            serde_json::from_slice(&bytes).map_err(|e| format!("parse {key}: {e}"))?;
        marked.insert(digest_hex(&oci.config.digest)?.to_string());
        for layer in &oci.layers {
            marked.insert(digest_hex(&layer.digest)?.to_string());
        }
    }
    Ok(marked)
}

fn require_recorded(encoding: &Encoding, manifest: &BundleManifest) -> Result<(), String> {
    let same = manifest.zstd_level == encoding.zstd_level
        && manifest.media_type_config == encoding.media_type_config
        && manifest.media_type_zstd == encoding.media_type_zstd
        && manifest.media_type_raw == encoding.media_type_raw
        && manifest.hmac_annotation == encoding.hmac_annotation;
    if same {
        return Ok(());
    }
    Err(format!(
        "bundle records zstd level {}, media types {} / {}, config {}, annotation {}; this command used level {}, {} / {}, {}, {}",
        manifest.zstd_level,
        manifest.media_type_zstd,
        manifest.media_type_raw,
        manifest.media_type_config,
        manifest.hmac_annotation,
        encoding.zstd_level,
        encoding.media_type_zstd,
        encoding.media_type_raw,
        encoding.media_type_config,
        encoding.hmac_annotation
    ))
}

/// `{CACHE_CAP_PERCENT}` percent of the filesystem that holds `path`.
///
/// This is a property of the node, not a field of the bundle.
///
/// # Errors
///
/// `statvfs` failure, a zero-sized filesystem, or a cap that does not
/// fit in `u64`.
pub fn cache_cap_bytes(path: &Path) -> Result<u64, String> {
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("{} contains a NUL", path.display()))?;
    // SAFETY: `libc::statvfs` is a plain C struct. Zero is a valid bit pattern.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `stat` is a valid out-pointer and `c_path` is a C string.
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(format!(
            "statvfs {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    if stat.f_blocks == 0 || stat.f_frsize == 0 {
        return Err(format!(
            "statvfs {} reported a filesystem of size 0",
            path.display()
        ));
    }
    let total = u128::from(stat.f_blocks) * u128::from(stat.f_frsize);
    let cap = total * u128::from(CACHE_CAP_PERCENT) / 100;
    u64::try_from(cap).map_err(|_| format!("cache cap {cap} does not fit in u64"))
}

fn is_older(info: &BlobInfo, now: SystemTime, grace: Duration) -> Result<bool, String> {
    match now.duration_since(info.modified) {
        Ok(age) => Ok(age > grace),
        Err(_) => Ok(false),
    }
}

fn local_image_matches(images_dir: &Path, file: &BundleFile) -> Result<bool, String> {
    if !matches!(
        file.kind,
        BundleFileKind::BaseImage | BundleFileKind::DockerPayload
    ) {
        return Ok(false);
    }
    let path = image_cache_path(images_dir, file);
    let path = if path.is_file() {
        path
    } else {
        let spec = images_dir.join(&file.digest);
        if spec.is_file() {
            spec
        } else {
            return Ok(false);
        }
    };
    for chunk in &file.chunks {
        if let Err(err) = crate::chunk::check_span(&path, chunk) {
            return Err(format!(
                "local image {} does not match the bundle: {err}",
                path.display()
            ));
        }
    }
    Ok(true)
}

fn fetch_checked(
    store: &dyn BlobStore,
    layout: &Layout,
    desc: &OciDescriptor,
) -> Result<Vec<u8>, String> {
    let hex = digest_hex(&desc.digest)?;
    let bytes = store.get(&layout.blob_key(hex))?;
    if bytes.len() as u64 != desc.size {
        return Err(format!(
            "blob {hex} is {} bytes, descriptor says {}",
            bytes.len(),
            desc.size
        ));
    }
    let got = sha256_hex(&bytes);
    if got != hex {
        return Err(format!("blob {hex} sha256 is {got}"));
    }
    Ok(bytes)
}

pub(crate) fn encode_chunk(raw: &[u8], encoding: &Encoding) -> Result<(Vec<u8>, String), String> {
    let compressed = zstd::stream::encode_all(raw, encoding.zstd_level)
        .map_err(|e| format!("zstd level {}: {e}", encoding.zstd_level))?;
    if compressed.len() < raw.len() {
        Ok((compressed, encoding.media_type_zstd.clone()))
    } else {
        Ok((raw.to_vec(), encoding.media_type_raw.clone()))
    }
}

fn decode_chunk(stored: &[u8], media_type: &str, encoding: &Encoding) -> Result<Vec<u8>, String> {
    if media_type == encoding.media_type_zstd {
        zstd::stream::decode_all(stored).map_err(|e| format!("zstd decode: {e}"))
    } else if media_type == encoding.media_type_raw {
        Ok(stored.to_vec())
    } else {
        Err(format!(
            "layer media type {media_type:?} is neither the zstd type nor the raw type"
        ))
    }
}

fn remember_cache(
    cache_dir: &Path,
    tenant: &str,
    digest_hex: &str,
    bytes: &[u8],
    limit: u64,
) -> Result<(), String> {
    if bytes.len() as u64 > limit {
        return Err(format!(
            "chunk {digest_hex} is {} bytes, over the cache cap {limit}",
            bytes.len()
        ));
    }
    let dir = cache_dir.join(tenant);
    fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let path = dir.join(digest_hex);
    while cache_used(&dir)? + bytes.len() as u64 > limit {
        let oldest = oldest_file(&dir)?;
        fs::remove_file(&oldest).map_err(|e| format!("evict {}: {e}", oldest.display()))?;
    }
    fs::write(&path, bytes).map_err(|e| format!("write {}: {e}", path.display()))?;
    Ok(())
}

fn cache_path(cache_dir: &Path, tenant: &str, digest_hex: &str) -> std::path::PathBuf {
    cache_dir.join(tenant).join(digest_hex)
}

fn cache_used(dir: &Path) -> Result<u64, String> {
    let mut total = 0u64;
    if !dir.is_dir() {
        return Ok(0);
    }
    for ent in fs::read_dir(dir).map_err(|e| format!("read {}: {e}", dir.display()))? {
        let ent = ent.map_err(|e| format!("read {}: {e}", dir.display()))?;
        let meta = ent
            .metadata()
            .map_err(|e| format!("stat {}: {e}", ent.path().display()))?;
        if meta.is_file() {
            total = total.saturating_add(meta.len());
        }
    }
    Ok(total)
}

fn oldest_file(dir: &Path) -> Result<std::path::PathBuf, String> {
    let mut oldest: Option<(SystemTime, std::path::PathBuf)> = None;
    for ent in fs::read_dir(dir).map_err(|e| format!("read {}: {e}", dir.display()))? {
        let ent = ent.map_err(|e| format!("read {}: {e}", dir.display()))?;
        let meta = ent
            .metadata()
            .map_err(|e| format!("stat {}: {e}", ent.path().display()))?;
        if !meta.is_file() {
            continue;
        }
        let modified = meta
            .modified()
            .map_err(|e| format!("mtime {}: {e}", ent.path().display()))?;
        if oldest.as_ref().is_none_or(|(t, _)| modified < *t) {
            oldest = Some((modified, ent.path()));
        }
    }
    oldest.map(|(_, path)| path).ok_or_else(|| {
        format!(
            "cache {} is over its cap but has no file to evict",
            dir.display()
        )
    })
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    Ok(sha256_hex(&bytes))
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex_bytes(&Sha256::digest(bytes))
}

fn digest_hex(digest: &str) -> Result<&str, String> {
    digest
        .strip_prefix("sha256:")
        .filter(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| format!("digest {digest:?} is not sha256:<64 hex>"))
}

#[derive(Debug, Serialize, Deserialize)]
struct OciManifest {
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    #[serde(rename = "mediaType")]
    media_type: String,
    #[serde(rename = "artifactType")]
    artifact_type: String,
    config: OciDescriptor,
    layers: Vec<OciDescriptor>,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct OciDescriptor {
    #[serde(rename = "mediaType")]
    media_type: String,
    digest: String,
    size: u64,
}
