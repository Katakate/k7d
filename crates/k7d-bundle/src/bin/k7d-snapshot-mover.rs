//! Move a snapshot bundle. The daemon never runs this: it holds no
//! credentials and opens no connection.
//!
//! Flags for the zstd level, the chunk media types, the HMAC
//! annotation, the cache cap, and the gc grace have no default. Spec
//! 41k Part D1 does not decide those values.

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use k7d_bundle::oci::{OciConfig, OciStore};
use k7d_bundle::s3::{S3Config, S3Store};
use k7d_bundle::{
    delete_all, gc, pull, push, verify, BlobStore, CpuProfile, Encoding, Layout, PullRequest,
    CPU_PROFILE_PATH,
};

fn main() {
    if let Err(err) = run() {
        eprintln!("k7d-snapshot-mover: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let command = args
        .next()
        .ok_or("usage: k7d-snapshot-mover <push|pull|delete|gc|verify> ...")?;
    let flags = Flags::parse(args)?;
    let encoding = flags.encoding()?;
    let layout = Layout {
        prefix: flags.prefix.clone().unwrap_or_default(),
        tenant: flags.tenant.clone().ok_or("--tenant is required")?,
    };
    let key = fs::read(
        flags
            .hmac_key
            .as_ref()
            .ok_or("--hmac-key-file is required")?,
    )
    .map_err(|e| format!("hmac key: {e}"))?;
    if key.is_empty() {
        return Err("hmac key file is empty".into());
    }
    match command.as_str() {
        "push" => {
            let dir = flags.dir.as_deref().ok_or("--dir is required")?;
            let mut store = open(&flags)?;
            let outcome = push(store.as_mut(), &layout, dir, &encoding, &key)?;
            println!(
                "uploaded {} chunks, skipped {}, {} holes",
                outcome.chunks_uploaded, outcome.chunks_skipped, outcome.holes
            );
        }
        "pull" => {
            let dest = flags.dest.as_deref().ok_or("--dest is required")?;
            let snapshot = flags.snapshot.as_deref().ok_or("--snapshot is required")?;
            let cache = (!flags.no_cache).then(|| {
                flags.cache_dir.clone().unwrap_or_else(|| {
                    PathBuf::from(k7d_bundle::CHUNK_CACHE_ROOT).join(&layout.tenant)
                })
            });
            if let Some(dir) = &cache {
                fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
            }
            let cache_bytes = match flags.cache_bytes {
                Some(0) => {
                    return Err(
                        "--cache-bytes 0 is refused; omit the flag for 20% of the filesystem"
                            .into(),
                    );
                }
                Some(n) => n,
                None => match &cache {
                    Some(dir) => k7d_bundle::cache_cap_bytes(dir)?,
                    None => 0,
                },
            };
            let profile_path = flags
                .cpu_profile
                .clone()
                .unwrap_or_else(|| PathBuf::from(CPU_PROFILE_PATH));
            let profile: Option<CpuProfile> = if flags.no_cpu_check {
                None
            } else {
                let bytes = fs::read(&profile_path)
                    .map_err(|e| format!("cpu profile {}: {e}", profile_path.display()))?;
                serde_json::from_slice(&bytes)
                    .map_err(|e| format!("cpu profile {}: {e}", profile_path.display()))?
            };
            let images = flags
                .images_dir
                .clone()
                .unwrap_or_else(|| PathBuf::from(k7d_bundle::IMAGES_DIR));
            let mut store = open(&flags)?;
            let outcome = pull(
                store.as_mut(),
                &layout,
                &encoding,
                &key,
                &PullRequest {
                    dest,
                    snapshot_id: snapshot,
                    local_profile: profile.as_ref(),
                    images_dir: &images,
                    cache_dir: cache.as_deref(),
                    cache_limit_bytes: cache_bytes,
                },
            )?;
            println!(
                "fetched {} chunks, skipped {}",
                outcome.chunks_fetched, outcome.chunks_skipped
            );
        }
        "delete" => {
            let deleted = delete_all(open(&flags)?.as_mut(), &layout)?;
            println!("deleted {deleted} objects");
        }
        "gc" => {
            let grace = flags.grace_seconds.ok_or(
                "--grace-seconds is required; the one-hour default is not implemented by this binary",
            )?;
            let mut store = open(&flags)?;
            let deleted = gc(
                store.as_mut(),
                &layout,
                Duration::from_secs(grace),
                SystemTime::now(),
            )?;
            println!("deleted {deleted} blobs");
        }
        "verify" => {
            let mut store = open(&flags)?;
            verify(store.as_mut(), &layout, &encoding, &key)?;
            println!("verified");
        }
        other => return Err(format!("unknown command {other}")),
    }
    Ok(())
}

fn open(flags: &Flags) -> Result<Box<dyn BlobStore>, String> {
    match flags
        .target
        .as_deref()
        .ok_or("--target s3 or oci is required")?
    {
        "s3" => Ok(Box::new(S3Store::new(S3Config {
            endpoint: flags.endpoint.clone().ok_or("--endpoint is required")?,
            region: flags.region.clone().ok_or("--region is required")?,
            bucket: flags.bucket.clone().ok_or("--bucket is required")?,
            access_key: read_secret(flags.access_key.as_ref(), "--access-key-file")?,
            secret_key: read_secret(flags.secret_key.as_ref(), "--secret-key-file")?,
            session_token: match &flags.session_token {
                Some(path) => Some(read_secret(Some(path), "--session-token-file")?),
                None => None,
            },
        })?)),
        "oci" => Ok(Box::new(OciStore::new(OciConfig {
            registry: flags.registry.clone().ok_or("--registry is required")?,
            repository: flags.repository.clone().ok_or("--repository is required")?,
            username: match &flags.username {
                Some(path) => Some(read_secret(Some(path), "--username-file")?),
                None => None,
            },
            password: match &flags.password {
                Some(path) => Some(read_secret(Some(path), "--password-file")?),
                None => None,
            },
        })?)),
        other => Err(format!(
            "target {other} is not s3 or oci; peer and file are not specified"
        )),
    }
}

fn read_secret(path: Option<&PathBuf>, flag: &str) -> Result<String, String> {
    let path = path.ok_or_else(|| format!("{flag} is required"))?;
    let text = fs::read_to_string(path).map_err(|e| format!("{flag}: {e}"))?;
    let text = text.trim().to_string();
    if text.is_empty() {
        return Err(format!("{flag} is empty"));
    }
    Ok(text)
}

struct Flags {
    target: Option<String>,
    tenant: Option<String>,
    prefix: Option<String>,
    dir: Option<PathBuf>,
    dest: Option<PathBuf>,
    snapshot: Option<String>,
    hmac_key: Option<PathBuf>,
    zstd_level: Option<i32>,
    media_type_config: Option<String>,
    media_type_zstd: Option<String>,
    media_type_raw: Option<String>,
    hmac_annotation: Option<String>,
    endpoint: Option<String>,
    region: Option<String>,
    bucket: Option<String>,
    access_key: Option<PathBuf>,
    secret_key: Option<PathBuf>,
    session_token: Option<PathBuf>,
    registry: Option<String>,
    repository: Option<String>,
    username: Option<PathBuf>,
    password: Option<PathBuf>,
    cpu_profile: Option<PathBuf>,
    images_dir: Option<PathBuf>,
    cache_dir: Option<PathBuf>,
    no_cache: bool,
    no_cpu_check: bool,
    cache_bytes: Option<u64>,
    grace_seconds: Option<u64>,
}

impl Flags {
    fn parse(args: impl Iterator<Item = String>) -> Result<Self, String> {
        let mut flags = Self {
            target: None,
            tenant: None,
            prefix: None,
            dir: None,
            dest: None,
            snapshot: None,
            hmac_key: None,
            zstd_level: None,
            media_type_config: None,
            media_type_zstd: None,
            media_type_raw: None,
            hmac_annotation: None,
            endpoint: None,
            region: None,
            bucket: None,
            access_key: None,
            secret_key: None,
            session_token: None,
            registry: None,
            repository: None,
            username: None,
            password: None,
            cpu_profile: None,
            images_dir: None,
            cache_dir: None,
            no_cache: false,
            no_cpu_check: false,
            cache_bytes: None,
            grace_seconds: None,
        };
        let mut args = args.peekable();
        while let Some(arg) = args.next() {
            let mut value = || args.next().ok_or_else(|| format!("{arg} needs a value"));
            match arg.as_str() {
                "--target" => flags.target = Some(value()?),
                "--tenant" => flags.tenant = Some(value()?),
                "--prefix" => flags.prefix = Some(value()?),
                "--dir" => flags.dir = Some(PathBuf::from(value()?)),
                "--dest" => flags.dest = Some(PathBuf::from(value()?)),
                "--snapshot" => flags.snapshot = Some(value()?),
                "--hmac-key-file" => flags.hmac_key = Some(PathBuf::from(value()?)),
                "--zstd-level" => {
                    flags.zstd_level =
                        Some(value()?.parse().map_err(|e| format!("--zstd-level: {e}"))?)
                }
                "--media-type-config" => flags.media_type_config = Some(value()?),
                "--media-type-zstd" => flags.media_type_zstd = Some(value()?),
                "--media-type-raw" => flags.media_type_raw = Some(value()?),
                "--hmac-annotation" => flags.hmac_annotation = Some(value()?),
                "--endpoint" => flags.endpoint = Some(value()?),
                "--region" => flags.region = Some(value()?),
                "--bucket" => flags.bucket = Some(value()?),
                "--access-key-file" => flags.access_key = Some(PathBuf::from(value()?)),
                "--secret-key-file" => flags.secret_key = Some(PathBuf::from(value()?)),
                "--session-token-file" => flags.session_token = Some(PathBuf::from(value()?)),
                "--registry" => flags.registry = Some(value()?),
                "--repository" => flags.repository = Some(value()?),
                "--username-file" => flags.username = Some(PathBuf::from(value()?)),
                "--password-file" => flags.password = Some(PathBuf::from(value()?)),
                "--cpu-profile" => flags.cpu_profile = Some(PathBuf::from(value()?)),
                "--images-dir" => flags.images_dir = Some(PathBuf::from(value()?)),
                "--no-cache" => flags.no_cache = true,
                "--no-cpu-check" => flags.no_cpu_check = true,
                "--cache-dir" => flags.cache_dir = Some(PathBuf::from(value()?)),
                "--cache-bytes" => {
                    let n: u64 = value()?
                        .parse()
                        .map_err(|e| format!("--cache-bytes: {e}"))?;
                    if n == 0 {
                        return Err("--cache-bytes 0 is not a cache".into());
                    }
                    flags.cache_bytes = Some(n);
                }
                "--grace-seconds" => {
                    flags.grace_seconds = Some(
                        value()?
                            .parse()
                            .map_err(|e| format!("--grace-seconds: {e}"))?,
                    )
                }
                other => return Err(format!("unknown flag {other}")),
            }
        }
        Ok(flags)
    }

    fn encoding(&self) -> Result<Encoding, String> {
        let base = Encoding::standard();
        let encoding = Encoding {
            zstd_level: self.zstd_level.unwrap_or(base.zstd_level),
            media_type_config: self
                .media_type_config
                .clone()
                .unwrap_or(base.media_type_config),
            media_type_zstd: self.media_type_zstd.clone().unwrap_or(base.media_type_zstd),
            media_type_raw: self.media_type_raw.clone().unwrap_or(base.media_type_raw),
            hmac_annotation: self.hmac_annotation.clone().unwrap_or(base.hmac_annotation),
        };
        encoding.check()?;
        Ok(encoding)
    }
}
