//! Fixed-offset chunk plans.
//!
//! Holes are not read. A filesystem that does not support `SEEK_DATA`
//! is not a hole: the bytes are read, and an all-zero chunk is still a
//! hole. Any other `lseek` failure is returned.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::path::Path;

use k7d_proto::bundle::{check_chunk_size, ChunkRecord};
use sha2::{Digest, Sha256};

use crate::cpu::hex_bytes;

/// Chunk plan of one regular file, plus the sha256 of every byte.
#[derive(Debug)]
pub struct FilePlan {
    /// Hex sha256 of the whole file, or of the chunk list ([`plan_sparse`]).
    pub sha256: String,
    /// Chunks covering `[0, len)` with no gaps.
    pub chunks: Vec<ChunkRecord>,
}

/// Plan `path` at `chunk_size`.
pub fn plan_file(path: &Path, chunk_size: u64) -> Result<FilePlan, String> {
    plan(path, chunk_size, true)
}

/// Plan a snapshot file. `sha256` covers the chunk list, not the bytes: a
/// writable disk is mostly holes, and hashing 8 GiB of zeros takes seconds.
pub fn plan_sparse(path: &Path, chunk_size: u64) -> Result<FilePlan, String> {
    plan(path, chunk_size, false)
}

fn plan(path: &Path, chunk_size: u64, every_byte: bool) -> Result<FilePlan, String> {
    check_chunk_size(chunk_size)?;
    let mut file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let len = file
        .metadata()
        .map_err(|e| format!("stat {}: {e}", path.display()))?
        .len();
    let mut whole = Sha256::new();
    let mut chunks = Vec::new();
    let mut offset = 0u64;
    while offset < len {
        let n = chunk_size.min(len - offset);
        let end = offset + n;
        match span_is_hole(&file, offset, end)? {
            Some(true) => {
                if every_byte {
                    whole.update(vec![0u8; n as usize]);
                }
                chunks.push(ChunkRecord {
                    offset,
                    len: n,
                    hole: true,
                    uncompressed_sha256: None,
                });
            }
            Some(false) | None => {
                let bytes = read_at(&mut file, offset, n)?;
                let hole = bytes.iter().all(|b| *b == 0);
                if every_byte {
                    whole.update(&bytes);
                }
                chunks.push(ChunkRecord {
                    offset,
                    len: n,
                    hole,
                    uncompressed_sha256: if hole {
                        None
                    } else {
                        Some(hex_bytes(&Sha256::digest(&bytes)))
                    },
                });
            }
        }
        offset = end;
    }
    if !every_byte {
        for chunk in &chunks {
            let digest = chunk.uncompressed_sha256.as_deref().unwrap_or("hole");
            whole.update(format!("{} {} {digest}\n", chunk.offset, chunk.len));
        }
    }
    Ok(FilePlan {
        sha256: hex_bytes(&whole.finalize()),
        chunks,
    })
}

/// Read `[offset, offset+len)` and require it to match `record`.
pub fn check_span(path: &Path, record: &ChunkRecord) -> Result<(), String> {
    let mut file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    if record.hole {
        if record.uncompressed_sha256.is_some() {
            return Err(format!(
                "{} offset {}: a hole has no uncompressed sha256",
                path.display(),
                record.offset
            ));
        }
        if span_is_hole(&file, record.offset, record.offset + record.len)? == Some(true) {
            return Ok(());
        }
        let bytes = read_at(&mut file, record.offset, record.len)?;
        if bytes.iter().any(|b| *b != 0) {
            return Err(format!(
                "{} offset {} is marked a hole but contains a non-zero byte",
                path.display(),
                record.offset
            ));
        }
        return Ok(());
    }
    let expect = record.uncompressed_sha256.as_deref().ok_or_else(|| {
        format!(
            "{} offset {}: stored chunk has no uncompressed sha256",
            path.display(),
            record.offset
        )
    })?;
    let bytes = read_at(&mut file, record.offset, record.len)?;
    let got = hex_bytes(&Sha256::digest(&bytes));
    if got != expect {
        return Err(format!(
            "{} offset {}: uncompressed sha256 {got} != {expect}",
            path.display(),
            record.offset
        ));
    }
    Ok(())
}

pub fn read_span(path: &Path, offset: u64, len: u64) -> Result<Vec<u8>, String> {
    let mut file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    read_at(&mut file, offset, len)
}

fn read_at(file: &mut File, offset: u64, len: u64) -> Result<Vec<u8>, String> {
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("seek to {offset}: {e}"))?;
    let mut buf = vec![0u8; len as usize];
    file.read_exact(&mut buf)
        .map_err(|e| format!("read {len} bytes at {offset}: {e}"))?;
    Ok(buf)
}

/// `Some(true)` when `[offset, end)` is past the last data.
/// `Some(false)` when it contains data (the caller still checks for zeros).
/// `None` when this filesystem does not support `SEEK_DATA`.
fn span_is_hole(file: &File, offset: u64, end: u64) -> Result<Option<bool>, String> {
    // SAFETY: `file` is open for the duration of the lseek. SEEK_DATA
    // does not change the file; it only reports an offset.
    let rc = unsafe { libc::lseek(file.as_raw_fd(), offset as i64, libc::SEEK_DATA) };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ENXIO) => Ok(Some(true)),
            Some(libc::EINVAL) => Ok(None),
            _ => Err(format!("SEEK_DATA at {offset}: {err}")),
        };
    }
    Ok(Some(rc as u64 >= end))
}
