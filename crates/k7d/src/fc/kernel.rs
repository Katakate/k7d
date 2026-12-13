//! bzImage → ELF `vmlinux`, for Firecracker.
//!
//! Firecracker on `x86_64` boots only an ELF kernel (`linux_loader`'s Elf
//! loader, PVH when the note is there); it has no bzImage loader. The
//! native backend loads a bzImage itself, so a kernel lifted out of an
//! installed disk (`crate::bls::DiskBoot`) or a distro's `vmlinuz` works
//! there and not here. The ELF is inside the bzImage: the setup header's
//! `payload_offset`/`payload_length` (boot protocol 2.08+) point at the
//! compressed `vmlinux` the in-kernel decompressor would have unpacked.
//! This module unpacks it on the host instead. Nothing runs in the
//! guest, no Firecracker change.

use std::io::Read;
use std::path::{Path, PathBuf};

use super::FcError;

/// `HdrS` at this offset marks a bzImage setup header.
const HDR_MAGIC_OFFSET: usize = 0x202;
const HDR_VERSION_OFFSET: usize = 0x206;
const SETUP_SECTS_OFFSET: usize = 0x1f1;
const PAYLOAD_OFFSET_OFFSET: usize = 0x248;
const PAYLOAD_LENGTH_OFFSET: usize = 0x24c;
/// `payload_offset`/`payload_length` exist from boot protocol 2.08.
const MIN_PROTOCOL: u16 = 0x0208;
const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
/// A kernel lifted off a guest's disk is guest-written bytes, so the
/// unpacked size is bounded. Distro `vmlinux`es run 60-70 MiB.
const MAX_VMLINUX: u64 = 512 << 20;
/// The window the kernel's own `zstd -22 --ultra` frames declare
/// (128 MiB). libzstd allocates the window, so this bounds that too.
const ZSTD_WINDOW_LOG_MAX: u32 = 27;

fn stage_err(path: &Path, message: impl std::fmt::Display) -> FcError {
    FcError::Stage {
        path: path.to_path_buf(),
        message: message.to_string(),
    }
}

/// The ELF `vmlinux` Firecracker can boot for `kernel`.
///
/// An ELF is returned as is. A bzImage is unpacked into
/// `out_dir/<file name>.vmlinux`, replacing any earlier copy. Codecs:
/// gzip (SCOS, RHCOS) and zstd (Ubuntu); any other is a
/// loud error naming it, never a guess.
pub fn elf_vmlinux(kernel: &Path, out_dir: &Path) -> Result<PathBuf, FcError> {
    let image =
        std::fs::read(kernel).map_err(|e| stage_err(kernel, format!("read kernel: {e}")))?;
    if image.starts_with(ELF_MAGIC) {
        return Ok(kernel.to_path_buf());
    }
    let vmlinux = unpack(&image, MAX_VMLINUX).map_err(|m| stage_err(kernel, m))?;
    std::fs::create_dir_all(out_dir).map_err(|e| stage_err(out_dir, format!("create dir: {e}")))?;
    let name = kernel
        .file_name()
        .ok_or_else(|| stage_err(kernel, "kernel path has no file name"))?;
    let out = out_dir.join(format!("{}.vmlinux", name.to_string_lossy()));
    let tmp = out.with_extension("vmlinux.tmp");
    std::fs::write(&tmp, &vmlinux).map_err(|e| stage_err(&tmp, format!("write: {e}")))?;
    std::fs::rename(&tmp, &out).map_err(|e| stage_err(&out, format!("rename: {e}")))?;
    log::info!(
        "fc: unpacked bzImage {} ({} bytes) into ELF {} ({} bytes)",
        kernel.display(),
        image.len(),
        out.display(),
        vmlinux.len()
    );
    Ok(out)
}

fn le_u32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// The decompressed ELF inside a bzImage, refused past `max` bytes.
fn unpack(image: &[u8], max: u64) -> Result<Vec<u8>, String> {
    if image.get(HDR_MAGIC_OFFSET..HDR_MAGIC_OFFSET + 4) != Some(b"HdrS") {
        return Err("neither an ELF vmlinux nor a bzImage (no HdrS setup header)".into());
    }
    let version = image
        .get(HDR_VERSION_OFFSET..HDR_VERSION_OFFSET + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .ok_or("truncated setup header")?;
    if version < MIN_PROTOCOL {
        return Err(format!(
            "bzImage boot protocol {version:#06x} predates payload_offset (2.08)"
        ));
    }
    let setup_sects = match image.get(SETUP_SECTS_OFFSET).copied().unwrap_or(0) {
        0 => 4,
        n => usize::from(n),
    };
    let pm_start = (setup_sects + 1) * 512;
    let (off, len) = le_u32(image, PAYLOAD_OFFSET_OFFSET)
        .zip(le_u32(image, PAYLOAD_LENGTH_OFFSET))
        .ok_or("truncated setup header")?;
    let start = pm_start + off as usize;
    let payload = image.get(start..start + len as usize).ok_or_else(|| {
        format!(
            "payload {start}+{len} runs past the {}-byte image",
            image.len()
        )
    })?;

    let decoder: Box<dyn Read + '_> = match payload {
        [0x1f, 0x8b, ..] => Box::new(flate2::read::GzDecoder::new(payload)),
        [0x28, 0xb5, 0x2f, 0xfd, ..] => {
            let mut d = zstd::stream::read::Decoder::with_buffer(payload)
                .map_err(|e| format!("zstd payload: {e}"))?;
            d.window_log_max(ZSTD_WINDOW_LOG_MAX)
                .map_err(|e| format!("zstd payload: {e}"))?;
            // `cmd_zstd22_with_size` appends the 4-byte unpacked size
            // after the frame, inside `payload_length`.
            Box::new(d.single_frame())
        }
        _ => {
            let codec = match payload {
                [0xfd, b'7', b'z', b'X', b'Z', 0, ..] => "xz",
                [0x02, 0x21, 0x4c, 0x18, ..] => "lz4",
                [b'B', b'Z', b'h', ..] => "bzip2",
                [0x5d, 0, 0, ..] => "lzma",
                [0x89, b'L', b'Z', b'O', ..] => "lzo",
                _ => "unknown",
            };
            return Err(format!(
                "bzImage payload codec {codec} is not supported (gzip and zstd are)"
            ));
        }
    };
    let mut out = Vec::new();
    decoder
        .take(max + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("bzImage payload: {e}"))?;
    if out.len() as u64 > max {
        return Err(format!("bzImage payload unpacks past {max} bytes"));
    }
    if !out.starts_with(ELF_MAGIC) {
        return Err("decompressed bzImage payload is not an ELF".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// A minimal bzImage: one setup sector (`setup_sects = 1`), protocol
    /// 2.15, then the protected-mode part holding `payload` at offset 16
    /// followed by the 4-byte size trailer the kernel build appends.
    fn bzimage(payload: &[u8]) -> Vec<u8> {
        let mut img = vec![0u8; 1024];
        img[SETUP_SECTS_OFFSET] = 1;
        img[HDR_MAGIC_OFFSET..HDR_MAGIC_OFFSET + 4].copy_from_slice(b"HdrS");
        img[HDR_VERSION_OFFSET..HDR_VERSION_OFFSET + 2].copy_from_slice(&0x020fu16.to_le_bytes());
        img[PAYLOAD_OFFSET_OFFSET..PAYLOAD_OFFSET_OFFSET + 4].copy_from_slice(&16u32.to_le_bytes());
        img[PAYLOAD_LENGTH_OFFSET..PAYLOAD_LENGTH_OFFSET + 4]
            .copy_from_slice(&(payload.len() as u32).to_le_bytes());
        img.extend_from_slice(&[0xaa; 16]);
        img.extend_from_slice(payload);
        img.extend_from_slice(&0x1234u32.to_le_bytes());
        img
    }

    fn fake_elf() -> Vec<u8> {
        let mut e = ELF_MAGIC.to_vec();
        e.extend((0..200u8).cycle().take(4000));
        e
    }

    /// One zstd frame, single segment, one raw block, no checksum.
    fn zstd_raw(data: &[u8]) -> Vec<u8> {
        assert!(data.len() < 1 << 16);
        let mut f = vec![0x28, 0xb5, 0x2f, 0xfd];
        // Single_Segment, Frame_Content_Size_flag = 1 (2-byte field, +256).
        f.push(0x60);
        f.extend_from_slice(&((data.len() - 256) as u16).to_le_bytes());
        let header = 1u32 | ((data.len() as u32) << 3);
        f.extend_from_slice(&header.to_le_bytes()[..3]);
        f.extend_from_slice(data);
        f
    }

    #[test]
    fn gzip_payload_unpacks_to_the_elf() {
        let elf = fake_elf();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&elf).unwrap();
        assert_eq!(
            unpack(&bzimage(&gz.finish().unwrap()), MAX_VMLINUX).unwrap(),
            elf
        );
    }

    #[test]
    fn zstd_payload_unpacks_to_the_elf() {
        let elf = fake_elf();
        assert_eq!(unpack(&bzimage(&zstd_raw(&elf)), MAX_VMLINUX).unwrap(), elf);
    }

    /// The kernel's own frame shape: no single segment, no content size,
    /// a 128 MiB window descriptor, the unpacked size appended after it.
    #[test]
    fn zstd_frame_with_the_kernels_128m_window_unpacks() {
        let elf = fake_elf();
        let mut f = vec![0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x88];
        let header = 1u32 | ((elf.len() as u32) << 3);
        f.extend_from_slice(&header.to_le_bytes()[..3]);
        f.extend_from_slice(&elf);
        f.extend_from_slice(&(elf.len() as u32).to_le_bytes());
        assert_eq!(unpack(&bzimage(&f), MAX_VMLINUX).unwrap(), elf);
    }

    #[test]
    fn a_payload_past_the_bound_is_refused() {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&fake_elf()).unwrap();
        let err = unpack(&bzimage(&gz.finish().unwrap()), 1000).unwrap_err();
        assert!(err.contains("past 1000 bytes"), "{err}");
    }

    /// A 256 MiB window is past what any kernel declares; libzstd
    /// refuses the frame instead of allocating it.
    #[test]
    fn a_zstd_window_past_the_kernels_is_refused() {
        let mut f = vec![0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x90];
        f.extend_from_slice(&(1u32 | (4u32 << 3)).to_le_bytes()[..3]);
        f.extend_from_slice(ELF_MAGIC);
        assert!(unpack(&bzimage(&f), MAX_VMLINUX).is_err());
    }

    #[test]
    fn other_codecs_and_non_kernels_are_named_errors() {
        let xz = bzimage(&[0xfd, b'7', b'z', b'X', b'Z', 0, 1, 2]);
        assert!(unpack(&xz, MAX_VMLINUX).unwrap_err().contains("codec xz"));
        assert!(unpack(&[0u8; 2048], MAX_VMLINUX)
            .unwrap_err()
            .contains("no HdrS"));
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(b"not an elf at all").unwrap();
        assert!(unpack(&bzimage(&gz.finish().unwrap()), MAX_VMLINUX)
            .unwrap_err()
            .contains("not an ELF"));
        let mut short = bzimage(b"\x1f\x8b");
        short.truncate(1040);
        assert!(unpack(&short, MAX_VMLINUX)
            .unwrap_err()
            .contains("runs past"));
    }

    #[test]
    fn elf_passes_through_and_bzimage_lands_in_out_dir() {
        let dir = tempfile::tempdir().unwrap();
        let elf_path = dir.path().join("vmlinux");
        std::fs::write(&elf_path, fake_elf()).unwrap();
        assert_eq!(elf_vmlinux(&elf_path, dir.path()).unwrap(), elf_path);

        let bz_path = dir.path().join("vmlinuz-6.12");
        std::fs::write(&bz_path, bzimage(&zstd_raw(&fake_elf()))).unwrap();
        let out = elf_vmlinux(&bz_path, &dir.path().join("out")).unwrap();
        assert_eq!(out, dir.path().join("out/vmlinuz-6.12.vmlinux"));
        assert_eq!(std::fs::read(out).unwrap(), fake_elf());
    }
}
