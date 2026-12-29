//! Disk delta from the extent map.
//!
//! A keyframe disk is a `FICLONE` of the live file. An extent written
//! since then has a different physical address, so the changed ranges
//! come from `FIEMAP` and not from reading the disk. Both backends use
//! this: the daemon never sees a Firecracker guest's writes.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::io::AsRawFd;

use serde::{Deserialize, Serialize};

/// `FS_IOC_FIEMAP` — `_IOWR('f', 11, struct fiemap)`, 32-byte header.
const FS_IOC_FIEMAP: libc::c_ulong = 0xC020_660B;
const FIEMAP_FLAG_SYNC: u32 = 0x0000_0001;
const FIEMAP_EXTENT_LAST: u32 = 0x0000_0001;
const FIEMAP_EXTENT_UNKNOWN: u32 = 0x0000_0002;
const FIEMAP_EXTENT_DELALLOC: u32 = 0x0000_0004;
const FIEMAP_EXTENT_SHARED: u32 = 0x0000_2000;
const FIEMAP_BATCH: usize = 256;

/// One `struct fiemap_extent`. Field names follow `linux/fiemap.h`.
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(clippy::struct_field_names)]
struct FiemapExtent {
    fe_logical: u64,
    fe_physical: u64,
    fe_length: u64,
    fe_reserved64: [u64; 2],
    fe_flags: u32,
    fe_reserved: [u32; 3],
}

/// One `struct fiemap`. Field names follow `linux/fiemap.h`.
#[repr(C)]
#[allow(clippy::struct_field_names)]
struct Fiemap {
    fm_start: u64,
    fm_length: u64,
    fm_flags: u32,
    fm_mapped_extents: u32,
    fm_extent_count: u32,
    fm_reserved: u32,
    fm_extents: [FiemapExtent; FIEMAP_BATCH],
}

/// One allocated extent. Holes are the gaps this walk does not return.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    /// Logical start, bytes from the start of the file.
    pub logical: u64,
    /// Physical start on the block device.
    pub physical: u64,
    /// Length in bytes.
    pub length: u64,
    /// `FIEMAP_EXTENT_SHARED`.
    pub shared: bool,
}

/// A logical range of `live` that differs from `base`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Range {
    /// Bytes `live` has and `base` does not, at this logical offset.
    Data {
        /// Logical offset.
        offset: u64,
        /// Length in bytes.
        len: u64,
    },
    /// An extent in `base` that `live` has discarded, or the tail past
    /// a shorter `live`.
    Hole {
        /// Logical offset.
        offset: u64,
        /// Length in bytes.
        len: u64,
    },
}

impl Range {
    /// Logical start.
    #[must_use]
    pub fn offset(self) -> u64 {
        match self {
            Self::Data { offset, .. } | Self::Hole { offset, .. } => offset,
        }
    }

    /// Length in bytes.
    #[must_use]
    pub fn len(self) -> u64 {
        match self {
            Self::Data { len, .. } | Self::Hole { len, .. } => len,
        }
    }

    /// No bytes in the range.
    #[must_use]
    pub fn is_empty(self) -> bool {
        self.len() == 0
    }
}

/// Allocated extents of `file`, in logical order.
///
/// `FIEMAP_FLAG_SYNC` flushes delayed allocation first. An extent that
/// is still `DELALLOC` or `UNKNOWN` after that is an error.
pub fn extents(file: &File) -> io::Result<Vec<Extent>> {
    let len = file.metadata()?.len();
    let zero = FiemapExtent {
        fe_logical: 0,
        fe_physical: 0,
        fe_length: 0,
        fe_reserved64: [0; 2],
        fe_flags: 0,
        fe_reserved: [0; 3],
    };
    let mut out = Vec::new();
    let mut start = 0u64;
    loop {
        let mut req = Fiemap {
            fm_start: start,
            fm_length: len.saturating_sub(start),
            fm_flags: FIEMAP_FLAG_SYNC,
            fm_mapped_extents: 0,
            fm_extent_count: u32::try_from(FIEMAP_BATCH).unwrap_or(u32::MAX),
            fm_reserved: 0,
            fm_extents: [zero; FIEMAP_BATCH],
        };
        // SAFETY: `req` is a `struct fiemap` with room for
        // `fm_extent_count` extents, and it outlives the ioctl.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_FIEMAP, &raw mut req) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let mapped = usize::try_from(req.fm_mapped_extents).unwrap_or(0);
        if mapped == 0 {
            break;
        }
        let mut last = false;
        for raw in &req.fm_extents[..mapped.min(FIEMAP_BATCH)] {
            if raw.fe_flags & (FIEMAP_EXTENT_DELALLOC | FIEMAP_EXTENT_UNKNOWN) != 0 {
                return Err(io::Error::other(format!(
                    "FIEMAP extent at {} still has flags {:#x} after FIEMAP_FLAG_SYNC",
                    raw.fe_logical, raw.fe_flags
                )));
            }
            if raw.fe_length == 0 {
                return Err(io::Error::other(format!(
                    "FIEMAP extent at {} has length 0",
                    raw.fe_logical
                )));
            }
            out.push(Extent {
                logical: raw.fe_logical,
                physical: raw.fe_physical,
                length: raw.fe_length,
                shared: raw.fe_flags & FIEMAP_EXTENT_SHARED != 0,
            });
            start = raw.fe_logical + raw.fe_length;
            last |= raw.fe_flags & FIEMAP_EXTENT_LAST != 0;
        }
        if last || start >= len {
            break;
        }
    }
    Ok(out)
}

/// Ranges of `live` that differ from `base`.
///
/// An extent whose physical address equals `base` at the same logical
/// offset is unchanged. A hole in `live` where `base` has data is
/// [`Range::Hole`]. A shorter `live` is a hole from the new length
/// through `base`'s end.
pub fn changed_ranges(live: &File, base: &File) -> io::Result<Vec<Range>> {
    ranges_between(
        &extents(live)?,
        live.metadata()?.len(),
        &extents(base)?,
        base.metadata()?.len(),
    )
}

/// Same rules as [`changed_ranges`], on extent lists already walked.
pub fn ranges_between(
    live: &[Extent],
    live_len: u64,
    base: &[Extent],
    base_len: u64,
) -> io::Result<Vec<Range>> {
    let end = live_len.max(base_len);
    let mut out = Vec::new();
    let mut pos = 0u64;
    while pos < end {
        let next = next_boundary(pos, end, live, base, live_len, base_len)?;
        let len = next - pos;
        match (
            physical_at(live, pos, live_len),
            physical_at(base, pos, base_len),
        ) {
            (Some(l), Some(b)) if l == b => {}
            (Some(_), _) => push(&mut out, Range::Data { offset: pos, len }),
            (None, _) if pos >= live_len => push(&mut out, Range::Hole { offset: pos, len }),
            (None, Some(_)) => push(&mut out, Range::Hole { offset: pos, len }),
            (None, None) => {}
        }
        pos = next;
    }
    Ok(out)
}

fn physical_at(extents: &[Extent], logical: u64, file_len: u64) -> Option<u64> {
    if logical >= file_len {
        return None;
    }
    for extent in extents {
        if logical < extent.logical {
            return None;
        }
        let end = extent.logical + extent.length;
        if logical < end {
            return Some(extent.physical + (logical - extent.logical));
        }
    }
    None
}

fn next_boundary(
    pos: u64,
    end: u64,
    live: &[Extent],
    base: &[Extent],
    live_len: u64,
    base_len: u64,
) -> io::Result<u64> {
    let mut next = end;
    for edge in [live_len, base_len] {
        if edge > pos && edge < next {
            next = edge;
        }
    }
    for extent in live.iter().chain(base) {
        for edge in [extent.logical, extent.logical + extent.length] {
            if edge > pos && edge < next {
                next = edge;
            }
        }
    }
    if next <= pos {
        return Err(io::Error::other(format!(
            "extent walk did not advance at offset {pos}"
        )));
    }
    Ok(next)
}

fn push(out: &mut Vec<Range>, range: Range) {
    if range.is_empty() {
        return;
    }
    match (out.last_mut(), range) {
        (
            Some(Range::Data { offset, len }),
            Range::Data {
                offset: next,
                len: n,
            },
        ) if *offset + *len == next => {
            *len += n;
        }
        (
            Some(Range::Hole { offset, len }),
            Range::Hole {
                offset: next,
                len: n,
            },
        ) if *offset + *len == next => {
            *len += n;
        }
        _ => out.push(range),
    }
}

/// Copy `Data` ranges from `live` onto `dest` and punch `Hole` ranges.
pub fn apply_ranges(live: &File, ranges: &[Range], dest: &mut File) -> io::Result<()> {
    const PAGE: u64 = 64 * 1024;
    for range in ranges {
        match *range {
            Range::Data { offset, len } => copy_range(live, dest, offset, len, PAGE)?,
            Range::Hole { offset, len } => apply_hole(dest, offset, len)?,
        }
    }
    dest.sync_all()?;
    Ok(())
}

fn copy_range(mut src: &File, dst: &mut File, offset: u64, len: u64, chunk: u64) -> io::Result<()> {
    let mut left = len;
    let mut at = offset;
    let mut buf = vec![0u8; usize::try_from(chunk).unwrap_or(64 * 1024)];
    while left > 0 {
        let n = usize::try_from(left.min(chunk)).unwrap_or(buf.len());
        src.seek(SeekFrom::Start(at))?;
        src.read_exact(&mut buf[..n])?;
        dst.seek(SeekFrom::Start(at))?;
        dst.write_all(&buf[..n])?;
        at += n as u64;
        left -= n as u64;
    }
    Ok(())
}

/// A hole that reaches the end of `file` truncates it. A hole in the
/// middle is punched and the logical size stays.
pub fn apply_hole(file: &File, offset: u64, len: u64) -> io::Result<()> {
    let size = file.metadata()?.len();
    if offset >= size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("hole at {offset} is past the end of a {size}-byte file"),
        ));
    }
    if offset.saturating_add(len) >= size {
        file.set_len(offset)?;
        return Ok(());
    }
    punch_hole(file, offset, len)
}

/// Punch a hole, keeping the logical size.
pub fn punch_hole(file: &File, offset: u64, len: u64) -> io::Result<()> {
    const PUNCH: i32 = 0x01 | 0x02;
    let off = i64::try_from(offset)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "hole offset overflows i64"))?;
    let n = i64::try_from(len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "hole length overflows i64"))?;
    // SAFETY: `file` is open for the call. The mode punches a hole and
    // keeps the logical size, which is what a guest discard records.
    let rc = unsafe { libc::fallocate(file.as_raw_fd(), PUNCH, off, n) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;

    use super::*;

    fn ext(logical: u64, physical: u64, length: u64) -> Extent {
        Extent {
            logical,
            physical,
            length,
            shared: false,
        }
    }

    #[test]
    fn unchanged_physical_is_not_a_range() {
        let e = ext(0, 100, 4096);
        let ranges = ranges_between(&[e], 4096, &[e], 4096).unwrap();
        assert!(ranges.is_empty());
    }

    #[test]
    fn a_different_physical_is_data() {
        let ranges =
            ranges_between(&[ext(0, 200, 4096)], 4096, &[ext(0, 100, 4096)], 4096).unwrap();
        assert_eq!(
            ranges,
            vec![Range::Data {
                offset: 0,
                len: 4096
            }]
        );
    }

    #[test]
    fn a_discard_is_a_hole() {
        let ranges = ranges_between(&[], 4096, &[ext(0, 100, 4096)], 4096).unwrap();
        assert_eq!(
            ranges,
            vec![Range::Hole {
                offset: 0,
                len: 4096
            }]
        );
    }

    #[test]
    fn a_truncate_is_a_hole_through_the_old_end() {
        let ranges =
            ranges_between(&[ext(0, 100, 1024)], 1024, &[ext(0, 100, 4096)], 4096).unwrap();
        assert_eq!(
            ranges,
            vec![Range::Hole {
                offset: 1024,
                len: 3072
            }]
        );
    }

    #[test]
    fn apply_ranges_copies_data_and_truncates_a_tail_hole() {
        let dir = crate::test_dir();
        let live_path = dir.join("live");
        let dest_path = dir.join("dest");
        std::fs::write(&live_path, b"abcdef").unwrap();
        std::fs::write(&dest_path, b"xxxxxxYYYY").unwrap();
        let live = File::open(&live_path).unwrap();
        let mut dest = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&dest_path)
            .unwrap();
        apply_ranges(
            &live,
            &[
                Range::Data { offset: 0, len: 6 },
                Range::Hole { offset: 6, len: 4 },
            ],
            &mut dest,
        )
        .unwrap();
        assert_eq!(std::fs::read(&dest_path).unwrap(), b"abcdef");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
