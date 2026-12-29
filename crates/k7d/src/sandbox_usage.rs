//! Per-sandbox resident memory and CPU, from `smaps` and task `stat`.
//!
//! A cold boot maps guest RAM from a memfd with `MAP_SHARED`. That
//! mapping's `Shared_*` lines are the memfd, not a keyframe, so a
//! sandbox that does not map a keyframe reports its whole RSS as
//! private and zero bytes shared with a keyframe.
//!
//! A keyframe-backed guest is a `MAP_PRIVATE` mapping of the snapshot
//! file (native restore) or a Firecracker VM whose RAM was loaded from
//! one (`load_mem`). Resident pages that are still that file are
//! shared with the keyframe. `smaps` calls a file page private when
//! this process is the only one mapping it, so the split uses
//! `Anonymous`, not `Shared_*`. Anonymous pages, including `Ksm`, are
//! private. The kernel prints the KSM counter as `KSM:`; `Ksm:` is
//! accepted too. A missing VMA is an error. A missing counter is an
//! error. Neither becomes zero.

use std::fs;

/// Kilobyte counters for one guest-RAM span, summed from `smaps`.
///
/// The `_kb` suffix is the unit. Dropping it would make a byte count
/// and a kilobyte count look the same at the call site.
#[allow(clippy::struct_field_names)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct SmapsTotals {
    /// `Rss`, in KiB.
    pub rss_kb: u64,
    /// `Private_Clean` + `Private_Dirty`, in KiB.
    ///
    /// This is the smaps mapcount split, not the usage split. A file
    /// page mapped only by this process is private here and still the
    /// keyframe.
    pub private_kb: u64,
    /// `Shared_Clean` + `Shared_Dirty`, in KiB. Includes `Ksm`.
    pub shared_kb: u64,
    /// `Ksm`, in KiB. Already included in `shared_kb` and in
    /// `anonymous_kb`.
    pub ksm_kb: u64,
    /// `Anonymous`, in KiB. Resident pages not backed by a file,
    /// including `Ksm`.
    pub anonymous_kb: u64,
}

/// Resident guest RAM split the way `usage` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Resident {
    /// Bytes not shared with a keyframe file.
    pub private_bytes: u64,
    /// Bytes still shared with a keyframe file.
    pub shared_bytes: u64,
}

/// One `smaps` mapping whose counters were all present and consistent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Vma {
    /// Inclusive start, host virtual address.
    start: u64,
    /// Exclusive end.
    end: u64,
    totals: SmapsTotals,
}

impl SmapsTotals {
    /// Add two spans. Overflow is an error, not a wrapped counter.
    pub(crate) fn checked_add(self, other: Self) -> Result<Self, String> {
        Ok(Self {
            rss_kb: add_kb(self.rss_kb, other.rss_kb, "rss")?,
            private_kb: add_kb(self.private_kb, other.private_kb, "private")?,
            shared_kb: add_kb(self.shared_kb, other.shared_kb, "shared")?,
            ksm_kb: add_kb(self.ksm_kb, other.ksm_kb, "ksm")?,
            anonymous_kb: add_kb(self.anonymous_kb, other.anonymous_kb, "anonymous")?,
        })
    }
}

/// `true` when `text` is one `smaps` file and every VMA in it has the
/// counters a usage split needs.
///
/// # Errors
/// A VMA header is empty, a required counter is missing or repeated or
/// not in KiB, or `Rss` is not `Private_*` + `Shared_*`.
pub(crate) fn parse_smaps(text: &str) -> Result<Vec<Vma>, String> {
    let mut vmas = Vec::new();
    let mut open: Option<OpenVma> = None;
    for (number, line) in text.lines().enumerate() {
        let line_no = number + 1;
        if line.is_empty() {
            continue;
        }
        if let Some((start, end)) = vma_header(line) {
            if end <= start {
                return Err(format!(
                    "smaps line {line_no}: VMA {start:#x}-{end:#x} is empty"
                ));
            }
            if let Some(prev) = open.take() {
                vmas.push(finish(&prev)?);
            }
            open = Some(OpenVma::new(start, end));
            continue;
        }
        if apply_field(open.as_mut(), line, line_no)? {
            continue;
        }
    }
    if let Some(prev) = open {
        vmas.push(finish(&prev)?);
    }
    Ok(vmas)
}

/// Read `/proc/<pid>/smaps` and parse it.
///
/// # Errors
/// The file cannot be read, or [`parse_smaps`] rejects it.
pub(crate) fn read_smaps(pid: u32) -> Result<Vec<Vma>, String> {
    let path = format!("/proc/{pid}/smaps");
    let text = fs::read_to_string(&path).map_err(|err| format!("read {path}: {err}"))?;
    parse_smaps(&text)
}

/// Sum the VMAs that tile `[start, start+len)`.
///
/// A VMA that overlaps the span but extends past it is an error, so a
/// neighbouring stack or heap mapping cannot be counted as guest RAM.
/// A gap, an overlap, or no mapping at all is an error.
///
/// # Errors
/// The span is empty or overflows, or the VMAs do not tile it.
pub(crate) fn totals_covering(vmas: &[Vma], start: u64, len: u64) -> Result<SmapsTotals, String> {
    if len == 0 {
        return Err("guest RAM span is empty".to_string());
    }
    let end = start
        .checked_add(len)
        .ok_or_else(|| "guest RAM range overflows".to_string())?;
    let mut hits = Vec::new();
    for vma in vmas {
        let overlaps = vma.start < end && vma.end > start;
        if !overlaps {
            continue;
        }
        if vma.start < start || vma.end > end {
            return Err(format!(
                "VMA {:#x}-{:#x} is not contained in guest RAM {:#x}-{end:#x}",
                vma.start, vma.end, start
            ));
        }
        hits.push(vma);
    }
    if hits.is_empty() {
        return Err(format!("no VMA covers guest RAM {start:#x}-{end:#x}"));
    }
    hits.sort_by_key(|vma| vma.start);
    let mut pos = start;
    let mut acc = SmapsTotals::default();
    for vma in hits {
        if vma.start < pos {
            return Err(format!("guest RAM VMAs overlap at {:#x}", vma.start));
        }
        if vma.start > pos {
            return Err(format!(
                "guest RAM {start:#x}-{end:#x} has a gap at {pos:#x}"
            ));
        }
        acc = acc.checked_add(vma.totals)?;
        pos = vma.end;
    }
    if pos != end {
        return Err(format!(
            "guest RAM {start:#x}-{end:#x} uncovered through {pos:#x}"
        ));
    }
    Ok(acc)
}

/// Firecracker puts this much guest RAM below the hole for devices
/// under 4 GiB, and maps the rest on its own.
const FIRECRACKER_LOW_RAM: u64 = 3 << 30;

/// The guest RAM of a Firecracker VM: the one VMA of `memory_bytes`, or
/// the two that Firecracker makes of a guest above 3 GiB.
///
/// Firecracker owns the guest mapping in another process, so the host
/// address is not in this one, and the size has to name the mapping.
/// Zero matches and more matches than expected are errors, and the
/// error names the sizes it did see.
///
/// # Errors
/// `memory_bytes` is zero, or its sizes do not name the VMAs.
pub(crate) fn totals_of_size(vmas: &[Vma], memory_bytes: u64) -> Result<SmapsTotals, String> {
    if memory_bytes == 0 {
        return Err("guest RAM size is 0".to_string());
    }
    let of = |size: u64| -> Vec<&Vma> {
        vmas.iter()
            .filter(|vma| vma.end.saturating_sub(vma.start) == size)
            .collect()
    };
    let hits = of(memory_bytes);
    if hits.is_empty() && memory_bytes > FIRECRACKER_LOW_RAM {
        let low = of(FIRECRACKER_LOW_RAM);
        let high = of(memory_bytes - FIRECRACKER_LOW_RAM);
        match (low.as_slice(), high.as_slice()) {
            ([one], [two]) if one.start != two.start => {
                return one.totals.checked_add(two.totals);
            }
            // A guest of 6 GiB has two equal parts, so both lists hold both.
            ([one, two], [first, _]) if one.start == first.start => {
                return one.totals.checked_add(two.totals);
            }
            _ => {}
        }
    }
    match hits.as_slice() {
        [one] => Ok(one.totals),
        [] => {
            let mut sizes: Vec<u64> = vmas
                .iter()
                .map(|vma| vma.end.saturating_sub(vma.start))
                .collect();
            sizes.sort_unstable_by(|left, right| right.cmp(left));
            sizes.truncate(8);
            Err(format!(
                "no VMA is {memory_bytes} bytes; largest mappings: {sizes:?}"
            ))
        }
        many => Err(format!("{} VMAs are {memory_bytes} bytes", many.len())),
    }
}

/// Split RSS into keyframe-shared bytes and everything else.
///
/// `keyframe` is false for a cold-boot memfd and for a full memfd copy.
/// Those report `shared_bytes == 0` and `private_bytes == RSS`, even
/// when `smaps` calls the memfd shared. `keyframe` is true when the
/// mapping is the keyframe file: private is `Anonymous` (copy-on-write
/// pages and `Ksm`), and shared is the rest of RSS, the pages still
/// backed by the file.
///
/// # Errors
/// A counter overflows, `Anonymous` exceeds RSS, or `Ksm` exceeds
/// `Anonymous`.
pub(crate) fn split_resident(totals: SmapsTotals, keyframe: bool) -> Result<Resident, String> {
    let sum = add_kb(totals.private_kb, totals.shared_kb, "rss parts")?;
    if totals.rss_kb != sum {
        return Err(format!(
            "rss {} kB != private+shared {sum} kB",
            totals.rss_kb
        ));
    }
    if totals.anonymous_kb > totals.rss_kb {
        return Err(format!(
            "anonymous {} kB exceeds rss {} kB",
            totals.anonymous_kb, totals.rss_kb
        ));
    }
    let rss = kb_to_bytes(totals.rss_kb, "rss")?;
    if !keyframe {
        return Ok(Resident {
            private_bytes: rss,
            shared_bytes: 0,
        });
    }
    if totals.ksm_kb > totals.anonymous_kb {
        return Err(format!(
            "ksm {} kB exceeds anonymous {} kB",
            totals.ksm_kb, totals.anonymous_kb
        ));
    }
    let private = kb_to_bytes(totals.anonymous_kb, "private")?;
    Ok(Resident {
        private_bytes: private,
        shared_bytes: rss - private,
    })
}

/// Convert a `CLK_TCK` tick count into nanoseconds.
///
/// # Errors
/// `hz` is zero, or the product overflows `u64`.
pub(crate) fn ticks_to_ns(ticks: u64, hz: u64) -> Result<u64, String> {
    if hz == 0 {
        return Err("clock tick rate is 0".to_string());
    }
    let ns = ticks
        .checked_mul(1_000_000_000)
        .ok_or_else(|| format!("cpu ticks {ticks} overflow nanoseconds"))?;
    Ok(ns / hz)
}

/// Sum utime+stime of these kernel threads.
///
/// # Errors
/// `tids` is empty, a thread has no `stat`, or the sum overflows.
pub(crate) fn thread_ticks(tids: &[u32]) -> Result<u64, String> {
    if tids.is_empty() {
        return Err("no vCPU kernel tids".to_string());
    }
    let mut sum = 0_u64;
    for tid in tids {
        let ticks = crate::cpu_sample::task_cpu_ticks(*tid)
            .ok_or_else(|| format!("no /proc/{tid}/task/{tid}/stat for a vCPU thread"))?;
        sum = sum
            .checked_add(ticks)
            .ok_or_else(|| "vCPU tick sum overflowed".to_string())?;
    }
    Ok(sum)
}

/// Sum utime+stime of every thread of `pid` whose `comm` contains `vcpu`.
///
/// Returns `(ticks, thread count)`. Firecracker names those threads
/// `fc_vcpu <n>`. A process with none is an error that lists the comms
/// it did see, rather than a report of zero CPU.
///
/// # Errors
/// `/proc/<pid>/task` cannot be read, a `comm` or `stat` is missing, or
/// no thread is a vCPU.
pub(crate) fn vcpu_ticks(pid: u32) -> Result<(u64, u32), String> {
    let dir = format!("/proc/{pid}/task");
    let entries = fs::read_dir(&dir).map_err(|err| format!("read {dir}: {err}"))?;
    let mut ticks = 0_u64;
    let mut count = 0_u32;
    let mut comms = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| format!("read {dir}: {err}"))?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let tid: u32 = name
            .parse()
            .map_err(|_| format!("task id {name} in {dir} is not a tid"))?;
        let comm_path = format!("{dir}/{tid}/comm");
        let comm =
            fs::read_to_string(&comm_path).map_err(|err| format!("read {comm_path}: {err}"))?;
        let comm = comm.trim();
        comms.push(comm.to_string());
        if !comm.contains("vcpu") {
            continue;
        }
        let got = crate::cpu_sample::task_cpu_ticks(tid)
            .ok_or_else(|| format!("no stat for vcpu tid {tid} ({comm})"))?;
        ticks = ticks
            .checked_add(got)
            .ok_or_else(|| "vcpu tick sum overflowed".to_string())?;
        count = count
            .checked_add(1)
            .ok_or_else(|| "vcpu thread count overflowed".to_string())?;
    }
    if count == 0 {
        return Err(format!(
            "no vcpu thread in {dir}; comms: {}",
            comms.join(", ")
        ));
    }
    Ok((ticks, count))
}

struct OpenVma {
    start: u64,
    end: u64,
    rss: Option<u64>,
    private_clean: Option<u64>,
    private_dirty: Option<u64>,
    shared_clean: Option<u64>,
    shared_dirty: Option<u64>,
    ksm: Option<u64>,
    anonymous: Option<u64>,
}

impl OpenVma {
    fn new(start: u64, end: u64) -> Self {
        Self {
            start,
            end,
            rss: None,
            private_clean: None,
            private_dirty: None,
            shared_clean: None,
            shared_dirty: None,
            ksm: None,
            anonymous: None,
        }
    }
}

#[derive(Clone, Copy)]
enum Field {
    Rss,
    PrivateClean,
    PrivateDirty,
    SharedClean,
    SharedDirty,
    Ksm,
    Anonymous,
}

const SMAPS_KEYS: &[(&str, Field)] = &[
    ("Rss:", Field::Rss),
    ("Private_Clean:", Field::PrivateClean),
    ("Private_Dirty:", Field::PrivateDirty),
    ("Shared_Clean:", Field::SharedClean),
    ("Shared_Dirty:", Field::SharedDirty),
    // Linux 6.8 prints `KSM:`. Older notes and our fixtures use `Ksm:`.
    ("Ksm:", Field::Ksm),
    ("KSM:", Field::Ksm),
    ("Anonymous:", Field::Anonymous),
];

fn vma_header(line: &str) -> Option<(u64, u64)> {
    let (range, _) = line.split_once(' ')?;
    let (start, end) = range.split_once('-')?;
    if start.is_empty()
        || end.is_empty()
        || !start.bytes().all(|byte| byte.is_ascii_hexdigit())
        || !end.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }
    let start = u64::from_str_radix(start, 16).ok()?;
    let end = u64::from_str_radix(end, 16).ok()?;
    Some((start, end))
}

fn classify(line: &str) -> Option<Field> {
    let trimmed = line.trim_start();
    SMAPS_KEYS
        .iter()
        .find(|(key, _)| trimmed.starts_with(key))
        .map(|(_, field)| *field)
}

/// `Ok(true)` when `line` was a counter this parser keeps.
fn apply_field(open: Option<&mut OpenVma>, line: &str, line_no: usize) -> Result<bool, String> {
    let Some(field) = classify(line) else {
        return Ok(false);
    };
    let Some(open) = open else {
        return Err(format!("smaps line {line_no}: counter before a VMA header"));
    };
    let value = parse_kb(line, line_no)?;
    let slot = match field {
        Field::Rss => &mut open.rss,
        Field::PrivateClean => &mut open.private_clean,
        Field::PrivateDirty => &mut open.private_dirty,
        Field::SharedClean => &mut open.shared_clean,
        Field::SharedDirty => &mut open.shared_dirty,
        Field::Ksm => &mut open.ksm,
        Field::Anonymous => &mut open.anonymous,
    };
    if slot.is_some() {
        return Err(format!(
            "smaps line {line_no}: repeated counter on VMA {:#x}-{:#x}",
            open.start, open.end
        ));
    }
    *slot = Some(value);
    Ok(true)
}

fn parse_kb(line: &str, line_no: usize) -> Result<u64, String> {
    let trimmed = line.trim();
    let Some((_, rest)) = trimmed.split_once(':') else {
        return Err(format!("smaps line {line_no}: counter has no value"));
    };
    let rest = rest.trim();
    let Some(num) = rest.strip_suffix("kB") else {
        return Err(format!(
            "smaps line {line_no}: counter is not in kB: {trimmed}"
        ));
    };
    num.trim()
        .parse()
        .map_err(|_| format!("smaps line {line_no}: counter is not a number: {trimmed}"))
}

fn finish(open: &OpenVma) -> Result<Vma, String> {
    let rss = required(open.rss, "Rss", open.start, open.end)?;
    let private_clean = required(open.private_clean, "Private_Clean", open.start, open.end)?;
    let private_dirty = required(open.private_dirty, "Private_Dirty", open.start, open.end)?;
    let shared_clean = required(open.shared_clean, "Shared_Clean", open.start, open.end)?;
    let shared_dirty = required(open.shared_dirty, "Shared_Dirty", open.start, open.end)?;
    let ksm = required(open.ksm, "Ksm", open.start, open.end)?;
    let anonymous = required(open.anonymous, "Anonymous", open.start, open.end)?;
    let private_kb = add_kb(private_clean, private_dirty, "private")?;
    let shared_kb = add_kb(shared_clean, shared_dirty, "shared")?;
    let sum = add_kb(private_kb, shared_kb, "rss parts")?;
    if rss != sum {
        return Err(format!(
            "VMA {:#x}-{:#x}: Rss {rss} kB != private+shared {sum} kB",
            open.start, open.end
        ));
    }
    Ok(Vma {
        start: open.start,
        end: open.end,
        totals: SmapsTotals {
            rss_kb: rss,
            private_kb,
            shared_kb,
            ksm_kb: ksm,
            anonymous_kb: anonymous,
        },
    })
}

fn required(value: Option<u64>, name: &str, start: u64, end: u64) -> Result<u64, String> {
    value.ok_or_else(|| format!("VMA {start:#x}-{end:#x}: smaps has no {name} line"))
}

fn add_kb(left: u64, right: u64, what: &str) -> Result<u64, String> {
    left.checked_add(right)
        .ok_or_else(|| format!("smaps {what} counter overflowed"))
}

fn kb_to_bytes(kb: u64, what: &str) -> Result<u64, String> {
    kb.checked_mul(1024)
        .ok_or_else(|| format!("{what} overflows bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vma(start: &str, end: &str, counters: [u64; 7]) -> String {
        let [rss, private_clean, private_dirty, shared_clean, shared_dirty, ksm, anonymous] =
            counters;
        format!(
            "{start}-{end} rw-s 00000000 00:00 0\n\
             Rss: {rss} kB\n\
             Private_Clean: {private_clean} kB\n\
             Private_Dirty: {private_dirty} kB\n\
             Shared_Clean: {shared_clean} kB\n\
             Shared_Dirty: {shared_dirty} kB\n\
             Ksm: {ksm} kB\n\
             Anonymous: {anonymous} kB\n"
        )
    }

    #[test]
    fn cold_boot_shared_memfd_counts_as_private() {
        let vmas = parse_smaps(&vma("1000", "5000", [100, 0, 0, 0, 100, 0, 0])).expect("parse");
        let totals = totals_covering(&vmas, 0x1000, 0x4000).expect("cover");
        let resident = split_resident(totals, false).expect("split");
        assert_eq!(resident.shared_bytes, 0);
        assert_eq!(resident.private_bytes, 100 * 1024);
    }

    #[test]
    fn keyframe_shared_pages_stay_shared_and_private_pages_do_not() {
        let vmas = parse_smaps(&vma("1000", "5000", [500, 0, 100, 400, 0, 0, 100])).expect("parse");
        let totals = totals_covering(&vmas, 0x1000, 0x4000).expect("cover");
        let resident = split_resident(totals, true).expect("split");
        assert_eq!(resident.shared_bytes, 400 * 1024);
        assert_eq!(resident.private_bytes, 100 * 1024);
    }

    #[test]
    fn the_kernel_prints_ksm_in_capitals() {
        let text = vma("1000", "5000", [500, 0, 100, 400, 0, 50, 150]).replace("Ksm:", "KSM:");
        let vmas = parse_smaps(&text).expect("parse");
        let totals = totals_covering(&vmas, 0x1000, 0x4000).expect("cover");
        let resident = split_resident(totals, true).expect("split");
        assert_eq!(resident.shared_bytes, 350 * 1024);
        assert_eq!(resident.private_bytes, 150 * 1024);
    }

    #[test]
    fn ksm_pages_are_not_keyframe_shared() {
        let vmas =
            parse_smaps(&vma("1000", "5000", [500, 0, 100, 400, 0, 50, 150])).expect("parse");
        let totals = totals_covering(&vmas, 0x1000, 0x4000).expect("cover");
        let resident = split_resident(totals, true).expect("split");
        assert_eq!(resident.shared_bytes, 350 * 1024);
        assert_eq!(resident.private_bytes, 150 * 1024);
    }

    #[test]
    fn a_file_page_mapped_once_is_still_the_keyframe() {
        // mapcount 1: smaps calls the file page Private_Clean and leaves
        // Anonymous at 0. It is still the keyframe.
        let vmas = parse_smaps(&vma("1000", "5000", [100, 100, 0, 0, 0, 0, 0])).expect("parse");
        let totals = totals_covering(&vmas, 0x1000, 0x4000).expect("cover");
        let resident = split_resident(totals, true).expect("split");
        assert_eq!(resident.shared_bytes, 100 * 1024);
        assert_eq!(resident.private_bytes, 0);
    }

    #[test]
    fn adjacent_vmas_tile_a_span_and_a_gap_is_an_error() {
        let text = format!(
            "{}{}",
            vma("1000", "3000", [8, 8, 0, 0, 0, 0, 0]),
            vma("3000", "5000", [8, 0, 0, 8, 0, 0, 0])
        );
        let vmas = parse_smaps(&text).expect("parse");
        let totals = totals_covering(&vmas, 0x1000, 0x4000).expect("tile");
        assert_eq!(totals.rss_kb, 16);
        let gap = format!(
            "{}{}",
            vma("1000", "2000", [4, 4, 0, 0, 0, 0, 0]),
            vma("3000", "5000", [8, 8, 0, 0, 0, 0, 0])
        );
        let gapped = parse_smaps(&gap).expect("parse");
        let err = totals_covering(&gapped, 0x1000, 0x4000).expect_err("gap");
        assert!(err.contains("gap"), "{err}");
    }

    #[test]
    fn a_vma_outside_the_span_and_a_missing_span_are_errors() {
        let vmas = parse_smaps(&vma("0", "8000", [32, 32, 0, 0, 0, 0, 0])).expect("parse");
        let outside = totals_covering(&vmas, 0x1000, 0x4000).expect_err("outside");
        assert!(outside.contains("not contained"), "{outside}");
        let missing = totals_covering(&vmas, 0x9000, 0x1000).expect_err("missing");
        assert!(missing.contains("no VMA"), "{missing}");
    }

    #[test]
    fn one_mapping_of_the_guest_size_is_guest_ram() {
        let text = format!(
            "{}{}",
            vma("1000", "2000", [4, 4, 0, 0, 0, 0, 0]),
            vma("3000", "7000", [16, 0, 16, 0, 0, 0, 0])
        );
        let vmas = parse_smaps(&text).expect("parse");
        let totals = totals_of_size(&vmas, 0x4000).expect("size");
        assert_eq!(totals.private_kb, 16);
        let dup = format!(
            "{}{}",
            vma("1000", "5000", [16, 16, 0, 0, 0, 0, 0]),
            vma("8000", "c000", [16, 16, 0, 0, 0, 0, 0])
        );
        let two = parse_smaps(&dup).expect("parse");
        let err = totals_of_size(&two, 0x4000).expect_err("two");
        assert!(err.contains("2 VMAs"), "{err}");
        let none = totals_of_size(&vmas, 0x100).expect_err("none");
        assert!(none.contains("no VMA"), "{none}");
    }

    #[test]
    fn a_guest_above_3_gib_is_two_mappings() {
        const GIB: u64 = 1 << 30;
        let map = |sizes: &[u64]| {
            let mut text = String::new();
            let mut at = 1 << 40;
            for size in sizes {
                let (start, end) = (format!("{at:x}"), format!("{:x}", at + size));
                text.push_str(&vma(&start, &end, [16, 0, 16, 0, 0, 0, 0]));
                at += size + 0x1000;
            }
            parse_smaps(&text).expect("parse")
        };
        // 5 GiB + 832 MiB, as Firecracker showed it on a node.
        let real = 6_241_124_352;
        let totals = totals_of_size(&map(&[3 * GIB, real - 3 * GIB, 0x29_0000]), real);
        assert_eq!(totals.expect("two parts").private_kb, 32);
        let even = totals_of_size(&map(&[3 * GIB, 3 * GIB]), 6 * GIB);
        assert_eq!(even.expect("equal parts").private_kb, 32);
        for wrong in [
            &[3 * GIB][..],
            &[real - 3 * GIB],
            &[3 * GIB, 3 * GIB, real - 3 * GIB],
            &[3 * GIB, real - 3 * GIB, real - 3 * GIB],
        ] {
            let err = totals_of_size(&map(wrong), real).expect_err("not guest RAM");
            assert!(err.contains("no VMA"), "{err}");
        }
        assert!(totals_of_size(&map(&[3 * GIB; 3]), 6 * GIB).is_err());
    }

    #[test]
    fn a_missing_counter_or_a_bad_rss_is_an_error() {
        let no_ksm = "\
1000-2000 rw-p 00000000 00:00 0
Rss: 4 kB
Private_Clean: 4 kB
Private_Dirty: 0 kB
Shared_Clean: 0 kB
Shared_Dirty: 0 kB
";
        let err = parse_smaps(no_ksm).expect_err("ksm");
        assert!(err.contains("Ksm"), "{err}");
        let no_anon = "\
1000-2000 rw-p 00000000 00:00 0
Rss: 4 kB
Private_Clean: 4 kB
Private_Dirty: 0 kB
Shared_Clean: 0 kB
Shared_Dirty: 0 kB
Ksm: 0 kB
";
        let err = parse_smaps(no_anon).expect_err("anon");
        assert!(err.contains("Anonymous"), "{err}");
        let bad = vma("1000", "2000", [8, 4, 0, 0, 0, 0, 0]);
        let err = parse_smaps(&bad).expect_err("rss");
        assert!(err.contains("Rss"), "{err}");
    }

    #[test]
    fn ticks_become_nanoseconds_and_a_zero_rate_is_an_error() {
        assert_eq!(ticks_to_ns(100, 100).expect("ns"), 1_000_000_000);
        assert!(ticks_to_ns(1, 0).is_err());
        assert!(ticks_to_ns(u64::MAX, 1).is_err());
    }
}
