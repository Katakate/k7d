//! Print this host's CPU profile as JSON.
//!
//! The hash is [`k7d_bundle::cpu::prepare_profile_leaves`] of
//! `KVM_GET_SUPPORTED_CPUID`, the same bytes `k7d` publishes.

#![warn(clippy::undocumented_unsafe_blocks)]

use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::process::ExitCode;

use k7d_bundle::cpu::{cpuid_hash, on_lowest_cpu, prepare_profile_leaves, CpuidLeaf};
use k7d_bundle::{CpuProfile, Virt};

const N: usize = 80;

#[repr(C)]
struct Entry {
    function: u32,
    index: u32,
    flags: u32,
    eax: u32,
    ebx: u32,
    ecx: u32,
    edx: u32,
    padding: [u32; 3],
}

#[repr(C)]
struct Cpuid2 {
    nent: u32,
    padding: u32,
    entries: [Entry; N],
}

fn main() -> ExitCode {
    match on_lowest_cpu(run).and_then(|done| done) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("k7-host-cpu: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut buf = Cpuid2 {
        nent: u32::try_from(N).unwrap_or(u32::MAX),
        padding: 0,
        entries: std::array::from_fn(|_| Entry {
            function: 0,
            index: 0,
            flags: 0,
            eax: 0,
            ebx: 0,
            ecx: 0,
            edx: 0,
            padding: [0; 3],
        }),
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .map_err(|e| format!("open /dev/kvm: {e}"))?;
    // `_IOWR(KVMIO, 0x05, struct kvm_cpuid2)` encodes the 8-byte header.
    const KVM_GET_SUPPORTED_CPUID: libc::c_ulong = (3 << 30) | (8 << 16) | (0xae << 8) | 0x05;
    // SAFETY: `file` is `/dev/kvm`. `buf` is a `kvm_cpuid2` with room
    // for `nent` entries. The ioctl writes those entries and `nent`.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), KVM_GET_SUPPORTED_CPUID, &mut buf) };
    if rc < 0 {
        return Err(format!(
            "KVM_GET_SUPPORTED_CPUID: {}",
            io::Error::last_os_error()
        ));
    }
    let n = buf.nent as usize;
    if n > N {
        return Err(format!("KVM_GET_SUPPORTED_CPUID returned {n} entries"));
    }
    let mut leaves: Vec<CpuidLeaf> = buf.entries[..n]
        .iter()
        .map(|entry| CpuidLeaf {
            function: entry.function,
            index: entry.index,
            flags: entry.flags,
            eax: entry.eax,
            ebx: entry.ebx,
            ecx: entry.ecx,
            edx: entry.edx,
        })
        .collect();
    let virt = if host_hypervisor() {
        Virt::Nested
    } else {
        Virt::Metal
    };
    prepare_profile_leaves(&mut leaves);
    let leaf0 = find(&leaves, 0, 0)?;
    let leaf1 = find(&leaves, 1, 0)?;
    let xsave = find(&leaves, 0xD, 0)?;
    let (family, model, stepping) = decode_fms(leaf1.eax);
    let profile = CpuProfile {
        vendor: vendor(leaf0)?,
        family,
        model,
        stepping,
        cpuid_hash: cpuid_hash(&leaves, (u64::from(xsave.edx) << 32) | u64::from(xsave.eax)),
        kvm_capabilities: Vec::new(),
        virt,
    };
    let mut out = serde_json::to_vec(&profile).map_err(|e| format!("serialize: {e}"))?;
    out.push(b'\n');
    io::stdout()
        .write_all(&out)
        .map_err(|e| format!("write stdout: {e}"))?;
    Ok(())
}

fn find(leaves: &[CpuidLeaf], function: u32, index: u32) -> Result<&CpuidLeaf, String> {
    leaves
        .iter()
        .find(|leaf| leaf.function == function && leaf.index == index)
        .ok_or_else(|| format!("missing cpuid leaf {function:#x} subleaf {index}"))
}

fn vendor(leaf: &CpuidLeaf) -> Result<String, String> {
    let mut bytes = [0u8; 12];
    bytes[0..4].copy_from_slice(&leaf.ebx.to_le_bytes());
    bytes[4..8].copy_from_slice(&leaf.edx.to_le_bytes());
    bytes[8..12].copy_from_slice(&leaf.ecx.to_le_bytes());
    let text = std::str::from_utf8(&bytes).map_err(|e| format!("vendor: {e}"))?;
    if !text.chars().all(|c| c.is_ascii_graphic()) {
        return Err(format!("vendor {text:?} is not a vendor string"));
    }
    Ok(text.to_string())
}

fn decode_fms(eax: u32) -> (u32, u32, u32) {
    let stepping = eax & 0xf;
    let mut model = (eax >> 4) & 0xf;
    let mut family = (eax >> 8) & 0xf;
    if family == 0xf {
        family += (eax >> 20) & 0xff;
    }
    if family == 0x6 || family >= 0xf {
        model += ((eax >> 16) & 0xf) << 4;
    }
    (family, model, stepping)
}

fn host_hypervisor() -> bool {
    // SAFETY: CPUID leaf 1 does not fault on x86_64.
    let result = unsafe { std::arch::x86_64::__cpuid(1) };
    result.ecx & (1 << 31) != 0
}
