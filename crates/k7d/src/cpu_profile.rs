//! Host CPU profile written to [`k7d_bundle::CPU_PROFILE_PATH`].
//!
//! The hash covers `KVM_GET_SUPPORTED_CPUID` after
//! [`k7d_bundle::cpu::prepare_profile_leaves`]: the hypervisor bit, the
//! KVM paravirt leaf, and the host APIC ids cleared. `virt` is the
//! host's own CPUID hypervisor bit, not that guest view.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use k7d_bundle::cpu::{cpuid_hash, on_lowest_cpu, CpuidLeaf};
use k7d_bundle::{CpuProfile, Virt};
use kvm_ioctls::Kvm;

/// `KVM_CHECK_EXTENSION`: `_IO(KVMIO, 0x03)` with `KVMIO = 0xAE`.
const KVM_CHECK_EXTENSION: libc::c_ulong = 0xae03;

/// Collect the profile this host will put in a bundle.
///
/// # Errors
///
/// Returns an error when `/dev/kvm` cannot be opened, a CPUID leaf the
/// hash needs is missing, or `KVM_CHECK_EXTENSION` fails.
pub fn collect() -> Result<CpuProfile, String> {
    let kvm = Kvm::new().map_err(|e| format!("open /dev/kvm: {e}"))?;
    // kvm-ioctls rejects anything above `KVM_MAX_CPUID_ENTRIES` (80 in
    // kvm-bindings 0.10 fam-wrappers) with ENOMEM before the ioctl.
    // 256 never reaches KVM. The host lists are smaller than the cap
    // (measured 59 on AMD, 52 on Intel).
    let supported = on_lowest_cpu(|| kvm.get_supported_cpuid(kvm_bindings::KVM_MAX_CPUID_ENTRIES))?
        .map_err(|e| format!("KVM_GET_SUPPORTED_CPUID: {e}"))?;
    let mut leaves: Vec<CpuidLeaf> = supported
        .as_slice()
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
    // Same bytes `k7-host-cpu` hashes. APIC ids are not the model.
    k7d_bundle::cpu::prepare_profile_leaves(&mut leaves);
    let leaf0 = find_leaf(&leaves, 0, 0)?;
    let leaf1 = find_leaf(&leaves, 1, 0)?;
    let xsave = find_leaf(&leaves, 0xD, 0)?;
    let (family, model, stepping) = decode_fms(leaf1.eax);
    let xsave_mask = (u64::from(xsave.edx) << 32) | u64::from(xsave.eax);
    Ok(CpuProfile {
        vendor: vendor_string(leaf0)?,
        family,
        model,
        stepping,
        cpuid_hash: cpuid_hash(&leaves, xsave_mask),
        kvm_capabilities: kvm_capabilities(kvm.as_raw_fd())?,
        virt: if host_hypervisor_bit() {
            Virt::Nested
        } else {
            Virt::Metal
        },
    })
}

/// Write [`collect`] to `path`, replacing it by rename.
///
/// # Errors
///
/// Returns an error when the profile cannot be collected or the file
/// cannot be written.
pub fn publish(path: &Path) -> Result<CpuProfile, String> {
    let profile = collect()?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
    }
    let json =
        serde_json::to_vec_pretty(&profile).map_err(|e| format!("serialize cpu profile: {e}"))?;
    let tmp = path.with_extension("json.tmp");
    if tmp.exists() {
        fs::remove_file(&tmp).map_err(|e| format!("remove {}: {e}", tmp.display()))?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("create {}: {e}", tmp.display()))?;
    file.write_all(&json)
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path)
        .map_err(|e| format!("rename {} -> {}: {e}", tmp.display(), path.display()))?;
    Ok(profile)
}

fn find_leaf(leaves: &[CpuidLeaf], function: u32, index: u32) -> Result<&CpuidLeaf, String> {
    leaves
        .iter()
        .find(|leaf| leaf.function == function && leaf.index == index)
        .ok_or_else(|| format!("guest cpuid is missing leaf {function:#x} subleaf {index}"))
}

fn vendor_string(leaf: &CpuidLeaf) -> Result<String, String> {
    let mut bytes = [0u8; 12];
    bytes[0..4].copy_from_slice(&leaf.ebx.to_le_bytes());
    bytes[4..8].copy_from_slice(&leaf.edx.to_le_bytes());
    bytes[8..12].copy_from_slice(&leaf.ecx.to_le_bytes());
    let text = std::str::from_utf8(&bytes)
        .map_err(|e| format!("cpuid vendor {bytes:?} is not utf-8: {e}"))?;
    if !text.chars().all(|c| c.is_ascii_graphic()) {
        return Err(format!("cpuid vendor {text:?} is not a vendor string"));
    }
    Ok(text.to_string())
}

/// Display family, model, and stepping from CPUID.1 `eax`.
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

fn kvm_capabilities(fd: i32) -> Result<Vec<u32>, String> {
    let mut caps = Vec::new();
    for cap in 0..=255u32 {
        // SAFETY: `KVM_CHECK_EXTENSION` takes the capability number in
        // the third argument and does not dereference it. `fd` is the
        // open `/dev/kvm` descriptor.
        let rc = unsafe { libc::ioctl(fd, KVM_CHECK_EXTENSION, libc::c_ulong::from(cap)) };
        if rc < 0 {
            return Err(format!(
                "KVM_CHECK_EXTENSION {cap}: {}",
                std::io::Error::last_os_error()
            ));
        }
        if rc > 0 {
            caps.push(cap);
        }
    }
    Ok(caps)
}

fn host_hypervisor_bit() -> bool {
    // SAFETY: CPUID leaf 1 is architected and does not fault on x86_64.
    let result = unsafe { std::arch::x86_64::__cpuid(1) };
    result.ecx & (1 << 31) != 0
}

#[cfg(test)]
mod tests {
    use super::decode_fms;

    #[test]
    fn display_family_adds_the_extended_fields() {
        // Base family 6, extended model 5, model 0xe, stepping 3.
        let intel = 3 | (0xe << 4) | (6 << 8) | (5 << 16);
        assert_eq!(decode_fms(intel), (6, 0x5e, 3));
        // Base family 0xf + extended family 0xa = 25. Extended model 1, model 1.
        let amd = 2 | (1 << 4) | (0xf << 8) | (1 << 16) | (0xa << 20);
        assert_eq!(decode_fms(amd), (25, 0x11, 2));
    }
}
