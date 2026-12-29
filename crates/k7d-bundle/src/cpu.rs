//! CPU profile comparison, and the CPUID hash preimage.
//!
//! A hash of the guest-visible CPUID leaves and the
//! XSAVE feature mask, and exact equality of that hash plus the vendor
//! string. It does not define the bytes that go into the hash. The
//! layout below is the one this tree hashes. It is not a spec decision;
//! a revision that names different bytes should replace [`cpuid_hash`].

use sha2::{Digest, Sha256};

use k7d_proto::bundle::CpuProfile;

/// One guest-visible CPUID leaf.
#[derive(Clone, Copy)]
pub struct CpuidLeaf {
    /// Leaf number (`eax` in).
    pub function: u32,
    /// Subleaf (`ecx` in).
    pub index: u32,
    /// `kvm_cpuid_entry2.flags`.
    pub flags: u32,
    /// `eax` out.
    pub eax: u32,
    /// `ebx` out.
    pub ebx: u32,
    /// `ecx` out.
    pub ecx: u32,
    /// `edx` out.
    pub edx: u32,
}

/// Drop ids of the host CPU that answered `KVM_GET_SUPPORTED_CPUID`.
///
/// Leaf 1 `ebx` bits 31:24 and leaf `0xB` / `0x1F` `edx` are that
/// processor's APIC id. Leaf `0x8000001E` is the AMD extended APIC id
/// and the compute-unit id. None of those is the CPU model. The same
/// socket hashes differently depending on which CPU took the ioctl,
/// and two identical hosts then fail [`compare_cpu`]. The guest APIC
/// id is assigned per vCPU later. Also sets the hypervisor bit and the
/// KVM paravirt leaf the profile hash has always included.
pub fn prepare_profile_leaves(leaves: &mut [CpuidLeaf]) {
    /// CPUID.1:ECX[31].
    const HYPERVISOR: u32 = 1 << 31;
    /// `KVM_FEATURE_CLOCKSOURCE2` | `KVM_FEATURE_CLOCKSOURCE_STABLE_BIT`.
    const KVM_PV_FEATURES: u32 = (1 << 3) | (1 << 24);
    for leaf in leaves {
        match leaf.function {
            0x1 => {
                leaf.ecx |= HYPERVISOR;
                if leaf.index == 0 {
                    leaf.ebx &= 0x00ff_ffff;
                }
            }
            0xB | 0x1F => leaf.edx = 0,
            0x8000_001E => {
                leaf.eax = 0;
                leaf.ebx = 0;
            }
            0x4000_0001 => {
                leaf.eax &= KVM_PV_FEATURES;
                leaf.edx = 0;
            }
            _ => {}
        }
    }
}

/// Run `read` on the lowest-numbered CPU this process may use.
///
/// The cores of a hybrid Intel processor report different CPUID leaves,
/// so a profile read wherever the thread happens to run can differ from
/// one call to the next on the same host. `read` runs on a thread of its
/// own; the caller's affinity does not change.
///
/// # Errors
///
/// Returns an error when the affinity cannot be read or set, or `read`
/// panics.
pub fn on_lowest_cpu<T: Send>(read: impl FnOnce() -> T + Send) -> Result<T, String> {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                pin_to_lowest_cpu()?;
                Ok(read())
            })
            .join()
            .map_err(|_| "the cpu profile thread panicked".to_string())?
    })
}

fn pin_to_lowest_cpu() -> Result<(), String> {
    let size = std::mem::size_of::<libc::cpu_set_t>();
    // SAFETY: `cpu_set_t` is a plain bit array; all zeroes is the empty set.
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    // SAFETY: `set` is `size` writable bytes. Pid 0 is this thread.
    if unsafe { libc::sched_getaffinity(0, size, &mut set) } != 0 {
        return Err(format!(
            "sched_getaffinity: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `cpu` is below `CPU_SETSIZE`, the number of bits in `set`.
    let lowest = (0..libc::CPU_SETSIZE as usize).find(|&cpu| unsafe { libc::CPU_ISSET(cpu, &set) });
    let lowest = lowest.ok_or("this process may run on no cpu")?;
    // SAFETY: as above, for both calls.
    unsafe {
        libc::CPU_ZERO(&mut set);
        libc::CPU_SET(lowest, &mut set);
    }
    // SAFETY: `set` is `size` readable bytes. Pid 0 is this thread.
    if unsafe { libc::sched_setaffinity(0, size, &set) } != 0 {
        return Err(format!(
            "sched_setaffinity to cpu {lowest}: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Hex sha256 of `leaves` and `xsave_mask`.
///
/// Preimage, little-endian, in this order:
///
/// - `u32` leaf count
/// - each leaf sorted by `(function, index, flags)`: those three fields
///   then `eax`, `ebx`, `ecx`, `edx`, each a `u32`
/// - `u64` XSAVE mask (`leaf 0xD` subleaf 0: `edx << 32 | eax`)
pub fn cpuid_hash(leaves: &[CpuidLeaf], xsave_mask: u64) -> String {
    let mut ordered = leaves.to_vec();
    ordered.sort_by_key(|leaf| (leaf.function, leaf.index, leaf.flags));
    let mut hasher = Sha256::new();
    hasher.update((ordered.len() as u32).to_le_bytes());
    for leaf in &ordered {
        for word in [
            leaf.function,
            leaf.index,
            leaf.flags,
            leaf.eax,
            leaf.ebx,
            leaf.ecx,
            leaf.edx,
        ] {
            hasher.update(word.to_le_bytes());
        }
    }
    hasher.update(xsave_mask.to_le_bytes());
    hex_bytes(&hasher.finalize())
}

/// Exact vendor and CPUID-hash match. The error contains both profiles.
pub fn compare_cpu(local: &CpuProfile, bundle: &CpuProfile) -> Result<(), String> {
    if local.vendor == bundle.vendor && local.cpuid_hash == bundle.cpuid_hash {
        return Ok(());
    }
    Err(format!(
        "cpu profile mismatch\nlocal: {}\nbundle: {}",
        profile_text(local),
        profile_text(bundle)
    ))
}

fn profile_text(profile: &CpuProfile) -> String {
    serde_json::to_string(profile)
        .unwrap_or_else(|e| format!("<cpu profile failed to serialize: {e}>"))
}

pub fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0xf) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use k7d_proto::bundle::Virt;

    fn profile(vendor: &str, hash: &str) -> CpuProfile {
        CpuProfile {
            vendor: vendor.to_string(),
            family: 25,
            model: 97,
            stepping: 2,
            cpuid_hash: hash.to_string(),
            kvm_capabilities: vec![1, 9],
            virt: Virt::Metal,
        }
    }

    #[test]
    fn equal_vendor_and_hash_match() {
        let one = profile("AuthenticAMD", "aa");
        compare_cpu(&one, &one).unwrap();
    }

    #[test]
    fn vendor_swap_names_both_profiles() {
        let err = compare_cpu(
            &profile("AuthenticAMD", "aa"),
            &profile("GenuineIntel", "aa"),
        )
        .unwrap_err();
        assert!(err.contains("AuthenticAMD"), "{err}");
        assert!(err.contains("GenuineIntel"), "{err}");
        assert!(err.contains("cpu profile mismatch"), "{err}");
    }

    #[test]
    fn hash_mismatch_names_both_profiles() {
        let err = compare_cpu(
            &profile("AuthenticAMD", "aa"),
            &profile("AuthenticAMD", "bb"),
        )
        .unwrap_err();
        assert!(err.contains("aa"), "{err}");
        assert!(err.contains("bb"), "{err}");
    }

    #[test]
    fn on_lowest_cpu_ignores_where_the_caller_runs() {
        // SAFETY: `sched_getcpu` takes no argument and touches no memory.
        let cpu = || unsafe { libc::sched_getcpu() };
        let mask = || {
            let status = std::fs::read_to_string("/proc/thread-self/status").unwrap();
            let line = status.lines().find(|l| l.starts_with("Cpus_allowed_list"));
            line.unwrap().to_string()
        };
        let before = mask();
        let lowest = on_lowest_cpu(cpu).unwrap();
        for _ in 0..50 {
            assert_eq!(on_lowest_cpu(cpu).unwrap(), lowest);
        }
        let first = before.split_whitespace().nth(1).unwrap();
        let first = first.split(['-', ',']).next().unwrap();
        assert_eq!(first, lowest.to_string());
        assert_eq!(mask(), before, "the caller's affinity changed");
    }

    #[test]
    fn cpuid_hash_is_stable_and_order_independent() {
        let a = CpuidLeaf {
            function: 1,
            index: 0,
            flags: 0,
            eax: 1,
            ebx: 2,
            ecx: 3,
            edx: 4,
        };
        let b = CpuidLeaf {
            function: 0,
            index: 0,
            flags: 0,
            eax: 9,
            ebx: 8,
            ecx: 7,
            edx: 6,
        };
        let forward = cpuid_hash(&[a, b], 0x11);
        let backward = cpuid_hash(&[b, a], 0x11);
        assert_eq!(forward, backward);
        assert_ne!(forward, cpuid_hash(&[a, b], 0x12));
        assert_eq!(forward.len(), 64);
    }

    #[test]
    fn apic_id_does_not_change_the_profile_hash() {
        let mut here = vec![
            CpuidLeaf {
                function: 1,
                index: 0,
                flags: 0,
                eax: 0,
                ebx: 0x050c_0800,
                ecx: 0x76f8_3203,
                edx: 0,
            },
            CpuidLeaf {
                function: 0xB,
                index: 0,
                flags: 1,
                eax: 0,
                ebx: 0,
                ecx: 0,
                edx: 5,
            },
        ];
        let mut there = here.clone();
        there[0].ebx = 0x030c_0800;
        there[1].edx = 3;
        prepare_profile_leaves(&mut here);
        prepare_profile_leaves(&mut there);
        assert_eq!(cpuid_hash(&here, 0), cpuid_hash(&there, 0));
        // Bit 0 of this ecx is already set. Flip a clear feature bit.
        here[0].ecx ^= 1 << 1;
        assert_ne!(cpuid_hash(&here, 0), cpuid_hash(&there, 0));
    }
}
