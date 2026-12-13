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
}
