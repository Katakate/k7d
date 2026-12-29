//! What a VMM backend can do, as the `capabilities` control op reports it.
//!
//! The hyphenated names are k7 v1's vocabulary
//! (`k7.katakate.org/cap.<runtimeClass>.<capability>`). A bit is true
//! only when this daemon implements that operation for that backend.
//! `dilation`, `pci`, `ksm`, `virtio_fs`, `guest_debug`, and
//! `dilation_kvm_patch` are daemon facts k7 does not label.

use serde::{Deserialize, Serialize};

use crate::guest::Backend;

/// A capability the daemon refuses in one place when the backend lacks it.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    /// Warm fork of a running VM (`fork-live`).
    ForkLive,
    /// `warp_clock` (`clock-warp`).
    ClockWarp,
    /// Per-VM time dilation.
    Dilation,
    /// virtio-pci (`VmConfig.transport = pci`).
    Pci,
    /// Forks share one host page cache by default (`share-memory`).
    ShareMemory,
    /// `MADV_MERGEABLE` on the guest keyframe.
    Ksm,
    /// virtio-fs / hostPath.
    VirtioFs,
    /// Guest debug (breakpoints). Not implemented in this daemon.
    GuestDebug,
}

impl Capability {
    /// Name used in a refusal. `VirtioFs` stays `virtiofs` so the
    /// existing Firecracker refusal sentence does not change.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ForkLive => "fork-live",
            Self::ClockWarp => "clock-warp",
            Self::Dilation => "dilation",
            Self::Pci => "pci",
            Self::ShareMemory => "share-memory",
            Self::Ksm => "ksm",
            Self::VirtioFs => "virtiofs",
            Self::GuestDebug => "guest_debug",
        }
    }
}

/// Refusal for an operation the backend does not implement.
///
/// The shape matches the existing virtiofs refusal
/// (`virtiofs is not supported on backend Firecracker`) so callers keep
/// one string.
#[must_use]
pub fn unsupported(backend: Backend, capability: Capability) -> String {
    format!(
        "{} is not supported on backend {backend:?}",
        capability.as_str()
    )
}

/// The capability bits of one backend.
///
/// JSON names match k7 v1 one-to-one. Cross-node fork, replicate, and
/// migrate stay false. Snapshot export is true: a snapshot can be
/// copied without a dense dump, then restored and forked on the target.
/// Egress policy is CIDR, not FQDN.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    /// `pause_vm` / `sandbox_pause`.
    pub pause: bool,
    /// `sandbox_snapshot`.
    pub snapshot: bool,
    /// `sandbox_rollback`.
    pub rollback: bool,
    /// `fork_vm` of a running VM.
    #[serde(rename = "fork-live")]
    pub fork_live: bool,
    /// `fork_vm` with `snapshot_id` (`fork_from_snapshot`).
    #[serde(rename = "fork-snapshot")]
    pub fork_snapshot: bool,
    /// A fork whose source is on another node. Not in this tree.
    #[serde(rename = "fork-cross-node")]
    pub fork_cross_node: bool,
    /// Replica of a sandbox onto another node. Not in this tree.
    pub replicate: bool,
    /// Move a sandbox to another node. Not in this tree.
    pub migrate: bool,
    /// Copy a snapshot without a dense dump, then restore and fork it on the target.
    #[serde(rename = "snapshot-export")]
    pub snapshot_export: bool,
    /// `tree_fork` / `tree_fork_batch`: one cut for every member.
    #[serde(rename = "group-fork")]
    pub group_fork: bool,
    /// `warp_clock`. Both backends implement it. Firecracker still needs
    /// the carried KVM patch; [`Self::dilation_kvm_patch`] says whether
    /// this host has it.
    #[serde(rename = "clock-warp")]
    pub clock_warp: bool,
    /// Egress allow-list by DNS name. This daemon's policy is CIDR.
    #[serde(rename = "egress-fqdn")]
    pub egress_fqdn: bool,
    /// `VmConfig.docker` on both backends.
    pub docker: bool,
    /// The VMM is jailed out of the host's trust domain. Firecracker
    /// runs under the stock jailer. Native is one process with the daemon.
    #[serde(rename = "vm-isolation")]
    pub vm_isolation: bool,
    /// Forks share one host page cache without an extra flag. Native
    /// maps one keyframe. Firecracker shares only when a tree sets
    /// `fc_shared_load_mem`, so this bit is false there.
    #[serde(rename = "share-memory")]
    pub share_memory: bool,
    /// The backend has a dilation path.
    pub dilation: bool,
    /// This host's KVM accepts the carried dilation ioctl.
    pub dilation_kvm_patch: bool,
    /// virtio-pci.
    pub pci: bool,
    /// Guest RAM can be marked `MADV_MERGEABLE` in this process.
    /// Firecracker memory lives in the jailed VMM and cannot.
    pub ksm: bool,
    /// virtio-fs. Firecracker has no vhost-user-fs device.
    pub virtio_fs: bool,
    /// Breakpoint guest debug. False until that work is in this daemon.
    pub guest_debug: bool,
}

/// One backend's row in a `capabilities` reply.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendCapabilities {
    /// `native` or `firecracker`.
    pub kind: Backend,
    /// What that backend can do.
    pub capabilities: Capabilities,
}

/// The row for `kind`. `dilation_kvm_patch` is the host probe, copied
/// onto every row because dilation on either backend needs it.
#[must_use]
pub fn for_backend(kind: Backend, dilation_kvm_patch: bool) -> BackendCapabilities {
    let firecracker = matches!(kind, Backend::Firecracker);
    let capabilities = Capabilities {
        pause: true,
        snapshot: true,
        rollback: true,
        fork_live: true,
        fork_snapshot: true,
        fork_cross_node: false,
        replicate: false,
        migrate: false,
        snapshot_export: true,
        group_fork: true,
        clock_warp: true,
        egress_fqdn: false,
        docker: true,
        vm_isolation: firecracker,
        share_memory: !firecracker,
        dilation: true,
        dilation_kvm_patch,
        pci: true,
        ksm: !firecracker,
        virtio_fs: !firecracker,
        guest_debug: false,
    };
    BackendCapabilities { kind, capabilities }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_matches_what_the_backends_implement() {
        let native = for_backend(Backend::Native, true).capabilities;
        assert!(native.pause && native.snapshot && native.rollback);
        assert!(native.fork_live && native.fork_snapshot && native.group_fork);
        assert!(native.clock_warp && native.docker && native.share_memory);
        assert!(native.dilation && native.pci && native.ksm && native.virtio_fs);
        assert!(native.dilation_kvm_patch);
        assert!(!native.fork_cross_node && !native.replicate && !native.migrate);
        assert!(native.snapshot_export);
        assert!(!native.egress_fqdn && !native.vm_isolation);
        assert!(!native.guest_debug);

        let fc = for_backend(Backend::Firecracker, false).capabilities;
        assert!(fc.pause && fc.snapshot && fc.rollback);
        assert!(fc.fork_live && fc.fork_snapshot && fc.group_fork);
        assert!(fc.clock_warp && fc.docker && fc.dilation && fc.pci);
        assert!(fc.vm_isolation);
        assert!(!fc.share_memory && !fc.ksm && !fc.virtio_fs && !fc.guest_debug);
        assert!(!fc.fork_cross_node && !fc.replicate && !fc.migrate);
        assert!(fc.snapshot_export);
        assert!(!fc.egress_fqdn);
        assert!(!fc.dilation_kvm_patch);
    }

    #[test]
    fn json_names_match_k7() {
        let row = for_backend(Backend::Native, true);
        let json = serde_json::to_string(&row.capabilities).unwrap();
        for name in [
            "pause",
            "snapshot",
            "rollback",
            "fork-live",
            "fork-snapshot",
            "fork-cross-node",
            "replicate",
            "migrate",
            "snapshot-export",
            "group-fork",
            "clock-warp",
            "egress-fqdn",
            "docker",
            "vm-isolation",
            "share-memory",
        ] {
            assert!(json.contains(&format!("\"{name}\"")), "{json}");
        }
        assert!(!json.contains("live_fork"), "{json}");
        assert!(!json.contains("\"warp\""), "{json}");
        assert!(!json.contains("shared_page_cache"), "{json}");
    }

    #[test]
    fn virtiofs_refusal_keeps_the_existing_sentence() {
        assert_eq!(
            unsupported(Backend::Firecracker, Capability::VirtioFs),
            "virtiofs is not supported on backend Firecracker"
        );
        assert_eq!(Capability::ForkLive.as_str(), "fork-live");
        assert_eq!(Capability::ClockWarp.as_str(), "clock-warp");
        assert_eq!(Capability::ShareMemory.as_str(), "share-memory");
    }
}
