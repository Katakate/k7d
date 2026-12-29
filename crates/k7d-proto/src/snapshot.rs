//! Named-snapshot records returned by `sandbox_snapshot_list` and stored
//! as `snapshot.json`. The directory layout stays in the daemon.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::guest::Backend;

fn legacy_backend() -> Backend {
    Backend::Native
}

/// Network identity a fork from this snapshot must reproduce: the guest
/// kept this slot's IP and MAC in memory.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotNet {
    /// `vm_index` on the sandbox's bridge.
    pub vm_index: u32,
    /// Whether the TAP sat in the pod's CNI netns.
    pub in_pod: bool,
    /// The bridge's egress posture, inherited by every fork.
    pub egress: crate::netjail::EgressPolicy,
}

/// One writable disk captured with the snapshot.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotDisk {
    /// Device index (`/dev/vd{a+index}` on the native backend).
    pub index: usize,
    /// Host path the live VM served the device from.
    pub live_path: PathBuf,
    /// Clone file name under the snapshot's `disks/` directory. Empty on Firecracker,
    /// whose export keeps its own `disk-*` files beside `fc.json`.
    #[serde(default)]
    pub file: String,
}

/// On-disk record of one named snapshot.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRecord {
    /// Daemon-minted identity (`snap-` + 16 hex digits).
    pub snapshot_id: String,
    /// Identity of the memory keyframe, a random UUID.
    pub keyframe_uuid: String,
    /// Content digest of the keyframe files (everything in the snapshot
    /// directory except this record). Current writers store
    /// `sha256-v2:` plus 64 hex digits. rc1 and rc2 stored `sha256:`
    /// over those files; that prefix is a different format and is not
    /// compared with `sha256-v2:`. Empty on a record written before
    /// the field existed.
    #[serde(default)]
    pub content_digest: String,
    /// CRI sandbox the snapshot was taken of.
    pub sandbox_id: String,
    /// Kubernetes pod UID of that sandbox, when known.
    #[serde(default)]
    pub pod_uid: Option<String>,
    /// Kubernetes namespace of that pod, when the creator knew it.
    /// Kept on the record so a list still attributes a snapshot after
    /// the sandbox is gone.
    #[serde(default)]
    pub pod_namespace: Option<String>,
    /// Daemon VM id at snapshot time.
    pub vm_id: String,
    /// Caller-chosen name, unique per sandbox.
    pub name: String,
    /// Caller labels, returned as given.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// VMM engine; a snapshot loads only on the engine that wrote it.
    ///
    /// Omitted means native. A 0.11.0 record that leaves the field out,
    /// and any record written before the field existed, stays native.
    #[serde(default = "legacy_backend")]
    pub backend: Backend,
    /// Unix seconds at capture.
    pub created_at_unix: u64,
    /// Allocated bytes of the memory keyframe and state files.
    pub bytes_mem: u64,
    /// Allocated bytes of the writable-disk clones.
    pub bytes_disk: u64,
    /// Whether the keyframe was written as a dirty delta onto the
    /// previous one.
    pub incremental: bool,
    /// Guest RAM in MiB.
    pub memory_mb: u64,
    /// Guest vCPU count.
    pub vcpus: u32,
    /// Host CFS quota (µs) the sandbox ran under.
    #[serde(default)]
    pub cpu_quota: Option<u64>,
    /// CFS period (µs) paired with `cpu_quota`.
    #[serde(default)]
    pub cpu_period: Option<u64>,
    /// Writable disks captured.
    #[serde(default)]
    pub disks: Vec<SnapshotDisk>,
    /// Network slot, when the sandbox was networked.
    #[serde(default)]
    pub net: Option<SnapshotNet>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn omitted_backend_on_a_snapshot_record_is_native() {
        let snap: SnapshotRecord = serde_json::from_str(
            r#"{"snapshot_id":"s","keyframe_uuid":"k","sandbox_id":"x","vm_id":"y","name":"n","created_at_unix":1,"bytes_mem":0,"bytes_disk":0,"incremental":false,"memory_mb":256,"vcpus":1}"#,
        )
        .unwrap();
        assert_eq!(snap.backend, Backend::Native);
    }
}
