//! Control-socket wire types and the synchronous JSON-lines client.
//!
//! One JSON object per line. The daemon's accept loop stays in `k7d`.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;

use serde::{Deserialize, Serialize};

use crate::autowarp::{AutoWarpMode, AutoWarpStats};
use crate::capabilities::BackendCapabilities;
use crate::clock::ClockMode;
use crate::dilation::{DilationPolicyConfig, DilationPolicyMode};
use crate::guest::{AgentEndpoint, Backend};
use crate::ksm::KsmMember;
use crate::netjail::EgressPolicy;
use crate::snapshot::SnapshotRecord;
pub use crate::transport::Transport;
use crate::tree::{NodeInfo, TreeBudget};

/// Default control-socket path when neither `--socket` nor `K7D_SOCKET`
/// is given.
pub const DEFAULT_SOCKET: &str = "/run/k7d/k7d.sock";

/// Tree budget applied when a `tree_create*` request omits `budget`.
/// Documented default, not a silent fallback: sized for a node running
/// a handful of 256 MiB guests.
#[must_use]
pub fn default_tree_budget() -> TreeBudget {
    TreeBudget {
        max_live_vms: 8,
        max_live_ram_bytes: 8 * 1024 * 1024 * 1024,
        max_disk_bytes: 32 * 1024 * 1024 * 1024,
        max_chain_depth: 1,
    }
}

/// Control-plane (JSON) view of the pure model's `TreeUsage`.
///
/// Lives here so `tree_model.rs` (the Lean/Aeneas surface) stays
/// untouched — that type has no serde derives.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeUsageInfo {
    /// Σ of `vm_count` over all Live nodes.
    pub live_vm_count: usize,
    /// Estimated non-reclaimable RAM used by live VMs, in bytes.
    pub live_ram_bytes: u64,
    /// On-disk `memory.bin` + `delta.pack` footprint, in bytes.
    pub disk_bytes: u64,
    /// Live + suspended + evicted node count.
    pub total_nodes: usize,
    /// Count of tree nodes currently in `Live` state.
    pub live_node_count: usize,
}

/// One mutation pushed on a `tree_watch` connection after the initial
/// snapshot. Notes/traces stay out of `tree.json` — this is
/// machine-first (op + `node_id` + optional `latency_ns`).
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreeEvent {
    /// Tree that changed.
    pub tree_id: String,
    /// `fork` / `protect` / `unprotect` / `suspend` / `resume` /
    /// `prune` / `evict` / `drop`.
    pub op: String,
    /// Node the op targeted or produced (`None` for tree-wide ops).
    #[serde(default)]
    pub node_id: Option<String>,
    /// Wall time of a fork/rollback/batch, when the op measured one.
    #[serde(default)]
    pub latency_ns: Option<u64>,
    /// Firecracker cluster-fork pause skew (`max − min` pause Instant),
    /// when the op measured one. Absent on native lockstep forks.
    #[serde(default)]
    pub pause_skew_ns: Option<u64>,
}

/// Current state of one tree, sent as the `tree_watch` snapshot.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreeWatchSnapshot {
    /// Tree identifier.
    pub tree_id: String,
    /// `"vm"` or `"cluster"`.
    pub kind: String,
    /// Every node's metadata (same as `tree_nodes`).
    pub nodes: Vec<NodeInfo>,
    /// Current resource usage.
    pub usage: TreeUsageInfo,
    /// Resource budget.
    pub budget: TreeBudget,
    /// Live vsock CIDs keyed by node id. Empty vec = no live payload.
    /// Not persisted in `tree.json`.
    #[serde(default)]
    pub live_guest_cids: HashMap<String, Vec<u64>>,
    /// Last Firecracker cluster-fork pause skew on this tree, if any.
    #[serde(default)]
    pub pause_skew_ns: Option<u64>,
}

/// A virtiofs share to plumb into the VM.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareConfig {
    /// Host directory to export.
    pub host_dir: String,
    /// Mount point inside the guest.
    pub guest_mount: String,
    /// Whether the guest mounts it read-only.
    #[serde(default)]
    pub readonly: bool,
}

/// A raw virtio-blk disk image to attach to the VM.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockDeviceConfig {
    /// Host path of the raw image file (size must be a multiple of 512).
    pub host_path: String,
    /// Attach read-only (`VIRTIO_BLK_F_RO`); guest writes are rejected.
    #[serde(default)]
    pub readonly: bool,
    /// Mount the device inside the guest at this absolute path before
    /// containers start (`k7d.blk=`). A caller declares
    /// "this device is the container rootfs" by mounting an erofs image
    /// here and pointing the container bundle's `root.path` at it — the
    /// agent assembles overlay(erofs RO, tmpfs upper) for runc. Requires
    /// `fstype`; both set or both absent, validated loudly.
    #[serde(default)]
    pub guest_mount: Option<String>,
    /// Filesystem type for `guest_mount` (e.g. `erofs`, `ext4`).
    #[serde(default)]
    pub fstype: Option<String>,
}

/// Network parameters for a VM.
///
/// When present, the daemon creates (or joins) the shared cluster
/// bridge `k7-br-{cluster_id}`, allocates a TAP on it, and — when
/// `pod_netns` is given — moves the TAP into the CNI pod netns with
/// the bridge + NAT plumbing. Bridges are refcounted across
/// VMs so the first pod deleted in a cluster no longer tears the
/// shared bridge down under its peers.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetConfig {
    /// Cluster identity — names the shared bridge. Single-VM pods pass
    /// their sandbox ID here (bridge lives and dies with the pod).
    pub cluster_id: String,
    /// Reuse a specific `vm_index` (fork pods keep the source VM's
    /// IP/MAC). `None` allocates the next free index.
    #[serde(default)]
    pub vm_index: Option<u32>,
    /// CNI-assigned pod netns path to attach the TAP into.
    /// The daemon reads the pod IP from `eth0` inside the netns.
    /// When set, a failed attach fails `create_vm` (the VM and
    /// bridge slot are torn down). Omit the field (`None`) when
    /// there is no CNI — host-bridge networking is then correct
    /// and `pod_netns_attached` is `false`.
    #[serde(default)]
    pub pod_netns: Option<String>,
}

/// VM creation parameters supplied by a control-plane client.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmConfig {
    /// Guest kernel path. Falls back to env `K7D_KERNEL`.
    #[serde(default)]
    pub kernel: Option<String>,
    /// Initramfs path. Falls back to env `K7D_INITRD` only when the
    /// caller did not set a `root=` disk boot (see
    /// `crate::config::resolve_vm_guest`). Empty/omitted on an Ubuntu
    /// node (`block_devices` + cmdline `root=`) is *no* initrd — never
    /// the `RuntimeClass` busybox pair (CHALLENGES #72).
    #[serde(default)]
    pub initrd: Option<String>,
    /// Replacement kernel command line. `None` keeps the builder's
    /// busybox/`rdinit=/init` default. A guest with a different init
    /// contract (Ubuntu `root=/dev/vda`, `k7d.k3s=`) must set this;
    /// there is no merge.
    #[serde(default)]
    pub cmdline: Option<String>,
    /// Guest RAM in MiB.
    #[serde(default = "default_memory_mb")]
    pub memory_mb: u64,
    /// Guest vCPU count (derived from the pod's CPU limit;
    /// Honored by the VMM — the guest boots with this many
    /// CPUs, discovered via an MP table when > 1). The host-side CFS
    /// quota below still enforces the pod's CPU limit across all vCPU
    /// threads. Multi-vCPU VMs snapshot/fork/checkpoint like
    /// single-vCPU ones, and are pool-served when the pool's prefill
    /// config carries the same vCPU count.
    #[serde(default = "default_vcpus")]
    pub vcpus: u32,
    /// Host CFS quota in µs per period, applied to the
    /// VM's vCPU threads via a dedicated threaded cgroup under the
    /// daemon's own cgroup. `None` = uncapped. Requires `cpu_period`.
    #[serde(default)]
    pub cpu_quota: Option<u64>,
    /// CFS period in µs for `cpu_quota`.
    #[serde(default)]
    pub cpu_period: Option<u64>,
    /// Whether to attach a vhost-vsock device (needed for the agent).
    #[serde(default = "default_true")]
    pub vsock: bool,
    /// virtiofs shares; the first is the primary (`k7fs`).
    #[serde(default)]
    pub virtiofs: Vec<ShareConfig>,
    /// virtio-blk disk images, in device order (`/dev/vda`, `/dev/vdb`, …).
    #[serde(default)]
    pub block_devices: Vec<BlockDeviceConfig>,
    /// Absolute guest tmpfs directories the agent creates at boot
    /// (`k7d.mkdir=`) — emptyDir volume backing.
    #[serde(default)]
    pub guest_dirs: Vec<String>,
    /// Capacity in bytes of this sandbox's writable scratch
    /// disk. The daemon provisions a sparse ext4 image on the reflink
    /// loopback XFS, attaches it as the LAST read-write virtio-blk
    /// device, and the guest agent puts every container's overlay
    /// `upper`/`work` on it — so container writes land on the host
    /// instead of guest RAM.
    ///
    /// `None` means "no scratch disk": the guest agent falls back to a
    /// small, explicitly bounded tmpfs and says so loudly. Callers that
    /// run containers (the shim always does) should set this; the
    /// default lives in the shim (`k7d.katakate.org/scratch-size`) and
    /// is deliberately independent of `memory_mb`.
    #[serde(default)]
    pub scratch_size_bytes: Option<u64>,
    /// Containers that get their **own** writable image
    /// instead of a directory on the shared sandbox scratch, so that a
    /// container which fills its writable layer cannot starve its
    /// siblings. Empty (the default) reproduces exactly.
    ///
    /// Each entry costs one more virtio-blk device out of the guest's
    /// MMIO budget, which is why it is opt-in per container rather than
    /// the default for all of them.
    #[serde(default)]
    pub container_scratch: Vec<ContainerScratchConfig>,
    /// **Named persistent** disks to attach, in declaration order after
    /// `block_devices`. Unlike `scratch_size_bytes`
    /// these outlive the VM: `stop_vm` leaves the image on the reflink
    /// XFS, and only an explicit `delete_data_disk` (or the age-gated
    /// sweep of a vanished test run) removes it. Empty (the default)
    /// reproduces today's all-ephemeral behaviour exactly.
    ///
    /// An `id` is exclusive while a VM holding it is live: a second
    /// `create_vm` with the same id fails until `stop_vm`. Warm forks
    /// are unaffected — they reflink the image into the child and never
    /// share the parent's file.
    ///
    /// Each entry costs one virtio-blk device out of the guest's MMIO
    /// budget, like a per-container scratch disk.
    #[serde(default)]
    pub data_disks: Vec<DataDiskConfig>,
    /// When `Some`, attach a per-VM Docker graph scratch disk
    /// as the last read-write virtio-blk device, mounted at
    /// `crate::disks::DOCKER_GRAPH_GUEST_MOUNT`, and put `k7d.docker=1`
    /// on the kernel cmdline so the agent supervises dockerd. `None`
    /// (the default) is today's behaviour.
    #[serde(default)]
    pub docker: Option<DockerConfig>,
    /// Optional caller-supplied sandbox identity, echoed in
    /// `list_vms` so a shim can find its VM after a restart.
    #[serde(default)]
    pub sandbox_id: Option<String>,
    /// Kubernetes pod UID of the sandbox, so the `sandbox_*` ops can be
    /// addressed by what a Kubernetes client knows.
    #[serde(default)]
    pub pod_uid: Option<String>,
    /// Kubernetes namespace of that pod. Stored on the snapshot record
    /// so a later list can attribute it after the sandbox is gone.
    #[serde(default)]
    pub pod_namespace: Option<String>,
    /// Optional network attachment (bridge + TAP + pod netns).
    #[serde(default)]
    pub network: Option<NetConfig>,
    /// Continuous time dilation: guest time runs this
    /// many times faster than wall time, for the whole life of the VM.
    /// Absent or 1 is stock. Every member of a cluster is created from
    /// one `VmConfig`, so a cluster is dilated in lockstep by
    /// construction — the same invariant `WarpClock` keeps for offsets.
    ///
    /// A host without the carried KVM patch fails VM creation instead
    /// of running the guest at 1x.
    #[serde(default)]
    pub dilation: Option<u32>,
    /// VMM engine for a new VM. Omitted is Firecracker: each VM gets
    /// its own jail. `"native"` is the in-process KVM VMM, and only
    /// when the caller sets it. Native keeps every VM of a host in one
    /// process, which is one trust domain per host. Virtiofs is refused
    /// on Firecracker. A sandbox record or a snapshot does not use this
    /// default: an absent field there is still native, so a 0.11.0
    /// native sandbox restores on native.
    #[serde(default = "default_create_backend")]
    pub backend: Backend,
    /// Firecracker trees only, off by default: stage every fork child's
    /// `load.mem` as a hard link of the source's `restore-N.mem` instead
    /// of a reflink, so siblings fault one page cache instead of one
    /// each. Co-resident children then share read-only physical pages,
    /// the same Flush+Reload exposure as KSM: same-tenant trees only.
    /// Children inherit it. Refused by `tree_create` on the native
    /// backend, whose siblings already map one keyframe file.
    #[serde(default)]
    pub fc_shared_load_mem: bool,
    /// Which bus the guest's virtio devices sit on. Omitted / `"mmio"`
    /// is virtio-mmio, what every k7d guest so far boots. `"pci"` puts
    /// them behind a legacy PCI bus for kernels built without
    /// `CONFIG_VIRTIO_MMIO` (RHCOS); the caller's `cmdline` must then
    /// drop `pci=off` (and, on native, keep `noapic`). On Firecracker
    /// it is Firecracker's own bus (`--enable-pci`: ACPI, MSI-X).
    #[serde(default)]
    pub transport: Transport,
}

/// One **named persistent** data disk.
///
/// `id` is the identity that outlives the VM: the image is
/// `<disks>/data/<id>.img` on the reflink XFS, created sparse and
/// `mkfs.ext4`'d on first use and reused as-is on every later attach.
/// Attaching an `id` whose image exists never reformats it, and a
/// `size_bytes` that disagrees with the existing image is an error rather
/// than a silent resize.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DataDiskConfig {
    /// Persistent identity; also the image's filename component.
    pub id: String,
    /// Capacity in bytes. Must match an existing image exactly.
    pub size_bytes: u64,
    /// Absolute guest path the agent mounts it at (ext4), before
    /// containers start.
    pub guest_mount: String,
}

/// Per-VM Docker graph disk. Ephemeral scratch, reflinked
/// on fork, deleted with the VM — never a named [`DataDiskConfig`].
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DockerConfig {
    /// Capacity in bytes of the ext4 graph image.
    pub graph_size_bytes: u64,
}

/// One container's own writable capacity.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerScratchConfig {
    /// Kubernetes container name. The agent matches it against the
    /// bundle's `io.kubernetes.cri.container-name` annotation — the
    /// guest runc name is the containerd container id, which does not
    /// exist yet when this device is declared at sandbox create.
    pub name: String,
    /// Capacity in bytes of that container's ext4 image.
    pub size_bytes: u64,
}

/// Manual `Default` matching the serde field defaults — a derived one
/// would give `memory_mb: 0` / `vcpus: 0`, which are never valid.
impl Default for VmConfig {
    fn default() -> Self {
        Self {
            kernel: None,
            initrd: None,
            cmdline: None,
            memory_mb: default_memory_mb(),
            vcpus: default_vcpus(),
            cpu_quota: None,
            cpu_period: None,
            vsock: default_true(),
            virtiofs: Vec::new(),
            block_devices: Vec::new(),
            guest_dirs: Vec::new(),
            scratch_size_bytes: None,
            container_scratch: Vec::new(),
            data_disks: Vec::new(),
            docker: None,
            sandbox_id: None,
            pod_uid: None,
            pod_namespace: None,
            network: None,
            dilation: None,
            backend: default_create_backend(),
            fc_shared_load_mem: false,
            transport: Transport::default(),
        }
    }
}

fn default_memory_mb() -> u64 {
    256
}

fn default_vcpus() -> u32 {
    1
}

fn default_dilation_one() -> u32 {
    1
}

fn default_true() -> bool {
    true
}

/// Backend of a new VM when the caller omits the field.
///
/// Firecracker, because native is one trust domain per host. Persisted
/// records use [`default_legacy_backend`], not this.
fn default_create_backend() -> Backend {
    Backend::Firecracker
}

/// Backend of a record that omits the field.
///
/// 0.11.0 sandboxes and snapshots, and any record written before the
/// field existed, are native. A new create does not use this.
fn default_legacy_backend() -> Backend {
    Backend::Native
}

/// On-disk reattach record for one sandbox-carrying VM.
/// Written atomically to
/// `{sandbox_root}/{sandbox_id}.json` on `create_vm`, removed on
/// `stop_vm` / daemon shutdown. A freshly respawned shim resolves its
/// sandbox back to the still-running VM through `reattach_sandbox`.
/// Also persists the create-time vCPU count (and CFS cap)
/// so crash-recovery / reattach paths never silently assume 1 vCPU.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxRecord {
    /// CRI sandbox identity (the record's key).
    pub sandbox_id: String,
    /// Kubernetes pod UID, when the creator gave one.
    #[serde(default)]
    pub pod_uid: Option<String>,
    /// Kubernetes namespace of that pod, when the creator gave one.
    #[serde(default)]
    pub pod_namespace: Option<String>,
    /// Daemon-side VM identifier.
    pub vm_id: String,
    /// Guest vsock CID clients dial the agent on.
    pub guest_cid: u64,
    /// Guest vCPU count at create time. Defaults to 1 for
    /// records written before this field existed.
    #[serde(default = "default_vcpus")]
    pub vcpus: u32,
    /// Host CFS quota in µs per period, when the pod was CPU-capped.
    #[serde(default)]
    pub cpu_quota: Option<u64>,
    /// CFS period in µs for `cpu_quota`.
    #[serde(default)]
    pub cpu_period: Option<u64>,
    /// `vm_index` on the cluster bridge, when networked.
    #[serde(default)]
    pub vm_index: Option<u32>,
    /// Cluster bridge identity, when networked.
    #[serde(default)]
    pub cluster_id: Option<String>,
    /// CNI pod netns the TAP was attached into, when it was.
    #[serde(default)]
    pub pod_netns: Option<String>,
    /// How to reach the guest agent. A Firecracker sandbox is not
    /// reachable through `guest_cid` at all, so a shim that reattaches
    /// to one has to read this. Absent in records written before
    /// the Firecracker backend; those are native by definition.
    #[serde(default)]
    pub agent_endpoint: Option<AgentEndpoint>,
    /// VMM engine this sandbox's VM runs on. Absent on a 0.11.0 record,
    /// and on any record written before the field existed: those VMs
    /// are native. Not the create default.
    #[serde(default = "default_legacy_backend")]
    pub backend: Backend,
    /// Unix timestamp of the `create_vm` that wrote this record.
    pub created_at_unix: u64,
    /// Agent token for a native VM, so a reattached shim can
    /// authenticate after the daemon restarts. Absent on older records
    /// and on Firecracker, whose vsock is the jail socket. The live
    /// copy the client dials with is `/run/k7d/agent-tokens/<cid>`.
    #[serde(default)]
    pub agent_token: Option<String>,
}

/// A control-plane request.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    /// Liveness check.
    Ping,
    /// Protocol handshake. A client sends the name and the version it
    /// was built for. The daemon accepts `k7d-control` at its version
    /// or one below and refuses anything else, naming both versions.
    /// Clients that never send `hello` keep working.
    Hello {
        /// Must be `k7d-control`.
        proto: String,
        /// Client protocol version.
        version: u32,
    },
    /// What each VMM backend can do on this host.
    Capabilities,
    /// Create and boot a VM.
    CreateVm {
        /// VM parameters.
        config: VmConfig,
    },
    /// Query a VM's state.
    VmStatus {
        /// VM identifier from `create_vm`.
        vm_id: String,
    },
    /// Read a VM's accumulated serial console output. Debugging aid:
    /// guest kernel messages (OOM kills, panics, fd/thread exhaustion)
    /// and the agent's stderr all land on the console, which the
    /// daemon buffers in memory — this is the only way to see inside
    /// a guest whose vsock agent has stopped answering.
    DumpSerial {
        /// VM identifier from `create_vm` (daemon-registry VMs).
        #[serde(default)]
        vm_id: Option<String>,
        /// Guest vsock CID — also finds live VMs inside snapshot
        /// trees (adopted / forked cluster members carry no `vm_id`).
        #[serde(default)]
        guest_cid: Option<u64>,
    },
    /// List all VMs the daemon owns.
    ListVms,
    /// Shut down and forget a VM.
    StopVm {
        /// VM identifier from `create_vm`.
        vm_id: String,
    },
    /// Delete a **named persistent** data disk's image.
    ///
    /// The only way a data disk's data goes away: `stop_vm` deliberately
    /// retains it. Fails loudly when the image does not exist, or when
    /// a live VM still has it attached — unlinking a disk out from under
    /// a running guest is CHALLENGES #63's bug with a new name.
    DeleteDataDisk {
        /// Persistent identity given in `VmConfig.data_disks`.
        id: String,
    },
    /// Repoint a running VM's block device at another host file
    /// for the image-slot late fill.
    ///
    /// Firecracker only, and deliberately so. On the native backend the
    /// shim fills the slot's backing file in place, through the very
    /// inode the daemon's block backend opened at boot; there is no
    /// daemon call because there is nothing for the daemon to do. An
    /// out-of-process VMM has its own fd table, so the equivalent is
    /// asking it to re-open a path (`PATCH /drives`). Sending this to a
    /// native VM is an error, not a no-op — a shim that got the backend
    /// wrong must find out here and not from a guest mounting an empty
    /// device.
    UpdateDrive {
        /// VM identifier from `create_vm`.
        vm_id: String,
        /// Position of the device in `VmConfig.block_devices`, i.e. the
        /// `i` in the guest's `/dev/vd{a+i}`.
        device_index: usize,
        /// Host path of the file to serve the device from.
        host_path: String,
    },
    /// Resolve a sandbox to its live VM.
    LookupSandbox {
        /// CRI sandbox identity given to `create_vm`.
        sandbox_id: String,
    },
    /// Like `lookup_sandbox`, but additionally verifies the guest
    /// agent still answers over vsock before handing the VM back to a
    /// respawned shim. A dead/unresponsive VM is torn down and its
    /// record removed; a stale on-disk record (VM died with a previous
    /// daemon) is garbage-collected. Both cases return `error`.
    ReattachSandbox {
        /// CRI sandbox identity given to `create_vm`.
        sandbox_id: String,
    },
    /// Warm-fork a daemon-owned VM into a new daemon-owned VM.
    /// The first fork of a VM prepares it as a fork
    /// source — a share-less source is swapped for a restored copy on
    /// the **same vsock CID** (the pod's shim caches
    /// the CID), echoed back as `source_guest_cid`. Live agent
    /// connections to the source still die (fresh vsock backend);
    /// clients redial the same CID.
    ///
    /// With `snapshot_id` instead of `vm_id`, the fork is built from a
    /// named snapshot (`sandbox_snapshot`), which need not have a live
    /// source and may predate this daemon. Exactly one of the two.
    ForkVm {
        /// Source VM identifier from `create_vm`.
        #[serde(default)]
        vm_id: Option<String>,
        /// Named snapshot to fork from instead of a live VM.
        #[serde(default)]
        snapshot_id: Option<String>,
        /// CRI sandbox identity of the FORK pod, when the
        /// fork backs a kubectl pod (`fork-source-*` annotations).
        /// The fork is then registered + persisted like a
        /// `create_vm`-born sandbox VM, so `lookup_sandbox` /
        /// `reattach_sandbox` (and `k7 pause` on the fork) work.
        #[serde(default)]
        sandbox_id: Option<String>,
        /// Kubernetes pod UID of the FORK pod, for `sandbox_*` ops
        /// addressed by pod.
        #[serde(default)]
        pod_uid: Option<String>,
        /// Kubernetes namespace of the FORK pod. Stored so a snapshot
        /// of the fork still names it after the pod is gone.
        #[serde(default)]
        pod_namespace: Option<String>,
        /// CNI netns of the FORK pod. A networked source's fork gets
        /// its own bridge at the source's `vm_index` (the guest kept
        /// that IP/MAC in memory); with this set, the fork's TAP is
        /// attached into this netns with pod NAT, so the fork pod's
        /// `NetworkPolicy` governs its traffic. A pod-backed fork
        /// (`sandbox_id` set) of a pod-attached source must name it.
        #[serde(default)]
        pod_netns: Option<String>,
        /// Child dilation factor. `None` inherits the
        /// source's. `0` is a loud error.
        #[serde(default)]
        dilation: Option<u32>,
    },
    /// Pause a VM (`k7 pause` for the k7d backend):
    /// vCPU threads are stopped and joined and device workers parked;
    /// guest memory, devices, and the vsock CID are all retained.
    /// Idempotent — pausing an already-paused VM is `Ok`.
    PauseVm {
        /// VM identifier from `create_vm`.
        vm_id: String,
    },
    /// Resume a paused VM: the vCPU run loop restarts on the same
    /// guest memory and vsock CID. A CFS-capped VM's fresh vCPU
    /// threads are re-attached to its CPU cgroup (same invariant as
    /// the fork-source prepare swap). Idempotent.
    ResumeVm {
        /// VM identifier from `create_vm`.
        vm_id: String,
    },
    /// Take a named snapshot of a pod's VM: pause, write the memory
    /// keyframe (incremental onto the previous one when it can) and a
    /// reflink clone of every writable disk, resume. The sandbox is
    /// named by exactly one of `sandbox_id` / `pod_uid`. Refused for a
    /// VM with virtiofs shares (host directories are not captured), a
    /// duplicate name, or a snapshot that would go over the
    /// per-sandbox or per-node disk budget. A native VM is swapped
    /// onto the new keyframe like a fork-source prepare: same CID, but
    /// live agent connections (exec, PTY, log streams) die and clients
    /// redial. The reply's `sessions_interrupted` is true in that case.
    /// Firecracker pauses and resumes the same process, so its
    /// sessions stay and the field is false. `if_name_exists: "return"`
    /// replies with the existing snapshot when the name and labels
    /// match, and does not take another one.
    SandboxSnapshot {
        /// CRI sandbox identity.
        #[serde(default)]
        sandbox_id: Option<String>,
        /// Kubernetes pod UID.
        #[serde(default)]
        pod_uid: Option<String>,
        /// Name, unique per sandbox.
        name: String,
        /// Free-form labels stored with the snapshot.
        #[serde(default)]
        labels: std::collections::BTreeMap<String, String>,
        /// Omitted or `"error"`: a duplicate name is refused.
        /// `"return"`: the existing snapshot is the reply when its
        /// labels equal `labels`; a name match with different labels
        /// is still an error. A retry of a create that already
        /// succeeded uses this with the same name and labels.
        #[serde(default)]
        if_name_exists: Option<String>,
    },
    /// List named snapshots, all of them or one sandbox's. Reads the
    /// on-disk records, so it also lists snapshots of sandboxes that
    /// no longer exist.
    SandboxSnapshotList {
        /// Only this CRI sandbox's snapshots.
        #[serde(default)]
        sandbox_id: Option<String>,
        /// Only this pod's snapshots.
        #[serde(default)]
        pod_uid: Option<String>,
    },
    /// Delete a named snapshot. Refused while a live VM forked from it
    /// maps its keyframe, or while an export hold exists; the error
    /// names those users.
    SandboxSnapshotDelete {
        /// Snapshot to delete.
        snapshot_id: String,
    },
    /// Hold a named snapshot and write a flattened export view plus
    /// the bundle manifest under `/var/lib/k7d/exports/{snapshot_id}/`.
    /// No credentials, and the daemon opens no network connection.
    SnapshotExport {
        /// Part A snapshot id.
        snapshot_id: String,
    },
    /// Re-verify a bundle directory and register the snapshot under
    /// its Part A id. Refuses a CPU, kernel, initrd, base-image, or
    /// Docker-payload mismatch.
    SnapshotImport {
        /// Directory the mover (or `snapshot_export`) wrote.
        dir: String,
    },
    /// Drop the export hold and delete the export view.
    SnapshotExportRelease {
        /// Part A snapshot id.
        snapshot_id: String,
    },
    /// Roll a sandbox back in place to one of its own snapshots: memory,
    /// vCPU state and writable disks. The pod keeps its VM id; a native
    /// VM keeps its CID, a Firecracker VM gets a new process (the reply
    /// carries its endpoint). Live agent connections die and clients
    /// redial.
    SandboxRollback {
        /// CRI sandbox identity.
        #[serde(default)]
        sandbox_id: Option<String>,
        /// Kubernetes pod UID.
        #[serde(default)]
        pod_uid: Option<String>,
        /// Snapshot of that sandbox to roll back to.
        snapshot_id: String,
    },
    /// `pause_vm` addressed by sandbox. While paused, `lookup_sandbox`
    /// reports `frozen` and the shim answers non-interactive execs
    /// (kubelet probes) without entering the guest, so the pod stays
    /// `Running` and `Ready`.
    SandboxPause {
        /// CRI sandbox identity.
        #[serde(default)]
        sandbox_id: Option<String>,
        /// Kubernetes pod UID.
        #[serde(default)]
        pod_uid: Option<String>,
        /// The pod, as the Kubernetes API returns it. k7d reads its probes
        /// and its `metadata.uid`. Without it k7d runs `kubectl get pods`
        /// on the node, which needs a kubeconfig that uid `k7d` can read.
        #[serde(default)]
        pod: Option<serde_json::Value>,
    },
    /// `resume_vm` addressed by sandbox.
    SandboxResume {
        /// CRI sandbox identity.
        #[serde(default)]
        sandbox_id: Option<String>,
        /// Kubernetes pod UID.
        #[serde(default)]
        pod_uid: Option<String>,
    },
    /// Give one sandbox its own kernel RNG state, `/etc/machine-id`,
    /// and SSH host keys. The reply is sent after the guest has
    /// finished. A second call does the work again; it does not replay
    /// the first reply. `fork_vm` does not do this: a fork keeps the
    /// source's RNG, machine id, and host keys until this op runs.
    ///
    /// Name the sandbox by exactly one of `sandbox_id` / `pod_uid`.
    /// Refused while the sandbox is frozen.
    SandboxPostFork {
        /// CRI sandbox identity.
        #[serde(default)]
        sandbox_id: Option<String>,
        /// Kubernetes pod UID.
        #[serde(default)]
        pod_uid: Option<String>,
    },
    /// Advance the guest-visible clock of every VM on one cluster
    /// bridge by the same delta, so the guests' backoffs,
    /// probe periods and lease TTLs behave as if `delta_ms` had passed.
    ///
    /// The whole cluster is paused for the write and resumed after it:
    /// a uniform jump is what etcd heartbeats, lease TTLs and TLS skew
    /// checks tolerate, a skewed one is not. Forward-only — the field is
    /// unsigned and `0` is a loud error, never a no-op.
    ///
    /// Caller contract: no guest action may be in flight. An agent
    /// `exec` running across the warp sees its guest's clock jump
    /// mid-syscall; the caller (gym, test) gates warps on quiescence.
    WarpClock {
        /// Cluster bridge identity given to `create_vm` as
        /// [`NetConfig::cluster_id`]. Every live VM on it is warped.
        cluster_id: String,
        /// Forward jump in milliseconds. Must be > 0.
        delta_ms: u64,
    },
    /// Change the continuous dilation factor of every VM on one cluster
    /// bridge, so a cluster that is running out of CPU
    /// can be slowed back down without being restarted.
    ///
    /// The whole cluster is paused for the write and resumed after it,
    /// and every member gets the *same* factor: an offset skew is
    /// bounded, a rate skew is not. The kernel refuses the change while
    /// any vCPU is runnable, which is why the pause is not optional.
    ///
    /// Lowering the factor is not a rewind — the guests keep every
    /// nanosecond they have already been given (CHALLENGES #191); they
    /// only stop accumulating them so fast. Raising is the same write
    /// in the other direction, not a rewind either. `DilationPolicy`
    /// never asks for a raise; `TrackingPolicy` does. The op itself
    /// does not pick.
    SetDilation {
        /// Cluster bridge identity given to `create_vm` as
        /// [`NetConfig::cluster_id`], or a `ClusterSnapshotTree` node
        /// (`{tree_id}-{node_id}`, or `tree_id` for its root —
        /// CHALLENGES #193). Every live VM on it changes rate.
        cluster_id: String,
        /// Guest nanoseconds per wall nanosecond, 1..=64. 1 is stock.
        /// Needs the carried patch in `utils/kvm-dilation` above 1.
        factor: u32,
    },
    /// Start, switch or stop the auto-warp policy loop on one cluster:
    /// instead of being told "+90 s", the daemon
    /// watches the cluster and deletes its idle wall time itself.
    ///
    /// Idempotent in the sense that matters: setting a mode replaces
    /// whatever loop was running, and `off` stops it. The reply always
    /// carries the counters, so `AutoWarp { mode: off }` is also how a
    /// caller collects a finished run's accounting.
    AutoWarp {
        /// Cluster bridge identity given to `create_vm` as
        /// [`NetConfig::cluster_id`]. Every live VM on it takes part.
        cluster_id: String,
        /// `off`, `jump` or `micro`.
        mode: AutoWarpMode,
    },
    /// Read one cluster's auto-warp counters without changing its mode.
    AutoWarpStatus {
        /// Cluster to report on.
        cluster_id: String,
    },
    /// Take or release the auto-warp hold on a cluster — the explicit
    /// form of the fifth safety check.
    ///
    /// Daemon ops need no hold: they all run under the VM registry
    /// lock, which the policy loop takes for the whole of each cycle,
    /// so no op can be in flight inside one. A caller driving a member
    /// from *outside* the daemon — a gym `exec` straight over vsock —
    /// is invisible to that lock and must say so, or its guest sees the
    /// clock jump mid-syscall.
    AutoWarpHold {
        /// Cluster to hold.
        cluster_id: String,
        /// Who is holding, so a leaked hold names its owner. Releasing
        /// a hold nobody took is an error, not a silent no-op.
        holder: String,
        /// `true` to take, `false` to release.
        hold: bool,
    },
    /// Root a single-VM snapshot tree at a freshly booted VM.
    TreeCreate {
        /// Root VM parameters. `network` must be `None` — daemon-managed
        /// bridges are per-pod; networked trees are cluster trees.
        config: VmConfig,
        /// Resource budget; [`default_tree_budget`] when omitted.
        #[serde(default)]
        budget: Option<TreeBudget>,
        /// Caller-supplied tree identity; generated when omitted.
        #[serde(default)]
        tree_id: Option<String>,
        /// Adaptive dilation loop for the root node.
        /// Omitted or `fixed` leaves the create-time factor alone.
        /// `down` and `track` sample `KVM_GET_MP_STATE` and call the
        /// live `SetDilation` path. Forks inherit it unless they set
        /// their own.
        #[serde(default)]
        dilation_policy: Option<DilationPolicyMode>,
        /// Window, thresholds, cadence, and ladder. Omitted is today's
        /// constants. Forks inherit the source node's knobs unless they
        /// set their own. A fork that sets `cadence_ms` is refused.
        /// `fixed` validates this and still starts no thread.
        #[serde(default)]
        dilation_config: Option<DilationPolicyConfig>,
    },
    /// Root a cluster snapshot tree: `vm_count` members on a
    /// tree-owned bridge, forked/suspended/resumed as one unit.
    TreeCreateCluster {
        /// Number of member VMs (≥ 1).
        vm_count: u32,
        /// Per-member VM parameters. `network` must be `None` — the
        /// tree creates and owns its own `ClusterNetwork`.
        config: VmConfig,
        /// Resource budget; [`default_tree_budget`] when omitted.
        #[serde(default)]
        budget: Option<TreeBudget>,
        /// Caller-supplied tree identity; generated when omitted.
        #[serde(default)]
        tree_id: Option<String>,
        /// Egress posture for the tree's bridges.
        /// Omitted = `Open` (the product default); forks inherit it.
        /// RoCEv2/Soft-RoCE note: RDMA leaving the tree is UDP/4791 —
        /// a `whitelist` policy that needs it must name port 4791.
        #[serde(default)]
        egress: Option<EgressPolicy>,
        /// Adaptive dilation loop for the root. See
        /// [`Request::TreeCreate::dilation_policy`].
        #[serde(default)]
        dilation_policy: Option<DilationPolicyMode>,
        /// See [`Request::TreeCreate::dilation_config`].
        #[serde(default)]
        dilation_config: Option<DilationPolicyConfig>,
        /// Opt in to Kernel Samepage Merging on this tree's guest RAM.
        ///
        /// Off by default. Forks inherit it. When set, the process that
        /// owns the mappings (the VM broker under privilege separation,
        /// otherwise the daemon) calls `madvise(MADV_MERGEABLE)` on each
        /// `MAP_PRIVATE` keyframe mapping after the guest is running.
        /// `PR_SET_MEMORY_MERGE` is not used: it is process-wide.
        ///
        /// **Same-tenant hosts only.** KSM merges identical pages across
        /// every mergeable mapping on the host, including other trees
        /// that also opted in, and that is a cross-VM timing side
        /// channel. k7d never writes `/sys/kernel/mm/ksm`; an operator
        /// starts `ksmd`. The flag is sticky for the life of a mapping
        /// (`MADV_UNMERGEABLE` unmerges eagerly and can OOM).
        #[serde(default)]
        ksm: bool,
    },
    /// Adopt live daemon-owned sandbox VMs + their shared
    /// a `ClusterNetwork` as a `ClusterSnapshotTree` root.
    /// The VMs must already share one cluster bridge (same
    /// `cluster_id`, distinct `vm_index`s covering `0..N-1`). On
    /// success they leave the sandbox VM registry and become
    /// tree-owned; `ClusterSnapshotTree::new_cluster` then
    /// `prepare_fork_source_in`s every member. For share-less VMs that
    /// swap replaces the member's vsock CID; virtiofs-backed VMs keep
    /// running in place (CID unchanged — see
    /// `Vm::prepare_fork_source_in`). Either way the response's
    /// `TreeCreated.guest_cids` carries the current CIDs.
    /// Fails loud on any half-wired state — missing VM, mixed
    /// bridges, non-contiguous indices, bridge refcount mismatch,
    /// already tree-owned. Validation failures put the VMs back in
    /// the registry untouched; a failure *after* extraction (snapshot
    /// or agent verification) tears the VMs and bridge down — no
    /// half-adopted state survives.
    TreeAdoptCluster {
        /// Daemon VM identifiers to adopt, in any order (sorted by
        /// `vm_index` internally).
        vm_ids: Vec<String>,
        /// Resource budget; [`default_tree_budget`] when omitted.
        #[serde(default)]
        budget: Option<TreeBudget>,
        /// Caller-supplied tree identity; generated when omitted.
        #[serde(default)]
        tree_id: Option<String>,
        /// Egress posture applied to the adopted bridge.
        /// Omitted keeps the bridge's current posture (sandbox bridges
        /// are born `Open`); forks inherit whatever is set here.
        #[serde(default)]
        egress: Option<EgressPolicy>,
        /// Adaptive dilation loop for the adopted root. See
        /// [`Request::TreeCreate::dilation_policy`].
        #[serde(default)]
        dilation_policy: Option<DilationPolicyMode>,
        /// See [`Request::TreeCreate::dilation_config`].
        #[serde(default)]
        dilation_config: Option<DilationPolicyConfig>,
        /// Same opt-in as [`Request::TreeCreateCluster::ksm`]. Off when
        /// omitted. Inherited by forks. Same-tenant hosts only; k7d
        /// never writes `/sys/kernel/mm/ksm`.
        #[serde(default)]
        ksm: bool,
    },
    /// Fork a new branch from a live or suspended tree node.
    TreeFork {
        /// Tree identifier from `tree_create*`.
        tree_id: String,
        /// Node to fork from.
        source_id: String,
        /// Human label for the new branch (also seeds its node id).
        label: String,
        /// Child dilation factor. `None` inherits the
        /// source's. A cluster applies one factor to every
        /// member. `0` is a loud error.
        #[serde(default)]
        dilation: Option<u32>,
        /// Child dilation loop. `None` inherits the source node's
        /// mode (a tree created without one inherits `fixed`).
        #[serde(default)]
        dilation_policy: Option<DilationPolicyMode>,
        /// Child knobs. `None` inherits the source node's. A set
        /// `cadence_ms` is an error. See [`Request::TreeCreate::dilation_config`].
        #[serde(default)]
        dilation_config: Option<DilationPolicyConfig>,
    },
    /// Fork N branches from the same source in one call.
    /// Single-VM trees share one dirty-bitmap capture; cluster trees
    /// run sequential warm forks (each gets its own bridge).
    TreeForkBatch {
        /// Tree identifier.
        tree_id: String,
        /// Node to fork from.
        source_id: String,
        /// One human label per new branch (also seeds each node id).
        /// Empty is a loud error — never a silent no-op.
        labels: Vec<String>,
        /// One child factor for every branch in the batch.
        /// `None` inherits the source's.
        #[serde(default)]
        dilation: Option<u32>,
        /// One dilation loop mode for every branch in the batch.
        /// `None` inherits the source node's. See [`Request::TreeFork`].
        #[serde(default)]
        dilation_policy: Option<DilationPolicyMode>,
        /// One knob set for every branch. `None` inherits. A set
        /// `cadence_ms` refuses the batch before any branch boots.
        #[serde(default)]
        dilation_config: Option<DilationPolicyConfig>,
    },
    /// Snapshot a live tree node so it can be a warm-fork source.
    ///
    /// Root nodes are prepared at `tree_create*`. Children from
    /// `tree_fork*` are not. `tree_fork` / `tree_fork_batch` will call
    /// this on demand; the explicit op exists so a controller can show
    /// the checkpoint as its own (slow) step. Idempotent unless
    /// `refresh` is set.
    TreePrepareForkSource {
        /// Tree identifier.
        tree_id: String,
        /// Live (or suspended — resumed first) node to checkpoint.
        node_id: String,
        /// Re-keyframe a node that already has one. The new files are a
        /// new generation; live children keep the previous path. The
        /// write is incremental against the node's own keyframe.
        #[serde(default)]
        refresh: bool,
    },
    /// Non-destructive rollback: create a new branch from `node_id`'s
    /// state. Semantically equivalent to `tree_fork`.
    TreeRollback {
        /// Tree identifier.
        tree_id: String,
        /// Node whose state becomes the new branch's root.
        node_id: String,
        /// Human label for the new branch.
        label: String,
    },
    /// Mark a node protected from auto-eviction.
    TreeProtect {
        /// Tree identifier.
        tree_id: String,
        /// Node to protect.
        node_id: String,
    },
    /// Clear eviction protection on a node.
    TreeUnprotect {
        /// Tree identifier.
        tree_id: String,
        /// Node to unprotect.
        node_id: String,
    },
    /// Suspend a live node: delta written to disk, RAM freed.
    TreeSuspend {
        /// Tree identifier.
        tree_id: String,
        /// Node to suspend.
        node_id: String,
    },
    /// Resume a suspended node. Members get **fresh vsock CIDs** —
    /// returned in the response.
    ///
    /// `clock` defaults to `wall`: the guest wakes at real now.
    /// `frozen` does not add the time the snapshot spent at rest.
    TreeResume {
        /// Tree identifier.
        tree_id: String,
        /// Node to resume.
        node_id: String,
        /// `wall` (default) adds the at-rest gap to kvmclock.
        /// `frozen` leaves the captured reading in place.
        #[serde(default)]
        clock: ClockMode,
    },
    /// Delete a node and its whole subtree (disk included).
    TreePrune {
        /// Tree identifier.
        tree_id: String,
        /// Root of the subtree to delete.
        node_id: String,
    },
    /// Run budget-driven LRU eviction now.
    TreeAutoEvict {
        /// Tree identifier.
        tree_id: String,
    },
    /// List all nodes of a tree with their metadata.
    TreeNodes {
        /// Tree identifier.
        tree_id: String,
    },
    /// List all trees the daemon owns.
    TreeList,
    /// Subscribe this connection to tree mutations. The first response
    /// is [`Response::TreeWatching`]; further lines are
    /// [`Response::TreeEvent`] until the client hangs up. `tree_id`
    /// omitted watches every tree. After this op the connection is
    /// event-only — do not send more requests on it.
    TreeWatch {
        /// Restrict to one tree; omitted / `null` = all trees.
        #[serde(default)]
        tree_id: Option<String>,
    },
    /// Forget a tree: live payloads are torn down, on-disk state under
    /// the tree's directory is kept (re-openable later).
    TreeDrop {
        /// Tree identifier.
        tree_id: String,
    },
    /// Re-open an on-disk cluster tree left by `tree_drop` or a daemon
    /// crash. Nodes come back `NodeState::Suspended`
    /// — live KVM is not resurrected. Fails loud if `tree.json` is
    /// missing, unparseable, or the id is already in memory.
    TreeOpen {
        /// On-disk tree identity: `{tree_root_dir()}/{tree_id}/tree.json`.
        tree_id: String,
    },
    /// Report warm-pool sizing and hit/miss counters. Always
    /// answers, even with the pool disabled
    /// (`size: 0`).
    PoolStatus,
    /// Host readiness: `/dev/kvm`, `/dev/vhost-vsock`, `/dev/net/tun`,
    /// cgroup v2. Same checks as `k7d doctor`. Does not create VMs.
    Doctor,
    /// Replace the dilation loop mode on one node, or on every live
    /// node when `node_id` is omitted (`fixed` covers every listed
    /// node, so a ladder can be stored before anything is sampled).
    ///
    /// `config` is the same knob struct as tree create. Omitted fields
    /// stay at the module defaults. This does not ioctl the TSC
    /// multiplier — the caller sets the rate with [`Request::SetDilation`].
    /// `fixed` stores the ladder and starts no thread.
    SetDilationPolicy {
        /// Tree whose loop to arm.
        tree_id: String,
        /// One node. `None` is every live node, or every node when
        /// `mode` is `fixed`.
        #[serde(default)]
        node_id: Option<String>,
        /// `fixed`, `down`, or `track`.
        mode: DilationPolicyMode,
        /// Ladder and the other #305 knobs. `None` is the module default.
        #[serde(default)]
        config: Option<DilationPolicyConfig>,
    },
    /// Resident memory, CPU time, and running or paused state of one
    /// sandbox, or of every sandbox when both names are omitted.
    ///
    /// Name a sandbox by exactly one of `sandbox_id` or `pod_uid`.
    /// Both set is an error. Neither set lists every VM that has a
    /// sandbox id. An unknown id is an error. A VM with no sandbox id
    /// is not a sandbox and is left out of the list.
    Usage {
        /// CRI sandbox id. `None` with `pod_uid` also `None` lists
        /// every sandbox.
        #[serde(default)]
        sandbox_id: Option<String>,
        /// Pod UID. Mutually exclusive with `sandbox_id`.
        #[serde(default)]
        pod_uid: Option<String>,
    },
    /// Copy a snapshot directory onto `dst`.
    ///
    /// `src` is one VM (`memory.bin` in the directory) or a cluster of
    /// those, and it must sit in the snapshot store. `dst` must sit in
    /// the staging directory. The source CPU profile and VMM version
    /// are `host-stamp.json` in the snapshot. This daemon measures the
    /// target. The copy is refused, before any payload byte is read,
    /// unless both are AMD, the same family, the same `k7d-bundle`
    /// profile, and the same `kvm:<api>` or `firecracker:<release>`.
    /// The profile hash clears host APIC ids first. Only chunks the
    /// destination lacks are written. Holes are not written.
    ReplicateCopy {
        /// Source snapshot directory, inside the snapshot store.
        src: String,
        /// Destination directory, inside the staging directory.
        dst: String,
    },
    /// Copy `dir` into the snapshot store, one `snap-` id per VM.
    ///
    /// `dir` must sit in the staging directory. Same stamp refusal as
    /// `replicate_copy`. A cluster is the same loop. A member that
    /// fails removes the ids this call already published.
    ReplicateRestore {
        /// Source snapshot directory, VM or cluster, inside staging.
        dir: String,
    },
    /// Fork each restored snapshot, in order.
    ///
    /// A cluster is this list. The first failure names the id and
    /// stops the loop. `sandbox_id`, `pod_uid`, `pod_namespace`, and
    /// `pod_netns` are the fork pod. They are passed through to
    /// `fork_from_snapshot` the same way as the upgrade handoff, so
    /// the fork is registered and `sandbox_post_fork` can name it.
    /// Omit them and the fork is not registered. `sandbox_id` names
    /// one snapshot, not a cluster. A caller that omits the four
    /// fields still decodes: protocol 4 did not grow a new version.
    /// A sandbox that already runs the fork of that snapshot for that
    /// pod (its shim forked it at Create from
    /// `k7.katakate.org/resume`) gets that VM back.
    /// A sandbox that runs any other VM is refused.
    ReplicateFork {
        /// Snapshot ids from `replicate_restore`.
        snapshot_ids: Vec<String>,
        /// CRI sandbox identity of the fork pod. One snapshot only.
        #[serde(default)]
        sandbox_id: Option<String>,
        /// Kubernetes pod UID of the fork pod.
        #[serde(default)]
        pod_uid: Option<String>,
        /// Kubernetes namespace of the fork pod.
        #[serde(default)]
        pod_namespace: Option<String>,
        /// CNI netns of the fork pod. A networked snapshot whose
        /// source was attached to a pod netns must name one.
        #[serde(default)]
        pod_netns: Option<String>,
    },
}

impl Request {
    /// Wire `op` name for the peer-cred audit log.
    pub fn op_name(&self) -> &'static str {
        match self {
            Self::Ping => "ping",
            Self::Hello { .. } => "hello",
            Self::Capabilities => "capabilities",
            Self::CreateVm { .. } => "create_vm",
            Self::VmStatus { .. } => "vm_status",
            Self::DumpSerial { .. } => "dump_serial",
            Self::ListVms => "list_vms",
            Self::StopVm { .. } => "stop_vm",
            Self::DeleteDataDisk { .. } => "delete_data_disk",
            Self::UpdateDrive { .. } => "update_drive",
            Self::LookupSandbox { .. } => "lookup_sandbox",
            Self::ReattachSandbox { .. } => "reattach_sandbox",
            Self::ForkVm { .. } => "fork_vm",
            Self::PauseVm { .. } => "pause_vm",
            Self::ResumeVm { .. } => "resume_vm",
            Self::SandboxSnapshot { .. } => "sandbox_snapshot",
            Self::SandboxSnapshotList { .. } => "sandbox_snapshot_list",
            Self::SandboxSnapshotDelete { .. } => "sandbox_snapshot_delete",
            Self::SnapshotExport { .. } => "snapshot_export",
            Self::SnapshotImport { .. } => "snapshot_import",
            Self::SnapshotExportRelease { .. } => "snapshot_export_release",
            Self::SandboxRollback { .. } => "sandbox_rollback",
            Self::SandboxPause { .. } => "sandbox_pause",
            Self::SandboxResume { .. } => "sandbox_resume",
            Self::SandboxPostFork { .. } => "sandbox_post_fork",
            Self::WarpClock { .. } => "warp_clock",
            Self::SetDilation { .. } => "set_dilation",
            Self::AutoWarp { .. } => "auto_warp",
            Self::AutoWarpStatus { .. } => "auto_warp_status",
            Self::AutoWarpHold { .. } => "auto_warp_hold",
            Self::TreeCreate { .. } => "tree_create",
            Self::TreeCreateCluster { .. } => "tree_create_cluster",
            Self::TreeAdoptCluster { .. } => "tree_adopt_cluster",
            Self::TreeFork { .. } => "tree_fork",
            Self::TreeForkBatch { .. } => "tree_fork_batch",
            Self::TreePrepareForkSource { .. } => "tree_prepare_fork_source",
            Self::TreeRollback { .. } => "tree_rollback",
            Self::TreeProtect { .. } => "tree_protect",
            Self::TreeUnprotect { .. } => "tree_unprotect",
            Self::TreeSuspend { .. } => "tree_suspend",
            Self::TreeResume { .. } => "tree_resume",
            Self::TreePrune { .. } => "tree_prune",
            Self::TreeAutoEvict { .. } => "tree_auto_evict",
            Self::TreeNodes { .. } => "tree_nodes",
            Self::TreeList => "tree_list",
            Self::TreeWatch { .. } => "tree_watch",
            Self::TreeDrop { .. } => "tree_drop",
            Self::TreeOpen { .. } => "tree_open",
            Self::PoolStatus => "pool_status",
            Self::Doctor => "doctor",
            Self::SetDilationPolicy { .. } => "set_dilation_policy",
            Self::Usage { .. } => "usage",
            Self::ReplicateCopy { .. } => "replicate_copy",
            Self::ReplicateRestore { .. } => "replicate_restore",
            Self::ReplicateFork { .. } => "replicate_fork",
        }
    }

    /// VM / tree writes that get an `info` peer-cred line.
    /// Reads log at `debug`.
    pub fn is_mutating(&self) -> bool {
        !matches!(
            self,
            Self::Ping
                | Self::Hello { .. }
                | Self::Capabilities
                | Self::VmStatus { .. }
                | Self::DumpSerial { .. }
                | Self::ListVms
                | Self::LookupSandbox { .. }
                | Self::AutoWarpStatus { .. }
                | Self::TreeNodes { .. }
                | Self::TreeList
                | Self::TreeWatch { .. }
                | Self::PoolStatus
                | Self::SandboxSnapshotList { .. }
                | Self::Doctor
                | Self::Usage { .. }
        )
    }
}

/// One branch produced by [`Request::TreeForkBatch`].
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Serialize, Deserialize)]
pub struct TreeForkedBranch {
    /// The new branch's node id.
    pub node_id: String,
    /// Guest vsock CIDs of the new branch's members.
    pub guest_cids: Vec<u64>,
    /// How to reach each member's agent, in the same order. The only
    /// handle on a Firecracker member, whose `guest_cids` entry is
    /// absent.
    #[serde(default)]
    pub agent_endpoints: Vec<AgentEndpoint>,
    /// Per-member `CoW` vs full-copy flag (see [`Response::TreeForked`]).
    #[serde(default)]
    pub fork_memory_full_copy: Vec<bool>,
    /// Wall time of the whole batch (same value on every branch).
    /// Per-branch work is not timed separately — the batch is one
    /// dirty-bitmap capture.
    #[serde(default)]
    pub latency_ns: u64,
    /// Child dilation factor after the fork.
    #[serde(default = "default_dilation_one")]
    pub dilation: u32,
    /// Firecracker cluster-fork pause skew for this batch, when measured.
    #[serde(default)]
    pub pause_skew_ns: Option<u64>,
}

/// Summary of one VM in a `list_vms` response.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Serialize, Deserialize)]
pub struct VmInfo {
    /// VM identifier.
    pub vm_id: String,
    /// Guest vsock CID.
    pub guest_cid: u64,
    /// Lifecycle state (currently always `running` while present).
    pub state: String,
    /// Caller-supplied sandbox identity, if any.
    pub sandbox_id: Option<String>,
    /// VMM engine this VM runs on. Absent in a reply from a daemon that
    /// predates the field: those VMs are native.
    #[serde(default = "default_legacy_backend")]
    pub backend: Backend,
    /// Host pid of the jailed Firecracker process, and the uid and
    /// chroot it runs under. `None` for native VMs, whose VMM is the
    /// daemon itself. `k7d doctor` prints these — for a jailed VMM
    /// they are the only handles an operator has on it.
    #[serde(default)]
    pub jail: Option<JailInfo>,
}

/// Where a Firecracker VM's VMM process lives.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JailInfo {
    /// Host pid (pid 1 of its own pid namespace).
    pub pid: u32,
    /// Unprivileged uid == gid the jailer dropped it to.
    pub uid: u32,
    /// Host path of the directory it sees as `/`.
    pub chroot: String,
}

/// Whether a sandbox's vCPUs are executing guest code.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxRunState {
    /// vCPUs are in guest code. Not paused.
    Running,
    /// vCPUs are parked (`sandbox_pause` or `pause_vm`).
    Paused,
}

/// One sandbox's resident memory, CPU time, and run state.
///
/// `private_memory_bytes` is resident guest RAM that is not shared
/// with a keyframe file. A cold boot is entirely private: its memfd
/// is `MAP_SHARED`, and that sharing is not a keyframe.
/// `shared_memory_bytes` is resident guest RAM still shared with a
/// keyframe file. KSM pages are private here. They are shared with
/// other processes, not with the keyframe.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxUsageInfo {
    /// CRI sandbox id.
    pub sandbox_id: String,
    /// Pod UID, when the sandbox was created with one.
    #[serde(default)]
    pub pod_uid: Option<String>,
    /// Daemon VM id.
    pub vm_id: String,
    /// Resident guest RAM not shared with a keyframe, in bytes.
    pub private_memory_bytes: u64,
    /// Resident guest RAM still shared with a keyframe, in bytes.
    pub shared_memory_bytes: u64,
    /// Cumulative vCPU utime+stime, in nanoseconds.
    pub cpu_time_ns: u64,
    /// `running` or `paused`.
    pub state: SandboxRunState,
}

/// One native member's CPU sample, as reported by `tree_nodes`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpuMember {
    /// Member index, 0 for a single-VM node.
    pub member: u32,
    /// vCPUs the VM was built with. The percent is of this count.
    pub vcpus: u32,
    /// 0..=100. `None` until a second sample 200 ms later.
    #[serde(default)]
    pub cpu_percent: Option<f64>,
}

/// A control-plane response.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Response {
    /// Reply to `ping`.
    Pong {
        /// Daemon version.
        version: String,
        /// Process-wide count of forks that took a full dump because a
        /// virtio-blk worker missed the 200 ms park deadline.
        #[serde(default)]
        fork_nonquiescent_blk: u64,
        /// Same, for virtio-net.
        #[serde(default)]
        fork_nonquiescent_net: u64,
    },
    /// Reply to `hello`: the daemon's protocol version and crate version.
    Hello {
        /// `k7d-control`.
        proto: String,
        /// Daemon protocol version.
        version: u32,
        /// `CARGO_PKG_VERSION` of the daemon.
        daemon_version: String,
    },
    /// Reply to `capabilities`.
    Capabilities {
        /// One entry per backend this daemon can boot.
        backends: Vec<BackendCapabilities>,
        /// Why the dilation probe failed, when it did. The bool on each
        /// backend is then false; this string is the reason.
        #[serde(default)]
        dilation_probe_error: Option<String>,
    },
    /// Reply to `create_vm`.
    VmCreated {
        /// New VM identifier.
        vm_id: String,
        /// Guest vsock CID clients connect to.
        guest_cid: u64,
        /// `vm_index` allocated on the cluster bridge (`None` when the
        /// VM has no network). Determines the guest IP
        /// `10.200.0.{2 + vm_index}`.
        #[serde(default)]
        vm_index: Option<u32>,
        /// Whether the TAP was attached into the CNI pod netns.
        /// `true` only when `NetConfig.pod_netns` was set and attach
        /// succeeded; `false` when no netns was requested (host-bridge
        /// is then correct). A requested attach that fails is an
        /// error, not `false`.
        #[serde(default)]
        pod_netns_attached: bool,
        /// Whether this VM was served from the warm pool instead
        /// of cold-booted. Loud so tests can
        /// assert the fast path was taken rather than inferring it
        /// from timing.
        #[serde(default)]
        pooled: bool,
        /// How to reach this VM's guest agent. `Vsock { cid }` for
        /// native VMs (the same value as `guest_cid`), `FcUds { path }`
        /// for Firecracker ones, whose `guest_cid` is meaningless to
        /// the host. `None` only from a daemon without Firecracker support.
        #[serde(default)]
        agent_endpoint: Option<AgentEndpoint>,
    },
    /// Reply to `vm_status`.
    VmState {
        /// VM identifier.
        vm_id: String,
        /// Lifecycle state.
        state: String,
        /// Guest vsock CID.
        guest_cid: u64,
        /// Number of virtiofs shares attached (the
        /// block-path suites assert this is 0 for normal pods and
        /// non-zero exactly when the shim fell back to virtiofs).
        #[serde(default)]
        virtiofs_shares: usize,
        /// Number of virtio-blk devices attached.
        #[serde(default)]
        block_devices: usize,
        /// Whether this VM's memory is a full memfd copy of its fork
        /// source rather than `CoW` `MAP_PRIVATE` (always `false` for
        /// cold boots; the fork-path invariant probe).
        #[serde(default)]
        fork_memory_full_copy: bool,
        /// The guest kernel this VM actually booted. Reported so
        /// "which guest is this VM running" is a question the socket
        /// answers, and so the suite can assert that nobody but the
        /// daemon chose it (CHALLENGES #72).
        #[serde(default)]
        kernel: String,
        /// VMM engine this VM runs on. Absent in a reply from a daemon
        /// that predates the field: those VMs are native.
        #[serde(default = "default_legacy_backend")]
        backend: Backend,
    },
    /// Reply to `list_vms`.
    VmList {
        /// One entry per VM.
        vms: Vec<VmInfo>,
    },
    /// Reply to `dump_serial`.
    SerialDump {
        /// VM identifier. Tree members use `{tree_id}/{node_id}`
        /// (they carry no daemon-registry `vm_id`).
        vm_id: String,
        /// Guest vsock CID of the VM whose console was dumped.
        #[serde(default)]
        guest_cid: u64,
        /// Everything the guest has written to its console so far
        /// (lossy UTF-8).
        console: String,
    },
    /// Reply to `lookup_sandbox` / `reattach_sandbox`.
    SandboxFound {
        /// Daemon-side VM identifier.
        vm_id: String,
        /// Guest vsock CID the agent answers on.
        guest_cid: u64,
        /// Guest vCPU count. Defaults to 1 for older peers.
        #[serde(default = "default_vcpus")]
        vcpus: u32,
        /// `vm_index` on the cluster bridge, when networked.
        #[serde(default)]
        vm_index: Option<u32>,
        /// Cluster bridge identity, when networked.
        #[serde(default)]
        cluster_id: Option<String>,
        /// Whether the VM's TAP sits inside the CNI pod netns.
        #[serde(default)]
        pod_netns_attached: bool,
        /// How to reach the guest agent — what a reattaching shim
        /// dials. `None` only from a daemon without Firecracker support.
        #[serde(default)]
        agent_endpoint: Option<AgentEndpoint>,
        /// VMM engine this sandbox's VM runs on. Absent in a reply from
        /// a daemon that predates the field: those VMs are native.
        #[serde(default = "default_legacy_backend")]
        backend: Backend,
        /// The VM was paused by `sandbox_pause` (not `pause_vm`). The
        /// shim answers an exec liveness probe and fails other execs
        /// instead of dialing a guest that cannot reply.
        #[serde(default)]
        frozen: bool,
        /// Exec commands of the pod's liveness probes, set while
        /// `frozen`. The shim exits 0 for an argv equal to one of these.
        #[serde(default)]
        liveness_exec: Vec<Vec<String>>,
        /// Exec commands of the pod's readiness probes, set while
        /// `frozen`. Any other non-liveness exec exits non-zero.
        #[serde(default)]
        readiness_exec: Vec<Vec<String>>,
    },
    /// Reply to `sandbox_snapshot`.
    SnapshotTaken {
        /// New snapshot identity.
        snapshot_id: String,
        /// Identity of the memory keyframe.
        keyframe_uuid: String,
        /// `sha256-v2:` plus 64 hex digits over the keyframe files.
        /// rc1 and rc2 stored `sha256:`, which is not this format.
        content_digest: String,
        /// This call dropped live agent sessions. True for a native
        /// snapshot, which restore-swaps the VM onto the new keyframe.
        /// False for Firecracker (same process, pause and resume) and
        /// when `if_name_exists: "return"` replied with a snapshot that
        /// already existed.
        sessions_interrupted: bool,
        /// Allocated bytes of memory keyframe and state files.
        bytes_mem: u64,
        /// Allocated bytes of the writable-disk clones.
        bytes_disk: u64,
        /// Unix seconds at capture.
        created_at_unix: u64,
        /// Whether the keyframe was a dirty delta onto the previous one.
        incremental: bool,
    },
    /// Reply to `sandbox_snapshot_list`.
    SnapshotList {
        /// Matching snapshots, oldest first.
        snapshots: Vec<SnapshotRecord>,
    },
    /// Reply to `sandbox_snapshot_delete`.
    SnapshotDeleted {
        /// The deleted snapshot.
        snapshot_id: String,
    },
    /// Reply to `snapshot_export`.
    SnapshotExported {
        /// The held snapshot.
        snapshot_id: String,
        /// Manifest written to the export directory.
        manifest: crate::bundle::BundleManifest,
    },
    /// Reply to `snapshot_import`.
    SnapshotImported {
        /// The registered snapshot. Same id the bundle carried.
        snapshot_id: String,
    },
    /// Reply to `sandbox_rollback`.
    SandboxRolledBack {
        /// The sandbox rolled back.
        sandbox_id: String,
        /// Its VM, unchanged.
        vm_id: String,
        /// The snapshot it now runs from.
        snapshot_id: String,
        /// Guest CID (unchanged on native; 0 on Firecracker).
        guest_cid: u64,
        /// How to reach the agent now. Changes on Firecracker.
        agent_endpoint: AgentEndpoint,
    },
    /// Reply to `sandbox_pause` / `sandbox_resume`.
    SandboxState {
        /// The sandbox.
        sandbox_id: String,
        /// Its VM.
        vm_id: String,
        /// Whether it is paused now.
        frozen: bool,
    },
    /// Reply to `sandbox_post_fork`, after the guest has finished.
    SandboxPostFork {
        /// The sandbox.
        sandbox_id: String,
        /// Its VM.
        vm_id: String,
        /// The CRNG was re-keyed from host entropy.
        reseeded: bool,
        /// Hostname set by this call. Empty: this op does not rename.
        hostname: String,
        /// The new `/etc/machine-id`, without the trailing newline.
        machine_id: String,
        /// Host key files regenerated. Empty when the guest has none.
        ssh_host_keys: Vec<String>,
        /// `post-fork.d` scripts that ran, in order.
        hooks: Vec<String>,
        /// Interfaces a gratuitous ARP went out on.
        garp: Vec<String>,
    },
    /// Reply to `usage`. Rows are ordered by `sandbox_id`.
    SandboxUsage {
        /// One row per sandbox. Empty when the daemon has none.
        sandboxes: Vec<SandboxUsageInfo>,
    },
    /// Reply to `fork_vm`.
    VmForked {
        /// New VM identifier.
        vm_id: String,
        /// The fork's guest vsock CID. Firecracker forks are not
        /// reachable over `AF_VSOCK`; this is 0 (`VMADDR_CID_HYPERVISOR`)
        /// and the shim must use `agent_endpoint`.
        guest_cid: u64,
        /// The source's guest vsock CID. Preserved across the first
        /// fork's prepare swap — echoed back so
        /// clients can assert it, not because it changes.
        source_guest_cid: u64,
        /// Child dilation factor after the fork.
        #[serde(default = "default_dilation_one")]
        dilation: u32,
        /// How to reach the child's guest agent. Required for
        /// Firecracker (`FcUds`); native is `Vsock`.
        #[serde(default)]
        agent_endpoint: Option<AgentEndpoint>,
    },
    /// Reply to `tree_create` / `tree_create_cluster` / `tree_adopt_cluster`.
    TreeCreated {
        /// Tree identifier.
        tree_id: String,
        /// Root node id (always `"root"` today).
        root_id: String,
        /// Guest vsock CIDs of the root payload's members, ordered by
        /// `vm_index` (one entry for a single-VM tree).
        guest_cids: Vec<u64>,
        /// Agent endpoints of the same members, same order. Empty
        /// `guest_cids` plus `FcUds` entries here is a Firecracker tree.
        #[serde(default)]
        agent_endpoints: Vec<AgentEndpoint>,
        /// Per-member host-ns the guest did not run for the root
        /// keyframe of a native cluster tree (same order as
        /// `guest_cids`): pause, the coordinated parallel dump, and the
        /// restore-swap. Empty for single-VM and Firecracker trees.
        #[serde(default)]
        pause_ns: Vec<u64>,
        /// `max(pause_ns)`, or 0 when unmeasured.
        #[serde(default)]
        max_pause_ns: u64,
    },
    /// Reply to `tree_fork` / `tree_rollback`.
    TreeForked {
        /// The new branch's node id.
        node_id: String,
        /// Guest vsock CIDs of the new branch's members.
        guest_cids: Vec<u64>,
        /// Agent endpoints of the same members, same order.
        #[serde(default)]
        agent_endpoints: Vec<AgentEndpoint>,
        /// Per-member (same order as `guest_cids`): whether the fork's
        /// memory is a full memfd copy rather than `CoW` `MAP_PRIVATE`
        /// (block-path cluster forks must be all-false;
        /// only virtiofs-backed sources full-copy).
        #[serde(default)]
        fork_memory_full_copy: Vec<bool>,
        /// Host wall time of the fork/rollback (control-plane
        /// measurement; not stored in `tree.json`).
        #[serde(default)]
        latency_ns: u64,
        /// Child dilation factor after the fork.
        #[serde(default = "default_dilation_one")]
        dilation: u32,
        /// Firecracker cluster-fork pause skew (`max − min`), when this
        /// fork paused members in parallel. `None` on native lockstep.
        #[serde(default)]
        pause_skew_ns: Option<u64>,
    },
    /// Reply to `tree_fork_batch`.
    TreeForkBatch {
        /// One entry per requested label, in the same order.
        forks: Vec<TreeForkedBranch>,
        /// Host wall time of the whole batch (one dirty-bitmap
        /// capture + N forks). Same value is copied onto each
        /// [`TreeForkedBranch::latency_ns`].
        #[serde(default)]
        latency_ns: u64,
        /// Firecracker cluster-fork pause skew for the batch.
        #[serde(default)]
        pause_skew_ns: Option<u64>,
    },
    /// Reply to `tree_prepare_fork_source`.
    TreePrepared {
        /// Node that is now a warm-fork source.
        node_id: String,
        /// `true` when this call wrote a new base snapshot. `false` when
        /// the node was already prepared (idempotent no-op).
        wrote_base: bool,
        /// `true` when the keyframe was written **incrementally** —
        /// `FICLONE` of an ancestor `memory.bin` plus this node's dirty
        /// pages, costing O(divergence) instead of O(guest RAM). A
        /// refresh of an adopted root is incremental against that root's
        /// own keyframe. `false` for a first full dump, a virtiofs
        /// payload, an idempotent no-op, or a loud fallback because the
        /// tree root is not on a reflink filesystem.
        #[serde(default)]
        wrote_base_incremental: bool,
        /// Physical bytes the keyframe added to the filesystem — the
        /// dirty set on the incremental path, the whole guest span on
        /// the full one. The daemon reports it because nothing on the
        /// host can measure it afterwards: a reflinked file's `stat`
        /// reports its logical length and `st_blocks` counts extents it
        /// only shares (CHALLENGES #152).
        #[serde(default)]
        base_disk_bytes: u64,
        /// Host wall time of the prepare (includes snapshot + restore
        /// when `wrote_base` is true).
        latency_ns: u64,
        /// Guest vsock CIDs after prepare (CID is preserved).
        guest_cids: Vec<u64>,
        /// Agent endpoints after prepare, same order.
        #[serde(default)]
        agent_endpoints: Vec<AgentEndpoint>,
    },
    /// Reply to `warp_clock`.
    Warped {
        /// Cluster whose VMs moved.
        cluster_id: String,
        /// The VMs that were warped, in `vm_index` order. All of them
        /// or none — a warp that fails on one member rolls that member
        /// back and errors.
        vm_ids: Vec<String>,
        /// The delta every guest's clock advanced by.
        delta_ms: u64,
        /// Daemon-side wall time of pause-all → warp-all → resume-all
        /// (measured here, not around the socket).
        latency_ns: u64,
    },
    /// Reply to `set_dilation`.
    DilationSet {
        /// Cluster whose members changed rate.
        cluster_id: String,
        /// The VMs that were switched, in `vm_index` order. All of them
        /// or none — a member that refuses the factor puts the ones
        /// already switched back before the error is returned. Members
        /// owned by a `ClusterSnapshotTree` have no registry VM id and
        /// are reported positionally as `{cluster_id}#{index}`.
        vm_ids: Vec<String>,
        /// The factor every member now runs at.
        factor: u32,
        /// Daemon-side wall time of pause-all → set-all → resume-all.
        latency_ns: u64,
    },
    /// Reply to `auto_warp`, `auto_warp_status` and `auto_warp_hold`.
    AutoWarp {
        /// Cluster the counters belong to.
        cluster_id: String,
        /// Mode now in force.
        mode: AutoWarpMode,
        /// Holders currently blocking the loop, in name order.
        holders: Vec<String>,
        /// Host-time counters of the loop (of the *last* loop, when
        /// `mode` is `off`). All zero for a cluster that never ran one.
        stats: AutoWarpStats,
    },
    /// Reply to `tree_resume`.
    TreeResumed {
        /// The resumed node id.
        node_id: String,
        /// Fresh guest vsock CIDs of the resumed members.
        guest_cids: Vec<u64>,
        /// Agent endpoints of the resumed members, same order.
        #[serde(default)]
        agent_endpoints: Vec<AgentEndpoint>,
        /// Guest-time milliseconds the snapshot spent at rest
        /// (`(now − capture) × dilation`). Reported for `frozen` as
        /// well — that mode does not add the gap, it only says how
        /// long the lab sat. The longest member, for a cluster. `0`
        /// when the snapshot has no kvmclock reading, and for a
        /// Firecracker resume (that path does not rebase kvmclock).
        #[serde(default)]
        at_rest_ms: u64,
    },
    /// Reply to `tree_open`.
    TreeOpened {
        /// Tree identifier.
        tree_id: String,
        /// Root node id (always `"root"` today).
        root_id: String,
        /// Every node's metadata. `open()` forces previously-Live nodes
        /// to Suspended — the caller must `tree_resume` to go live.
        nodes: Vec<NodeInfo>,
    },
    /// Reply to `tree_auto_evict`.
    TreeEvicted {
        /// Node ids that were evicted (may be empty).
        evicted: Vec<String>,
    },
    /// Reply to `tree_nodes`.
    TreeNodeList {
        /// Every node's metadata.
        nodes: Vec<NodeInfo>,
        /// Current resource usage (orchestrator-side; not Lean).
        #[serde(default)]
        usage: TreeUsageInfo,
        /// Resource budget.
        #[serde(default = "default_tree_budget")]
        budget: TreeBudget,
        /// Live vsock CIDs keyed by node id. Empty vec = no live
        /// payload. Not persisted in `tree.json`.
        #[serde(default)]
        live_guest_cids: HashMap<String, Vec<u64>>,
        /// Live agent endpoints keyed by node id, same shape.
        #[serde(default)]
        live_agent_endpoints: HashMap<String, Vec<AgentEndpoint>>,
        /// Time dilation factor of each live node (a
        /// cluster's members all share one). Absent for nodes with no
        /// live payload. The gym reads this to check a reused source
        /// tree runs at the factor its config promises.
        #[serde(default)]
        live_dilation: HashMap<String, u32>,
        /// Dilation loop mode of each node, including `fixed`.
        /// Absent for a node this daemon did not arm (a tree opened
        /// from disk has none — the loop is not persisted).
        #[serde(default)]
        dilation_policy: HashMap<String, DilationPolicyMode>,
        /// Factors the loop has run this node at, oldest first,
        /// including the factor it started at. A change appends one
        /// rung. Empty for `fixed` and for a node whose loop has not
        /// been armed. `live_dilation` is the factor the VM is at now
        /// (the last entry, once the loop has applied a change).
        #[serde(default)]
        dilation_trajectory: Box<HashMap<String, Vec<u32>>>,
        /// Per live node, one entry per native member, in member order.
        /// `ksm_merging_pages` is that guest VMA's smaps KSM pages;
        /// `ksm_stat` is the owning process's `/proc/<pid>/ksm_stat`
        /// (process-wide, so it repeats). Empty when the node has no
        /// live native members. A tree that did not opt in still
        /// reports zeros, which is how "ksm off means no merging" is
        /// observed.
        #[serde(default)]
        live_ksm: Box<HashMap<String, Vec<KsmMember>>>,
        /// Per live node, one entry per native member, in member
        /// order. `cpu_percent` is absent until two samples at least
        /// 200 ms apart exist. Firecracker members are omitted.
        #[serde(default)]
        live_cpu: Box<HashMap<String, Vec<CpuMember>>>,
        /// Ladder currently stored for each node the loop knows,
        /// highest rung first. Empty when this daemon never armed the
        /// node. The UI highlights the rung equal to `live_dilation`.
        #[serde(default)]
        dilation_ladder: Box<HashMap<String, Vec<u32>>>,
    },
    /// Reply to `tree_list`.
    TreeList {
        /// One summary per tree.
        trees: Vec<TreeSummary>,
    },
    /// First reply to `tree_watch` — current snapshot(s). Further
    /// lines on the same connection are [`Response::TreeEvent`].
    TreeWatching {
        /// One snapshot per matched tree (empty if the daemon owns
        /// none and the watch was unscoped).
        trees: Vec<TreeWatchSnapshot>,
    },
    /// Streamed tree mutation (after [`Response::TreeWatching`]).
    TreeEvent {
        /// Tree that changed.
        tree_id: String,
        /// See [`TreeEvent::op`].
        op: String,
        /// Node the op targeted or produced.
        #[serde(default)]
        node_id: Option<String>,
        /// Fork/rollback/batch wall time, when measured.
        #[serde(default)]
        latency_ns: Option<u64>,
        /// Firecracker cluster-fork pause skew, when measured.
        #[serde(default)]
        pause_skew_ns: Option<u64>,
    },
    /// Reply to `set_dilation_policy`.
    DilationPolicySet {
        /// Tree that was armed.
        tree_id: String,
        /// Mode now stored on each listed node.
        mode: DilationPolicyMode,
        /// Node ids the call armed, in list order.
        nodes: Vec<String>,
        /// Ladder stored with the call (module default when the
        /// request omitted `config.ladder`).
        ladder: Vec<u32>,
    },
    /// Reply to `pool_status`.
    PoolStatus {
        /// Configured target of idle warm VMs (0 = pool disabled).
        size: usize,
        /// Idle agent-ready VMs currently acquirable.
        idle: usize,
        /// `create_vm` requests served from the pool.
        hits: u64,
        /// Pool-enabled `create_vm` requests not served from the pool.
        misses: u64,
    },
    /// Reply to `doctor`.
    Doctor {
        /// `/dev/kvm` is a character device.
        kvm: bool,
        /// `/dev/vhost-vsock` is a character device.
        vhost_vsock: bool,
        /// `/dev/net/tun` is a character device.
        tun: bool,
        /// Host is on the cgroup v2 unified hierarchy.
        cgroup_v2: bool,
        /// All four checks passed.
        ok: bool,
        /// `snapshot_type` Firecracker fork points are taken with
        /// (`diff` | `full`, from `K7D_FC_FORK_SNAPSHOT`).
        /// Reported here because a pin-around must be visible, not a
        /// silent fallback.
        #[serde(default)]
        fc_fork_mode: String,
        /// `/sys/kernel/mm/ksm/run` (`0` stopped, `1` ksmd scanning,
        /// `2` unmerge). `None` when the kernel has no KSM sysfs.
        /// Read-only: k7d never writes that directory. Does not decide
        /// `ok` — a node with ksmd stopped is healthy.
        #[serde(default)]
        ksm_run: Option<u32>,
        /// One line per check (`ok`/`FAIL` + name + detail).
        details: Vec<String>,
    },
    /// Reply to `replicate_copy`.
    ReplicateCopied {
        /// Bytes written.
        sent: u64,
        /// Bytes already on the target, or extents that still match.
        skipped: u64,
        /// Logical hole bytes that were not written.
        holes: u64,
        /// VM directories. One for a VM, one per member for a cluster.
        members: u64,
    },
    /// Reply to `replicate_restore`.
    ReplicateRestored {
        /// One id per VM, in member order.
        snapshot_ids: Vec<String>,
    },
    /// Reply to `replicate_fork`.
    ReplicateForked {
        /// New VM ids, in the same order as `snapshot_ids`.
        vm_ids: Vec<String>,
    },
    /// Generic success (e.g. `stop_vm`).
    Ok,
    /// Any failure. Never silently swallowed.
    Error {
        /// Human-readable failure detail.
        message: String,
    },
}

/// Summary of one tree in a `tree_list` response.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Serialize, Deserialize)]
pub struct TreeSummary {
    /// Tree identifier.
    pub tree_id: String,
    /// `"vm"` or `"cluster"`.
    pub kind: String,
    /// Total node count (live + suspended + evicted).
    pub nodes: usize,
    /// Current resource usage.
    #[serde(default)]
    pub usage: TreeUsageInfo,
    /// Resource budget.
    #[serde(default = "default_tree_budget")]
    pub budget: TreeBudget,
}

/// Resolve the control-socket path from the environment: `K7D_SOCKET`
/// if set, else [`DEFAULT_SOCKET`]. Used by both the daemon and
/// clients (shim, tests) so they always agree.
#[must_use]
pub fn socket_path_from_env() -> String {
    std::env::var("K7D_SOCKET").unwrap_or_else(|_| DEFAULT_SOCKET.to_string())
}

/// Synchronous control-plane client (one Unix connection, JSON-lines).
///
/// Used by the containerd shim and by tests. Each [`Client::call`]
/// writes one request line and reads one response line; the connection
/// carries as many pairs as the caller wants.
pub struct Client {
    stream: UnixStream,
}

impl Client {
    /// Connect to the daemon at `socket_path`.
    pub fn connect(socket_path: &str) -> std::io::Result<Self> {
        let stream = UnixStream::connect(socket_path)?;
        Ok(Self { stream })
    }

    /// Connect using [`socket_path_from_env`].
    pub fn connect_env() -> std::io::Result<Self> {
        Self::connect(&socket_path_from_env())
    }

    /// Send one request and read its response. IO or serialization
    /// failures are returned as `Err(String)`; a daemon-side failure
    /// comes back as `Ok(Response::Error { .. })`.
    pub fn call(&mut self, req: &Request) -> Result<Response, String> {
        let mut line = serde_json::to_string(req).map_err(|e| format!("serialize request: {e}"))?;
        line.push('\n');
        self.stream
            .write_all(line.as_bytes())
            .and_then(|()| self.stream.flush())
            .map_err(|e| format!("write to k7d control socket: {e}"))?;

        let mut reader = BufReader::new(&self.stream);
        let mut resp_line = String::new();
        reader
            .read_line(&mut resp_line)
            .map_err(|e| format!("read from k7d control socket: {e}"))?;
        if resp_line.is_empty() {
            return Err("k7d closed the control connection".to_string());
        }
        serde_json::from_str(resp_line.trim()).map_err(|e| format!("parse k7d response: {e}"))
    }

    /// Send `hello` and refuse a daemon whose protocol this client was
    /// not built for. The error names both versions.
    pub fn hello(&mut self) -> Result<Response, String> {
        match self.call(&Request::Hello {
            proto: crate::version::CONTROL_PROTO_NAME.to_string(),
            version: crate::version::CONTROL_PROTO_VERSION,
        })? {
            Response::Hello {
                proto,
                version,
                daemon_version,
            } => {
                crate::version::accept_control_hello(&proto, version)?;
                Ok(Response::Hello {
                    proto,
                    version,
                    daemon_version,
                })
            }
            Response::Error { message } => Err(message),
            other => Err(format!("hello: unexpected response {other:?}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SOCK_SEQ: AtomicU64 = AtomicU64::new(0);

    /// One-shot peer that checks the client's `hello` and writes `reply`.
    fn serve_hello(reply: Response) -> (Client, std::thread::JoinHandle<()>, std::path::PathBuf) {
        let n = SOCK_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("k7d-hello-{}-{n}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("bind hello socket");
        let expected_proto = crate::version::CONTROL_PROTO_NAME.to_string();
        let expected_version = crate::version::CONTROL_PROTO_VERSION;
        let handle = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(sock.try_clone().expect("clone"));
            let mut line = String::new();
            reader.read_line(&mut line).expect("read hello");
            let req: Request = serde_json::from_str(line.trim()).expect("parse hello");
            match req {
                Request::Hello { proto, version } => {
                    assert_eq!(proto, expected_proto);
                    assert_eq!(version, expected_version);
                }
                other => panic!("client did not send hello: {other:?}"),
            }
            let mut out = serde_json::to_string(&reply).expect("encode reply");
            out.push('\n');
            sock.write_all(out.as_bytes()).expect("write reply");
            sock.flush().expect("flush");
        });
        let client = Client::connect(path.to_str().expect("utf-8 path")).expect("connect");
        (client, handle, path)
    }

    #[test]
    fn client_hello_returns_protocol_and_daemon_version() {
        let (mut client, handle, path) = serve_hello(Response::Hello {
            proto: crate::version::CONTROL_PROTO_NAME.to_string(),
            version: crate::version::CONTROL_PROTO_VERSION,
            daemon_version: "0.10.0".to_string(),
        });
        match client.hello() {
            Ok(Response::Hello {
                proto,
                version,
                daemon_version,
            }) => {
                assert_eq!(proto, crate::version::CONTROL_PROTO_NAME);
                assert_eq!(version, crate::version::CONTROL_PROTO_VERSION);
                assert_eq!(daemon_version, "0.10.0");
            }
            other => panic!("hello: {other:?}"),
        }
        handle.join().expect("peer");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn client_accepts_one_protocol_version_behind() {
        let previous = crate::version::CONTROL_PROTO_VERSION.saturating_sub(1);
        let (mut client, handle, path) = serve_hello(Response::Hello {
            proto: crate::version::CONTROL_PROTO_NAME.to_string(),
            version: previous,
            daemon_version: "0.10.0".to_string(),
        });
        match client.hello() {
            Ok(Response::Hello { version, .. }) => assert_eq!(version, previous),
            other => panic!("hello one behind: {other:?}"),
        }
        handle.join().expect("peer");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn client_refuses_a_protocol_version_it_was_not_built_for() {
        let ahead = crate::version::CONTROL_PROTO_VERSION + 1;
        let (mut client, handle, path) = serve_hello(Response::Hello {
            proto: crate::version::CONTROL_PROTO_NAME.to_string(),
            version: ahead,
            daemon_version: "0.10.0".to_string(),
        });
        let err = client
            .hello()
            .expect_err("a newer protocol must be refused");
        assert!(
            err.contains(&crate::version::CONTROL_PROTO_VERSION.to_string()),
            "{err}"
        );
        assert!(err.contains(&ahead.to_string()), "{err}");
        handle.join().expect("peer");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn replicate_fork_without_sandbox_fields_still_decodes() {
        let raw = r#"{"op":"replicate_fork","snapshot_ids":["snap-aa"]}"#;
        let req: Request = serde_json::from_str(raw).expect("old replicate_fork");
        match req {
            Request::ReplicateFork {
                snapshot_ids,
                sandbox_id,
                pod_uid,
                pod_namespace,
                pod_netns,
            } => {
                assert_eq!(snapshot_ids, ["snap-aa"]);
                assert!(sandbox_id.is_none());
                assert!(pod_uid.is_none());
                assert!(pod_namespace.is_none());
                assert!(pod_netns.is_none());
            }
            other => panic!("decoded as {other:?}"),
        }
    }

    #[test]
    fn replicate_fork_passes_sandbox_identity() {
        let raw = r#"{"op":"replicate_fork","snapshot_ids":["snap-aa"],"sandbox_id":"sandbox-1","pod_uid":"pod-uid-1","pod_namespace":"labs","pod_netns":"/var/run/netns/fork-1"}"#;
        let req: Request = serde_json::from_str(raw).expect("replicate_fork");
        match req {
            Request::ReplicateFork {
                sandbox_id,
                pod_uid,
                pod_namespace,
                pod_netns,
                ..
            } => {
                assert_eq!(sandbox_id.as_deref(), Some("sandbox-1"));
                assert_eq!(pod_uid.as_deref(), Some("pod-uid-1"));
                assert_eq!(pod_namespace.as_deref(), Some("labs"));
                assert_eq!(pod_netns.as_deref(), Some("/var/run/netns/fork-1"));
            }
            other => panic!("decoded as {other:?}"),
        }
    }
}
