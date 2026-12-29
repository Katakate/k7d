//! Task service implementation: the containerd shim v2 `TaskService`.
//!
//! Handles Create, Start, Kill, Delete, Exec, Wait, State, Stats,
//! Connect, Shutdown, `CloseIO`, `ResizePty`, Pause, Resume, Pids.
//!
//! Architecture: one shim process per pod. The VM itself is owned by
//! the k7d daemon — the shim asks the daemon to
//! create/stop it over the Unix control socket and communicates with
//! the guest agent directly over vsock (CIDs are kernel-global).

use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use containerd_shim::asynchronous::publisher::RemotePublisher;
use containerd_shim::protos::events::task::{
    TaskCreate, TaskDelete, TaskExecAdded, TaskExit, TaskStart,
};
use containerd_shim::protos::protobuf::well_known_types::timestamp::Timestamp;
use containerd_shim::protos::protobuf::{MessageDyn, MessageField};
use containerd_shim::protos::shim_async::Task;
use containerd_shim::protos::ttrpc::context::Context;
use containerd_shim::protos::ttrpc::r#async::TtrpcContext;
use containerd_shim::protos::types::task::Status;
use containerd_shim::{self as shim, api, TtrpcResult};

use k7d::api::{AgentClient, AgentError, PtyEvent};

use crate::io_bridge::{self, OutputBridge};
use crate::sandbox::{ContainerState, ImageSlot, ProcessState, RootfsDevice, SandboxState};

const CRI_CONTAINER_TYPE: &str = "io.kubernetes.cri.container-type";
const CRI_SANDBOX_ID: &str = "io.kubernetes.cri.sandbox-id";
/// CRI sandbox annotation naming the containerd runtime handler
/// (`RuntimeClass.handler`). k3s v1.36 / containerd 2.3.3 does **not**
/// set this on the sandbox OCI spec (CHALLENGES #228); the shim still
/// reads it when present, and falls back to `ConfigPath`.
const CRI_RUNTIME_HANDLER: &str = "io.kubernetes.cri.runtime-handler";
/// Kubernetes container name, stamped on a WORKLOAD container's OCI
/// spec (never on the sandbox's). The shim matches it against the names
/// in [`ANN_CONTAINER_SCRATCH_SIZE`]; the guest agent reads the same
/// key off the bundle, because the guest runc name is the containerd
/// container id, which does not exist yet when the sandbox declares a
/// container's writable image.
const CRI_CONTAINER_NAME: &str = "io.kubernetes.cri.container-name";

// Pod-level resources containerd's CRI stamps onto the
// SANDBOX OCI spec for VM runtimes (workload containers' configs only
// arrive later, so sandbox-create is the one place VM sizing can
// happen). Values are decimal strings: memory limit in bytes, CFS
// quota/period in µs. Unset/zero means "no limit" (BestEffort).
const CRI_SANDBOX_MEMORY: &str = "io.kubernetes.cri.sandbox-memory";
const CRI_SANDBOX_CPU_QUOTA: &str = "io.kubernetes.cri.sandbox-cpu-quota";
const CRI_SANDBOX_CPU_PERIOD: &str = "io.kubernetes.cri.sandbox-cpu-period";

// CRI-O (`runtime_type = "vm"`) spells the same identity differently.
// Each is read only when the containerd key above is absent.
const CRIO_CONTAINER_TYPE: &str = "io.kubernetes.cri-o.ContainerType";
const CRIO_SANDBOX_ID: &str = "io.kubernetes.cri-o.SandboxID";
const CRIO_RUNTIME_HANDLER: &str = "io.kubernetes.cri-o.RuntimeHandler";
/// CRI-O stamps `io.kubernetes.cri-o.ContainerName` on the sandbox only
/// (as `k8s_POD_…`); a workload's Kubernetes name arrives as this
/// kubelet label, which CRI-O copies onto the OCI spec verbatim.
const KUBELET_CONTAINER_NAME: &str = "io.kubernetes.container.name";
/// Pod-level `LinuxContainerResources` as JSON (`memory_limit_in_bytes`,
/// `cpu_quota`, `cpu_period`) on the CRI-O sandbox spec. CRI-O main
/// writes the v2 key; release-1.32 and 1.34 write the v1 key.
const CRIO_POD_RESOURCES: [&str; 2] = [
    "pod-linux-resources.crio.io",
    "io.kubernetes.cri-o.PodLinuxResources",
];

// k7d cluster-fork annotations.
const ANN_CLUSTER_ID: &str = "k7d.katakate.org/cluster-id";
const ANN_FORK_SOURCE_CLUSTER: &str = "k7d.katakate.org/fork-source-cluster";
const ANN_FORK_SOURCE_VM: &str = "k7d.katakate.org/fork-source-vm";
const ANN_FORK_VM_INDEX: &str = "k7d.katakate.org/fork-vm-index";
/// Imported keyframe (a named snapshot id) a resume pod's VM is forked
/// from at sandbox Create, instead of a cold boot. k7's resume writes
/// it next to `k7.katakate.org/fork-of` on the replacement pod, and
/// calls `replicate_fork` for the same sandbox once the pod is Running.
/// containerd forwards it only because the k7 runtime's
/// `pod_annotations` names this exact key.
const ANN_RESUME: &str = "k7.katakate.org/resume";

// Cluster-tree annotations.
//
// `tree-id` is opt-in: when set, the cluster lives under a named
// `ClusterSnapshotTree` whose lifecycle (suspend / resume / evict) the
// k7d daemon owns — the shim merely records the tree-id so the
// daemon-side wiring (currently the responsibility of a future
// shim ↔ k7d Unix-socket call) can
// route to the right tree. When `tree-id` is absent the shim's
// behaviour is unchanged.
const ANN_TREE_ID: &str = "k7d.katakate.org/tree-id";
/// When both `tree-id` and `tree-source-node-id` are set, the new
/// cluster is a fork of the source node within the named tree.
const ANN_TREE_SOURCE_NODE_ID: &str = "k7d.katakate.org/tree-source-node-id";

// Operator-facing cluster-tree fork annotations.
//
// These DRIVE the k7d daemon (unlike the record-only pair
// above). Trigger: the **sandbox `Create`** of a pod carrying them —
// Create is the one CRI hop where containerd reliably forwards pod
// annotations into the OCI spec (`pod_annotations` in the k7 runtime
// config), and a dedicated trigger pod gives kubectl a first-class
// success signal: the pod only reaches Running when adopt/fork
// succeeded, and a failed adopt/fork fails Create loudly (visible in
// `kubectl describe pod` events). Contract (fail loud, no silent
// defaults):
// - `tree-adopt-cluster: <cluster-id>` — adopt the live VMs sharing
//   that `k7d.katakate.org/cluster-id` as the root of tree `tree-id`
//   (`TreeAdoptCluster`). Requires `tree-id`. The trigger pod itself
//   must NOT be a member of that cluster.
// - `tree-fork-from: <node-id>` + `tree-fork-label: <label>` — fork
//   tree `tree-id` from that node (`TreeFork`). Both or neither;
//   require `tree-id`. Runs after the adopt when combined.
// - `tree-budget: <json TreeBudget>` — optional adopt budget override
//   (the daemon default is sized for 256 MiB busybox guests). Only
//   meaningful with `tree-adopt-cluster`; rejected otherwise.
const ANN_TREE_ADOPT_CLUSTER: &str = "k7d.katakate.org/tree-adopt-cluster";
/// Source node id for the annotation-driven `TreeFork` (usually `root`).
const ANN_TREE_FORK_FROM: &str = "k7d.katakate.org/tree-fork-from";
/// Branch label for the annotation-driven `TreeFork`.
const ANN_TREE_FORK_LABEL: &str = "k7d.katakate.org/tree-fork-label";
/// JSON-serialized [`k7d_proto::TreeBudget`] for the adopt.
const ANN_TREE_BUDGET: &str = "k7d.katakate.org/tree-budget";

// Spare image-slot virtio-blk devices. virtio-mmio
// has no hotplug, and the VM boots at the FIRST workload Create; a
// later workload with a distinct image attaches through one of these
// boot-time-declared spares: the host fills the slot's sparse backing
// file (FICLONE reflink / `copy_file_range`) and the agent
// `BLKFLSBUF`s + mounts the device.
/// Pod annotation: number of spare image slots to declare at boot.
const ANN_IMAGE_SLOTS: &str = "k7d.katakate.org/image-slots";
/// Pod annotation: capacity in bytes of each slot's backing file.
const ANN_IMAGE_SLOT_SIZE: &str = "k7d.katakate.org/image-slot-size";

/// Pod annotation sizing the sandbox's writable scratch
/// disk, the host-backed ext4 image every container's overlay
/// `upper`/`work` lives on. Accepts a plain byte count or a k8s-style
/// quantity suffix (`512Mi`, `16Gi`, `2G`). Unset ⇒
/// [`k7d::disks::DEFAULT_SCRATCH_SIZE`] (8 GiB), which is deliberately
/// a constant and NOT a function of the pod's memory limit — decoupling
/// writable space from guest RAM is the point of the annotation.
const ANN_SCRATCH_SIZE: &str = "k7d.katakate.org/scratch-size";

/// Pod annotation giving named containers their **own**
/// writable image instead of a directory on the shared sandbox
/// scratch, so one container filling its writable layer cannot starve
/// its siblings. Value is a comma-separated `name=size` list over
/// Kubernetes container names, e.g. `builder=2Gi,logger=256Mi`; sizes
/// take the same suffixes as [`ANN_SCRATCH_SIZE`]. Containers not
/// listed keep sharing the sandbox scratch exactly as in.
///
/// Why an annotation and not the pod spec: containerd's CRI carries no
/// ephemeral-storage number at all — not on the sandbox, not on the
/// container, and not in `linux.resources` (verified against live k3s
/// bundles). The
/// kubelet's own `ephemeral-storage` limits only exist on the pod
/// object in the API server, which the shim deliberately does not talk
/// to. Do not go looking for the number again, and do not substitute
/// anything memory-shaped for it.
///
/// Why a whole device per container rather than an ext4 project quota
/// on the shared image: the guest kernel has no quota support at all
/// (`guest/kernel/config-minimal` has `CONFIG_EXT4_FS=y` and no
/// `CONFIG_QUOTA`/`CONFIG_QUOTA_TREE`/`CONFIG_QFMT_V2`), and no loop
/// device either, so every in-guest quota mechanism costs a guest
/// kernel rebuild that the nodes of an existing cluster would not
/// have. A virtio-blk image costs one MMIO slot out of
/// [`MMIO_DEVICE_BUDGET`] instead, which is why it is opt-in per
/// container. The third option — measure but do not enforce — is what
/// unlisted containers still get, and it is reported as such
/// (`dedicated: false`) rather than dressed up as a limit.
const ANN_CONTAINER_SCRATCH_SIZE: &str = "k7d.katakate.org/container-scratch-size";

/// Pod annotation asking for **named persistent** data disks: disks
/// whose lifetime is not the pod's, so an inner
/// node's `/var/lib/longhorn` is still there for the next VM that claims
/// the same id.
///
/// Value is a comma-separated `id:size:guest-mount` list, e.g.
/// `longhorn:8Gi:/var/lib/longhorn`. Sizes take the same suffixes as
/// [`ANN_SCRATCH_SIZE`]. Absent (the default) reproduces today's
/// all-ephemeral behaviour exactly.
///
/// Each disk costs one virtio-blk device out of [`MMIO_DEVICE_BUDGET`],
/// like a per-container scratch image — which is why this is a pod-level
/// opt-in and not something every sandbox gets.
const ANN_DATA_DISKS: &str = "k7d.katakate.org/data-disks";
/// `k7d.katakate.org/docker` — `"true"` boots dockerd as an agent
/// service with a RO payload slot and a per-VM graph scratch disk.
/// Any other value fails Create loudly.
const ANN_DOCKER: &str = "k7d.katakate.org/docker";
/// `k7d.katakate.org/docker-disk` — graph disk size; default 20Gi.
/// Requires [`ANN_DOCKER`]=true. Parsed like [`ANN_SCRATCH_SIZE`].
const ANN_DOCKER_DISK: &str = "k7d.katakate.org/docker-disk";
/// `k7d.katakate.org/docker-https-proxy` — `http://host:port` the
/// guest dockerd uses for registry pulls. Empty means direct.
/// On the QEMU user-net OKD disk, pod-network TLS dies (HTTP works);
/// the node itself can do TLS, so dockerd proxies through it.
const ANN_DOCKER_HTTPS_PROXY: &str = "k7d.katakate.org/docker-https-proxy";
/// `k7d.katakate.org/backend` — which VMM runs the pod: `native`
/// (default, k7d's in-process KVM VMM) or `firecracker` (stock
/// Firecracker under the stock jailer). Any other value
/// fails Create: silently falling back to native would hide a typo
/// behind a pod that boots on the wrong engine.
const ANN_BACKEND: &str = "k7d.katakate.org/backend";
/// Default spare image-slot count. Guest boots `noapic` so virtio-mmio
/// is capped at [`MMIO_DEVICE_BUDGET`] (PIC IRQs 5..=15). Four slots
/// plus vsock/tools/rootfs/scratch/net already leaves only one spare
/// for a volume; hostPath/PVC pods overflow. Two slots leaves room
/// for payload+graph (docker) or several hostPath disks.
const DEFAULT_IMAGE_SLOTS: u32 = 2;
const DEFAULT_IMAGE_SLOTS_DOCKER: u32 = 2;
/// Default slot capacity: 2 GiB, sparse (blocks allocate on fill).
const DEFAULT_IMAGE_SLOT_SIZE: u64 = 2 * 1024 * 1024 * 1024;
/// Guest mount prefix for assigned image slots (`/run/k7d/slot-<n>`).
const GUEST_IMAGE_SLOT_PREFIX: &str = "/run/k7d/slot";
/// virtio-mmio device budget: guest boots `noapic` (8259 PIC IRQs
/// 0..=15). Devices take IRQ `5 + idx`, so at most 11 fit. IRQ 16+
/// makes `virtio_net` probe fail with -EINVAL. The VMM re-checks.
const MMIO_DEVICE_BUDGET: usize = 11;

// Block-path guest layout. All under /run/k7d/
// (guest tmpfs; the initramfs root) or /mnt/ (kept for the explicit
// virtiofs fallback), matching the strip-pass carve-out in
// `fix_oci_config`.
/// Guest mount point of the cached "tools" erofs image (static runc).
const GUEST_TOOLS_MOUNT: &str = "/run/k7d/tools";
/// Guest mount of the Docker payload erofs. Read-only,
/// host-enforced.
const GUEST_DOCKER_TOOLS_MOUNT: &str = "/run/k7d/docker-tools";
/// Guest directory bound into the sandbox container so a supervisor
/// restart of dockerd creates a new socket inode the container still
/// sees.
const GUEST_DOCKER_SOCK_DIR: &str = "/run/k7d/docker";
/// Guest mount prefix for container-rootfs erofs devices
/// (`/run/k7d/rootfs-<n>`, one per distinct container image).
const GUEST_ROOTFS_PREFIX: &str = "/run/k7d/rootfs";
/// Guest tmpfs base the shim writes fixed OCI bundles into (vsock
/// `write_file`; replaces the virtiofs `/mnt/state/containers/`).
const GUEST_BUNDLES_BASE: &str = "/run/k7d/bundles";
/// Guest tmpfs base for pushed etc-files
/// (`/etc/{resolv.conf,hosts,hostname}` sources).
const GUEST_ETC_BASE: &str = "/run/k7d/etc";
/// Guest mount base for k7d-provisioned RWO disk volumes (raw ext4
/// images on the reflink loopback XFS).
const GUEST_DISKS_BASE: &str = "/run/k7d/disks";
/// In-VM roots of the explicit virtiofs fallback shares (hostPath /
/// unsupported PVC plugins). Distinct from the legacy
/// `/mnt/pod-volumes-{ro,rw}` because `/mnt/pod-volumes-ro` is taken
/// by the packed block-volumes erofs image.
const FALLBACK_MOUNT_RO: &str = "/mnt/hostpath-ro";
const FALLBACK_MOUNT_RW: &str = "/mnt/hostpath-rw";
/// Guest mount prefix for RO-hostPath erofs devices:
/// `readOnly: true` hostPath mounts are packed into cached erofs
/// images on virtio-blk instead of forcing the virtiofs fallback.
const GUEST_HOSTPATH_PREFIX: &str = "/run/k7d/hostpath";
/// Default size of a k7d-provisioned RWO disk volume image: 1 GiB,
/// sparse (real blocks allocate as the guest writes). The OCI spec
/// carries no PVC capacity, so static provisioning uses this fixed
/// size; a real CSI driver (out of scope) would size
/// from the claim.
const K7D_DISK_DEFAULT_SIZE: u64 = 1024 * 1024 * 1024;

/// Annotations consumed by the shim from the OCI bundle's `config.json`.
#[derive(Debug, Default, Clone)]
#[allow(dead_code)]
pub struct ShimAnnotations {
    /// CRI container type: `sandbox` or `container`.
    pub container_type: String,
    /// CRI sandbox ID (set for non-sandbox containers).
    pub sandbox_id: Option<String>,
    /// `k7d.katakate.org/cluster-id` — bridge identity for this VM.
    pub cluster_id: Option<String>,
    /// `k7d.katakate.org/fork-source-cluster` — set on fork pods.
    pub fork_source_cluster: Option<String>,
    /// `k7d.katakate.org/fork-source-vm` — set on fork pods.
    pub fork_source_vm: Option<String>,
    /// `k7.katakate.org/resume` — the keyframe a resume pod's VM is
    /// forked from.
    pub resume: Option<String>,
    /// `k7d.katakate.org/fork-vm-index` — preserves source VM's IP/MAC.
    pub fork_vm_index: Option<u32>,
    /// `k7d.katakate.org/tree-id` — the named cluster
    /// snapshot tree this cluster belongs to. `None` means the cluster
    /// is not tree-managed (legacy behaviour).
    pub tree_id: Option<String>,
    /// `k7d.katakate.org/tree-source-node-id` — the source
    /// node within the named tree to fork from. Only meaningful when
    /// `tree_id` is also set.
    pub tree_source_node_id: Option<String>,
    /// `k7d.katakate.org/tree-adopt-cluster` — adopt
    /// the live VMs on this `cluster-id` as the root of tree `tree_id`.
    pub tree_adopt_cluster: Option<String>,
    /// `k7d.katakate.org/tree-fork-from` — tree node
    /// to fork from (paired with `tree_fork_label`).
    pub tree_fork_from: Option<String>,
    /// `k7d.katakate.org/tree-fork-label` — label of
    /// the new branch (paired with `tree_fork_from`).
    pub tree_fork_label: Option<String>,
    /// `k7d.katakate.org/tree-budget` — raw JSON
    /// `TreeBudget` for the adopt; parsed (fail-loud) when used.
    pub tree_budget: Option<String>,
    /// `io.kubernetes.cri.sandbox-memory` — pod memory
    /// limit in bytes. `None`/0 for `BestEffort` pods.
    pub sandbox_memory_bytes: Option<u64>,
    /// `io.kubernetes.cri.sandbox-cpu-quota` — pod CFS
    /// quota in µs. `None`/≤0 means no CPU limit.
    pub sandbox_cpu_quota: Option<i64>,
    /// `io.kubernetes.cri.sandbox-cpu-period` — CFS period
    /// in µs for the quota above.
    pub sandbox_cpu_period: Option<u64>,
    /// `k7d.katakate.org/image-slots` — spare
    /// image-slot device count. Raw string; validated loudly at
    /// sandbox Create ([`declare_image_slots`]).
    pub image_slots: Option<String>,
    /// `k7d.katakate.org/image-slot-size` — slot
    /// backing-file capacity in bytes. Raw string; validated loudly
    /// at sandbox Create.
    pub image_slot_size: Option<String>,
    /// `k7d.katakate.org/scratch-size` — capacity of the
    /// sandbox's writable scratch disk. Raw string; parsed loudly at
    /// sandbox Create ([`scratch_size_from_annotations`]).
    pub scratch_size: Option<String>,
    /// `k7d.katakate.org/container-scratch-size` — raw
    /// `name=size,...` list of containers that get their own writable
    /// image; parsed loudly at sandbox Create
    /// ([`container_scratch_from_annotations`]).
    pub container_scratch_size: Option<String>,
    /// `k7d.katakate.org/data-disks` — raw
    /// `id:size:guest-mount,...` list of named persistent disks; parsed
    /// loudly at sandbox Create ([`data_disks_from_annotations`]).
    pub data_disks: Option<String>,
    /// `k7d.katakate.org/docker` — `"true"` or absent.
    pub docker: Option<String>,
    /// `k7d.katakate.org/docker-disk` — graph size quantity.
    pub docker_disk: Option<String>,
    /// `k7d.katakate.org/docker-https-proxy` — registry proxy URL.
    pub docker_https_proxy: Option<String>,
    /// `k7d.katakate.org/backend` — `native` or `firecracker`. Raw
    /// string; parsed loudly at sandbox Create ([`resolve_backend`]).
    pub backend: Option<String>,
    /// `io.kubernetes.cri.runtime-handler` — containerd runtime name
    /// (`k7` or `k7-fc`). Absent on this node's k3s containerd
    /// (CHALLENGES #228); `ConfigPath` is the fallback.
    pub runtime_handler: Option<String>,
    /// CRI-O's pod resources JSON ([`CRIO_POD_RESOURCES`]). Raw; parsed
    /// loudly at sandbox Create ([`apply_crio_pod_resources`]).
    pub crio_pod_resources: Option<String>,
    /// The bundle came from CRI-O (it carries [`CRIO_CONTAINER_TYPE`]).
    pub crio: bool,
}

/// The init pid of a task, as `Create`, `Start`, `State` and `Delete`
/// report it. CRI-O's vm runtime reads `/proc/<pid>/stat` for its start
/// time and keeps probing the pid with `kill(pid, 0)` plus that start
/// time; a mismatch marks the task dead (an infra task: the sandbox
/// `NotReady`, so kubelet rebuilds the pod). It must be a live host
/// process for the pod's lifetime: this shim. containerd gets the
/// synthetic guest pid.
fn create_response_pid(crio: bool, synthetic: u32) -> u32 {
    if crio {
        std::process::id()
    } else {
        synthetic
    }
}

/// The systemd slice and scope runc would make of a sandbox's
/// `linux.cgroupsPath` (`<slice>:<prefix>:<name>`), or `None` for a
/// cgroupfs-driver path, where systemd never trims a pod's slice.
fn systemd_scope_of(cgroups_path: &str) -> Option<(String, String)> {
    let mut parts = cgroups_path.splitn(3, ':');
    let (slice, prefix, name) = (parts.next()?, parts.next()?, parts.next()?);
    let unit = if prefix.is_empty() {
        format!("{name}.scope")
    } else {
        format!("{prefix}-{name}.scope")
    };
    Some((slice.to_string(), unit))
}

/// Move this shim into a delegated scope under the CRI-O pod's slice.
/// A VM sandbox otherwise leaves that slice with no unit in it, and
/// systemd drops `cpuset` from the besteffort/burstable slice's `subtree_control` the
/// next time any unit starts (no member asks for it). kubelet's
/// resync then finds the pod cgroup "missing" and kills the pod.
/// runc's container scopes carry `Delegate=yes`, which keeps every
/// controller enabled up the tree; this scope does the same.
fn join_crio_sandbox_scope(bundle: &str, id: &str) -> Result<(), String> {
    let spec_path = Path::new(bundle).join("config.json");
    let spec: serde_json::Value = std::fs::read_to_string(&spec_path)
        .map_err(|e| e.to_string())
        .and_then(|d| serde_json::from_str(&d).map_err(|e| e.to_string()))
        .map_err(|e| format!("read {}: {e}", spec_path.display()))?;
    let Some(path) = spec.pointer("/linux/cgroupsPath").and_then(|v| v.as_str()) else {
        return Err(format!("{}: no linux.cgroupsPath", spec_path.display()));
    };
    let Some((slice, unit)) = systemd_scope_of(path) else {
        return Ok(());
    };
    let pid = std::process::id().to_string();
    let desc = format!("k7 sandbox {id}");
    let out = std::process::Command::new("busctl")
        .args([
            "call",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "StartTransientUnit",
            "ssa(sv)a(sa(sv))",
            &unit,
            "fail",
            "4",
            "Slice",
            "s",
            &slice,
            "Delegate",
            "b",
            "true",
            "PIDs",
            "au",
            "1",
            &pid,
            "Description",
            "s",
            &desc,
            "0",
        ])
        .output()
        .map_err(|e| format!("spawn busctl: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "systemd StartTransientUnit {unit} in {slice}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    log::info!("joined {slice}/{unit} (pid {pid})");
    Ok(())
}

impl ShimAnnotations {
    fn lookup<'a>(annotations: &'a serde_json::Value, key: &str) -> Option<&'a str> {
        annotations.get(key).and_then(serde_json::Value::as_str)
    }

    /// First of `keys` present — the containerd key, then its CRI-O alias.
    fn lookup_any<'a>(annotations: &'a serde_json::Value, keys: &[&str]) -> Option<&'a str> {
        keys.iter().find_map(|k| Self::lookup(annotations, k))
    }
}

/// Size a CRI-O sandbox from its pod resources JSON. containerd's
/// per-field annotations win whenever any of them is present, so a
/// containerd pod is never resized by this.
fn apply_crio_pod_resources(ann: &mut ShimAnnotations) -> Result<(), String> {
    let Some(raw) = ann.crio_pod_resources.as_deref() else {
        return Ok(());
    };
    if ann.sandbox_memory_bytes.is_some()
        || ann.sandbox_cpu_quota.is_some()
        || ann.sandbox_cpu_period.is_some()
    {
        return Ok(());
    }
    let v: serde_json::Value = serde_json::from_str(raw)
        .map_err(|e| format!("CRI-O pod resources annotation {raw:?} is not JSON: {e}"))?;
    if v.is_null() {
        return Ok(());
    }
    let field = |k: &str| -> Result<Option<i64>, String> {
        match v.get(k) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(n) => n
                .as_i64()
                .map(Some)
                .ok_or_else(|| format!("CRI-O pod resources {k}={n} is not an integer")),
        }
    };
    ann.sandbox_memory_bytes = field("memory_limit_in_bytes")?.and_then(|n| u64::try_from(n).ok());
    ann.sandbox_cpu_quota = field("cpu_quota")?;
    ann.sandbox_cpu_period = field("cpu_period")?.and_then(|n| u64::try_from(n).ok());
    Ok(())
}

/// The k7 shim service.
pub struct K7Service {
    state: Arc<Mutex<SandboxState>>,
    bridges: Arc<Mutex<HashMap<String, OutputBridge>>>,
    /// Live/pending PTY exec sessions keyed by exec id
    /// (`ResizePty`/`CloseIO` route through here).
    pty_sessions: crate::exec::PtySessions,
    /// Arc so per-container exit watcher threads can
    /// publish `TaskExit` events without a second containerd connection.
    publisher: Option<Arc<RemotePublisher>>,
    namespace: String,
    /// Sandbox/task id containerd spawned this shim with (`-id` flag).
    /// The binary `delete` subcommand (containerd's
    /// cleanup-after-dead-shim path) uses it to find and stop the dead
    /// predecessor's VM in the k7d daemon.
    id: String,
    /// Per-container writable-layer usage, sampled off the
    /// guest on `Stats` and logged (see [`crate::usage`]).
    usage: crate::usage::UsageTracker,
    exit: Arc<tokio::sync::Notify>,
}

/// Debugging: append a timestamped line to /tmp/k7-shim.log.
/// containerd hands the shim /dev/null for stderr, so this is the only
/// way to see Create/Delete decisions on a live cluster.
pub(crate) fn debug_log_cni(msg: &str) {
    use std::io::Write as _;
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open("/tmp/k7-shim.log")
    {
        let _ = writeln!(
            f,
            "[{}] [k7-shim] {msg}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        );
    }
}

/// Whether a Shutdown for `id` names one of this pod's live workload
/// containers. CRI-O sends Shutdown with each container's id when it
/// deletes that container, init containers included — there it means
/// "this container is done", not "this shim is done". Like the runc
/// shim, only the sandbox id tears the pod down.
fn is_live_workload(state: &SandboxState, id: &str) -> bool {
    state
        .sandbox_id
        .as_ref()
        .is_some_and(|sid| sid != id && state.containers.contains_key(id))
}

/// Set by `start_shim` on the server child when the runtime gave no
/// events address (CRI-O): the path of the sink that child serves for
/// the crate's mandatory publisher dial.
const EVENT_SINK_ENV: &str = "K7_SHIM_EVENT_SINK";

/// Listen on `path` and drain whatever connects. A sibling shim of the
/// same pod that already serves it is fine; a stale socket file left by
/// a dead one is replaced.
fn serve_event_sink(path: &str) -> std::io::Result<()> {
    use std::os::unix::net::{UnixListener, UnixStream};
    if let Some(dir) = Path::new(path).parent() {
        std::fs::create_dir_all(dir)?;
    }
    let listener = match UnixListener::bind(path) {
        Ok(l) => l,
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
            if UnixStream::connect(path).is_ok() {
                return Ok(());
            }
            std::fs::remove_file(path)?;
            UnixListener::bind(path)?
        }
        Err(e) => return Err(e),
    };
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut &conn, &mut std::io::sink());
            });
        }
    });
    Ok(())
}

/// Detect a `hostNetwork: true` pod by the absence of the
/// `network` namespace AND a non-empty namespaces list (kubelet
/// produces a fully-populated `linux.namespaces` array for normal
/// pods and omits the `network` entry for `hostNetwork: true`).
fn spec_has_host_network(bundle: &str) -> bool {
    let spec_path = Path::new(bundle).join("config.json");
    let Ok(data) = std::fs::read_to_string(&spec_path) else {
        return false;
    };
    let Ok(spec) = serde_json::from_str::<serde_json::Value>(&data) else {
        return false;
    };
    let Some(namespaces) = spec.pointer("/linux/namespaces").and_then(|v| v.as_array()) else {
        return false;
    };
    if namespaces.is_empty() {
        return false;
    }
    let has_network = namespaces
        .iter()
        .any(|ns| ns.get("type").and_then(|t| t.as_str()).unwrap_or_default() == "network");
    !has_network
}

/// Extract the CNI-assigned pod netns path from the OCI
/// spec, or `None` if no `network` namespace is present (which kubelet
/// produces for `hostNetwork: true` pods — those are explicitly
/// rejected in `Create`).
fn pod_netns_from_spec(bundle: &str) -> Option<PathBuf> {
    let spec_path = Path::new(bundle).join("config.json");
    let data = std::fs::read_to_string(&spec_path).ok()?;
    let spec: serde_json::Value = serde_json::from_str(&data).ok()?;
    let namespaces = spec.pointer("/linux/namespaces")?.as_array()?;
    for ns in namespaces {
        let ns_type = ns.get("type")?.as_str().unwrap_or_default();
        if ns_type == "network" {
            let path = ns.get("path")?.as_str()?;
            if path.is_empty() {
                return None;
            }
            return Some(PathBuf::from(path));
        }
    }
    None
}

/// Pull the kubelet-set pod UID annotation out of the
/// OCI spec. Used by sandbox `Create` to derive the kubelet
/// volumes directory `/var/lib/kubelet/pods/<pod-uid>/` that
/// [`k7d::volumes::PodVolumes::prepare`] enumerates.
///
/// We probe both the modern containerd-CRI annotation
/// (`io.kubernetes.cri.sandbox-uid` — what containerd 1.x+ sets on
/// sandbox containers) and the legacy/dockershim annotation
/// (`io.kubernetes.pod.uid`) so the shim works across older and
/// newer CRI plugins.
///
/// Returns `None` for any sandbox CRI didn't tag with either
/// annotation — direct `Vm`-API callers, `ctr run` sandboxes, or
/// any future CRI implementation that ever stops setting them.
/// The volumes plumbing degrades gracefully to an empty rewrite
/// map in that case.
fn pod_uid_from_spec(bundle: &str) -> Option<String> {
    let spec_path = Path::new(bundle).join("config.json");
    let data = std::fs::read_to_string(&spec_path).ok()?;
    let spec: serde_json::Value = serde_json::from_str(&data).ok()?;
    let ann = spec.get("annotations").and_then(|a| a.as_object())?;
    for key in &["io.kubernetes.cri.sandbox-uid", "io.kubernetes.pod.uid"] {
        if let Some(v) = ann.get(*key).and_then(|v| v.as_str()) {
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// Kubernetes namespace from the sandbox OCI spec. Same pair of
/// annotation keys as [`pod_uid_from_spec`].
fn pod_namespace_from_spec(bundle: &str) -> Option<String> {
    let spec_path = Path::new(bundle).join("config.json");
    let data = std::fs::read_to_string(&spec_path).ok()?;
    let spec: serde_json::Value = serde_json::from_str(&data).ok()?;
    let ann = spec.get("annotations").and_then(|a| a.as_object())?;
    for key in &[
        "io.kubernetes.cri.sandbox-namespace",
        "io.kubernetes.pod.namespace",
    ] {
        if let Some(v) = ann.get(*key).and_then(|v| v.as_str()) {
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn annotations_from_spec(bundle: &str) -> ShimAnnotations {
    let spec_path = Path::new(bundle).join("config.json");
    let Ok(spec_data) = std::fs::read_to_string(&spec_path) else {
        return ShimAnnotations {
            container_type: "container".to_string(),
            ..Default::default()
        };
    };
    let Ok(spec) = serde_json::from_str::<serde_json::Value>(&spec_data) else {
        return ShimAnnotations {
            container_type: "container".to_string(),
            ..Default::default()
        };
    };

    let annotations = spec
        .pointer("/annotations")
        .or_else(|| spec.pointer("/process/annotations"));

    let Some(annotations) = annotations else {
        return ShimAnnotations {
            container_type: "container".to_string(),
            ..Default::default()
        };
    };

    ShimAnnotations {
        container_type: ShimAnnotations::lookup_any(
            annotations,
            &[CRI_CONTAINER_TYPE, CRIO_CONTAINER_TYPE],
        )
        .unwrap_or("container")
        .to_string(),
        sandbox_id: ShimAnnotations::lookup_any(annotations, &[CRI_SANDBOX_ID, CRIO_SANDBOX_ID])
            .map(str::to_string),
        cluster_id: ShimAnnotations::lookup(annotations, ANN_CLUSTER_ID).map(str::to_string),
        fork_source_cluster: ShimAnnotations::lookup(annotations, ANN_FORK_SOURCE_CLUSTER)
            .map(str::to_string),
        fork_source_vm: ShimAnnotations::lookup(annotations, ANN_FORK_SOURCE_VM)
            .map(str::to_string),
        resume: ShimAnnotations::lookup(annotations, ANN_RESUME).map(str::to_string),
        fork_vm_index: ShimAnnotations::lookup(annotations, ANN_FORK_VM_INDEX)
            .and_then(|s| s.parse::<u32>().ok()),
        tree_id: ShimAnnotations::lookup(annotations, ANN_TREE_ID).map(str::to_string),
        tree_source_node_id: ShimAnnotations::lookup(annotations, ANN_TREE_SOURCE_NODE_ID)
            .map(str::to_string),
        tree_adopt_cluster: ShimAnnotations::lookup(annotations, ANN_TREE_ADOPT_CLUSTER)
            .map(str::to_string),
        tree_fork_from: ShimAnnotations::lookup(annotations, ANN_TREE_FORK_FROM)
            .map(str::to_string),
        tree_fork_label: ShimAnnotations::lookup(annotations, ANN_TREE_FORK_LABEL)
            .map(str::to_string),
        tree_budget: ShimAnnotations::lookup(annotations, ANN_TREE_BUDGET).map(str::to_string),
        sandbox_memory_bytes: ShimAnnotations::lookup(annotations, CRI_SANDBOX_MEMORY)
            .and_then(|s| s.parse::<u64>().ok()),
        sandbox_cpu_quota: ShimAnnotations::lookup(annotations, CRI_SANDBOX_CPU_QUOTA)
            .and_then(|s| s.parse::<i64>().ok()),
        sandbox_cpu_period: ShimAnnotations::lookup(annotations, CRI_SANDBOX_CPU_PERIOD)
            .and_then(|s| s.parse::<u64>().ok()),
        image_slots: ShimAnnotations::lookup(annotations, ANN_IMAGE_SLOTS).map(str::to_string),
        image_slot_size: ShimAnnotations::lookup(annotations, ANN_IMAGE_SLOT_SIZE)
            .map(str::to_string),
        scratch_size: ShimAnnotations::lookup(annotations, ANN_SCRATCH_SIZE).map(str::to_string),
        container_scratch_size: ShimAnnotations::lookup(annotations, ANN_CONTAINER_SCRATCH_SIZE)
            .map(str::to_string),
        data_disks: ShimAnnotations::lookup(annotations, ANN_DATA_DISKS).map(str::to_string),
        docker: ShimAnnotations::lookup(annotations, ANN_DOCKER).map(str::to_string),
        docker_disk: ShimAnnotations::lookup(annotations, ANN_DOCKER_DISK).map(str::to_string),
        docker_https_proxy: ShimAnnotations::lookup(annotations, ANN_DOCKER_HTTPS_PROXY)
            .map(str::to_string),
        backend: ShimAnnotations::lookup(annotations, ANN_BACKEND).map(str::to_string),
        runtime_handler: ShimAnnotations::lookup_any(
            annotations,
            &[CRI_RUNTIME_HANDLER, CRIO_RUNTIME_HANDLER],
        )
        .map(str::to_string),
        crio_pod_resources: ShimAnnotations::lookup_any(annotations, &CRIO_POD_RESOURCES)
            .map(str::to_string),
        crio: annotations.get(CRIO_CONTAINER_TYPE).is_some(),
    }
}

/// Give a CRI-O workload spec containerd's container-name key, which is
/// what [`log_container_scratch_placement`] and the guest agent's
/// per-container scratch lookup read.
fn alias_crio_container_name(spec: &mut serde_json::Value) {
    let Some(ann) = spec
        .get_mut("annotations")
        .and_then(serde_json::Value::as_object_mut)
    else {
        return;
    };
    if ann.contains_key(CRI_CONTAINER_NAME)
        || ann
            .get(CRIO_CONTAINER_TYPE)
            .and_then(serde_json::Value::as_str)
            != Some("container")
    {
        return;
    }
    if let Some(name) = ann.get(KUBELET_CONTAINER_NAME).cloned() {
        ann.insert(CRI_CONTAINER_NAME.to_string(), name);
    }
}

/// Host directory holding the image when Create carried no snapshotter
/// mounts: CRI-O's containers/storage has already mounted it at the
/// absolute `root.path`; direct-bundle callers keep it at
/// `<bundle>/rootfs`.
fn unmounted_rootfs_dir(bundle: &str, spec: &serde_json::Value) -> PathBuf {
    let crio = spec
        .pointer("/annotations")
        .is_some_and(|a| a.get(CRIO_CONTAINER_TYPE).is_some());
    match spec
        .pointer("/root/path")
        .and_then(serde_json::Value::as_str)
    {
        Some(p) if crio && Path::new(p).is_absolute() => PathBuf::from(p),
        _ => Path::new(bundle).join("rootfs"),
    }
}

/// Parse an explicit `k7d.katakate.org/backend` value. `None` means
/// the annotation was absent — not "native".
fn explicit_backend(ann: &ShimAnnotations) -> Result<Option<k7d_proto::Backend>, String> {
    match ann.backend.as_deref() {
        None => Ok(None),
        Some("native") => Ok(Some(k7d_proto::Backend::Native)),
        Some("firecracker") => Ok(Some(k7d_proto::Backend::Firecracker)),
        Some(other) => Err(format!(
            "{ANN_BACKEND}={other:?} is not a backend — use \"native\" or \"firecracker\""
        )),
    }
}

/// Backend implied by the CRI runtime handler, if containerd stamped
/// [`CRI_RUNTIME_HANDLER`]. `k7-fc` is Firecracker; `k7` is native
/// (the annotation may still opt in to Firecracker).
fn handler_backend(ann: &ShimAnnotations) -> Result<Option<k7d_proto::Backend>, String> {
    match ann.runtime_handler.as_deref() {
        Some("k7-fc") => Ok(Some(k7d_proto::Backend::Firecracker)),
        Some("k7") => Ok(Some(k7d_proto::Backend::Native)),
        Some(other) if other.starts_with("k7") => Err(format!(
            "{CRI_RUNTIME_HANDLER}={other:?} is not a k7 handler — use \"k7\" or \"k7-fc\""
        )),
        Some(_) | None => Ok(None),
    }
}

/// Combine the CRI handler, the `ConfigPath` shim toml, and an explicit
/// pod annotation into one backend.
///
/// Rules:
/// - No handler and no `ConfigPath` ⇒ native. On k3s the CRI does not
///   stamp the handler, and `RuntimeClass` `k7` has no `ConfigPath`, so
///   that empty signal is the explicit native choice. A pod with no
///   runtime class never enters this shim.
/// - `k7-fc` (handler or `ConfigPath`) ⇒ Firecracker. The runtime class
///   string is `k7-fc`; the backend field is `firecracker`.
/// - `k7` ⇒ native. `k7d.katakate.org/backend=firecracker` on it still
///   opts in.
/// - An explicit `backend=native` on a Firecracker handler is a loud
///   Create error — no silent override of `k7-fc`.
/// - If the handler is `k7-fc` and neither the annotation nor
///   `ConfigPath` yielded Firecracker, that is also a loud error (would
///   otherwise boot native and hide a mis-registered runtime).
fn resolve_backend(
    ann: &ShimAnnotations,
    config_backend: Option<k7d_proto::Backend>,
) -> Result<k7d_proto::Backend, String> {
    let from_handler = handler_backend(ann)?;
    let derived = match (from_handler, config_backend) {
        (Some(h), Some(c)) if h != c => {
            return Err(format!(
                "{CRI_RUNTIME_HANDLER}={:?} and ConfigPath backend {c:?} disagree",
                ann.runtime_handler.as_deref().unwrap_or("")
            ));
        }
        (Some(h), _) => Some(h),
        (_, Some(c)) => Some(c),
        (None, None) => None,
    };
    let explicit = explicit_backend(ann)?;
    match (explicit, derived) {
        (Some(k7d_proto::Backend::Native), Some(k7d_proto::Backend::Firecracker)) => Err(format!(
            "{ANN_BACKEND}=\"native\" contradicts runtime handler {:?} \
                 (derived backend firecracker) — refusing Create",
            ann.runtime_handler
                .as_deref()
                .unwrap_or("k7-fc (ConfigPath)")
        )),
        (Some(e), _) => Ok(e),
        (None, Some(d)) => Ok(d),
        (None, None) => Ok(k7d_proto::Backend::Native),
    }
}

/// `ConfigPath` from the sandbox bundle's `options.json` (JSON CRI
/// options) or from the `CreateTask` protobuf Any
/// (`runtimeoptions.v1.Options.config_path` is field **2**).
fn config_path_from_create(req: &api::CreateTaskRequest) -> Option<String> {
    let bundle_path = Path::new(&req.bundle).join("options.json");
    if let Ok(text) = std::fs::read_to_string(&bundle_path) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
            for key in ["ConfigPath", "config_path", "configPath"] {
                if let Some(s) = v.get(key).and_then(serde_json::Value::as_str) {
                    if !s.is_empty() {
                        return Some(s.to_string());
                    }
                }
            }
        }
    }
    config_path_from_options_any(&req.options)
}

fn config_path_from_options_any(
    options: &MessageField<containerd_shim::protos::protobuf::well_known_types::any::Any>,
) -> Option<String> {
    let any = options.as_ref()?;
    if any.value.is_empty() {
        return None;
    }
    config_path_from_options_bytes(&any.value)
}

fn config_path_from_options_bytes(value: &[u8]) -> Option<String> {
    // runtimeoptions.v1.Options { type_url = 1, config_path = 2, config_body = 3 }.
    // Field 9 was a wrong guess (CHALLENGES #230).
    if let Some(s) = protobuf_len_delimited_string(value, 2) {
        if !s.is_empty() {
            return Some(s);
        }
    }
    protobuf_all_strings(value)
        .into_iter()
        .find(|s| s.ends_with("shim-k7-fc.toml") || s.ends_with("shim-k7.toml"))
}

/// Protobuf wire-format: length-delimited string at `field`.
fn protobuf_len_delimited_string(buf: &[u8], field: u32) -> Option<String> {
    let mut i = 0;
    while i < buf.len() {
        let (key, n) = decode_varint(&buf[i..])?;
        i += n;
        let fn_ = (key >> 3) as u32;
        let wt = key & 7;
        match wt {
            0 => {
                let (_, n) = decode_varint(&buf[i..])?;
                i += n;
            }
            1 => i = i.checked_add(8)?,
            2 => {
                let (len, n) = decode_varint(&buf[i..])?;
                i += n;
                let end = i.checked_add(len as usize)?;
                if end > buf.len() {
                    return None;
                }
                if fn_ == field {
                    return String::from_utf8(buf[i..end].to_vec()).ok();
                }
                i = end;
            }
            5 => i = i.checked_add(4)?,
            _ => return None,
        }
    }
    None
}

fn protobuf_all_strings(buf: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < buf.len() {
        let Some((key, n)) = decode_varint(&buf[i..]) else {
            break;
        };
        i += n;
        let wt = key & 7;
        match wt {
            0 => {
                let Some((_, n)) = decode_varint(&buf[i..]) else {
                    break;
                };
                i += n;
            }
            1 => {
                let Some(n) = i.checked_add(8) else {
                    break;
                };
                i = n;
            }
            2 => {
                let Some((len, n)) = decode_varint(&buf[i..]) else {
                    break;
                };
                i += n;
                let Some(end) = i.checked_add(len as usize) else {
                    break;
                };
                if end > buf.len() {
                    break;
                }
                if let Ok(s) = String::from_utf8(buf[i..end].to_vec()) {
                    out.push(s);
                }
                i = end;
            }
            5 => {
                let Some(n) = i.checked_add(4) else {
                    break;
                };
                i = n;
            }
            _ => break,
        }
    }
    out
}

fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let mut result = 0u64;
    let mut shift = 0;
    for (i, &b) in buf.iter().enumerate() {
        if i >= 10 {
            return None;
        }
        result |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some((result, i + 1));
        }
        shift += 7;
    }
    None
}

fn backend_from_shim_toml(path: &str) -> Result<k7d_proto::Backend, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("read ConfigPath {path}: {e}"))?;
    let mut found = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!("ConfigPath {path}: not key = value: {line:?}"));
        };
        if k.trim() != "backend" {
            continue;
        }
        let val = v.trim().trim_matches('"').trim_matches('\'');
        found = Some(match val {
            "firecracker" => k7d_proto::Backend::Firecracker,
            "native" => k7d_proto::Backend::Native,
            other => {
                return Err(format!(
                    "ConfigPath {path}: backend={other:?} is not \"native\" or \"firecracker\""
                ));
            }
        });
    }
    found.ok_or_else(|| format!("ConfigPath {path}: missing backend"))
}

fn config_backend_from_create(
    req: &api::CreateTaskRequest,
) -> Result<Option<k7d_proto::Backend>, String> {
    match config_path_from_create(req) {
        Some(path) => Ok(Some(backend_from_shim_toml(&path)?)),
        None => Ok(None),
    }
}

/// Parse a k8s-style storage quantity into bytes: a decimal integer
/// with an optional binary (`Ki`/`Mi`/`Gi`/`Ti`) or decimal
/// (`k`/`M`/`G`/`T`) suffix. Bare digits are bytes.
fn parse_size_quantity(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (digits, suffix) = s.split_at(split);
    if digits.is_empty() {
        return Err(format!("{raw:?} must start with a decimal digit"));
    }
    let value: u64 = digits
        .parse()
        .map_err(|e| format!("{raw:?}: {e} (value too large for a byte count)"))?;
    let unit: u64 = match suffix {
        "" | "B" => 1,
        "Ki" => 1024,
        "Mi" => 1024 * 1024,
        "Gi" => 1024 * 1024 * 1024,
        "Ti" => 1024 * 1024 * 1024 * 1024,
        "k" | "K" => 1000,
        "M" => 1_000_000,
        "G" => 1_000_000_000,
        "T" => 1_000_000_000_000,
        other => {
            return Err(format!(
                "unknown size suffix {other:?} in {raw:?} — use bytes, Ki/Mi/Gi/Ti or k/M/G/T"
            ))
        }
    };
    value
        .checked_mul(unit)
        .ok_or_else(|| format!("{raw:?} overflows a 64-bit byte count"))
}

/// Capacity of the sandbox's writable scratch disk, from the
/// `k7d.katakate.org/scratch-size` annotation, defaulting to
/// [`k7d::disks::DEFAULT_SCRATCH_SIZE`].
///
/// Note what this function does NOT read: `ann.sandbox_memory_bytes`.
/// Deriving scratch capacity from the pod's memory limit is the exact
/// coupling removes.
fn scratch_size_from_annotations(ann: &ShimAnnotations) -> Result<u64, String> {
    let Some(raw) = ann.scratch_size.as_deref() else {
        return Ok(k7d::disks::DEFAULT_SCRATCH_SIZE);
    };
    let bytes = parse_size_quantity(raw).map_err(|e| format!("invalid {ANN_SCRATCH_SIZE}: {e}"))?;
    if bytes < k7d::disks::MIN_SCRATCH_SIZE {
        return Err(format!(
            "{ANN_SCRATCH_SIZE}={raw:?} is {bytes} bytes, below the \
             {}-byte minimum for a usable ext4 scratch filesystem",
            k7d::disks::MIN_SCRATCH_SIZE
        ));
    }
    Ok(bytes)
}

/// Docker graph disk from `k7d.katakate.org/docker` /
/// `docker-disk`. Absent docker → `None`. `"true"` → `Some` with
/// default 20Gi. Any other docker value, or `docker-disk` without
/// docker, fails loud.
fn docker_from_annotations(
    ann: &ShimAnnotations,
) -> Result<Option<k7d_proto::control::DockerConfig>, String> {
    match ann.docker.as_deref() {
        None => {
            if ann.docker_disk.is_some() {
                return Err(format!("{ANN_DOCKER_DISK} requires {ANN_DOCKER}=true"));
            }
            Ok(None)
        }
        Some("true") => {
            let graph_size_bytes = match ann.docker_disk.as_deref() {
                Some(raw) => parse_size_quantity(raw)
                    .map_err(|e| format!("invalid {ANN_DOCKER_DISK}: {e}"))?,
                None => k7d::disks::DEFAULT_DOCKER_DISK_SIZE,
            };
            if graph_size_bytes < k7d::disks::MIN_SCRATCH_SIZE {
                return Err(format!(
                    "{ANN_DOCKER_DISK} is {graph_size_bytes} bytes, below the \
                     {}-byte minimum for a usable ext4 graph filesystem",
                    k7d::disks::MIN_SCRATCH_SIZE
                ));
            }
            Ok(Some(k7d_proto::control::DockerConfig { graph_size_bytes }))
        }
        Some(other) => Err(format!(
            "{ANN_DOCKER}={other:?} must be \"true\" (got anything else is a loud failure)"
        )),
    }
}

/// Containers that get their own writable image, from the
/// `k7d.katakate.org/container-scratch-size` annotation.
///
/// Every failure is loud: a pod that asked for a per-container limit
/// and silently did not get one would go on sharing the sandbox
/// scratch, which is precisely the behaviour the annotation exists to
/// change.
fn container_scratch_from_annotations(
    ann: &ShimAnnotations,
) -> Result<Vec<k7d_proto::control::ContainerScratchConfig>, String> {
    let Some(raw) = ann.container_scratch_size.as_deref() else {
        return Ok(Vec::new());
    };
    let mut out: Vec<k7d_proto::control::ContainerScratchConfig> = Vec::new();
    for entry in raw.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let (name, size) = entry.split_once('=').ok_or_else(|| {
            format!(
                "invalid {ANN_CONTAINER_SCRATCH_SIZE} entry {entry:?} — expected \
                 <container-name>=<size>, e.g. builder=2Gi"
            )
        })?;
        let name = name.trim();
        k7d::disks::ScratchDisk::validate_key(name)
            .map_err(|e| format!("invalid {ANN_CONTAINER_SCRATCH_SIZE} container name: {e}"))?;
        if out.iter().any(|c| c.name == name) {
            return Err(format!(
                "{ANN_CONTAINER_SCRATCH_SIZE} names container {name:?} twice"
            ));
        }
        let size_bytes = parse_size_quantity(size.trim())
            .map_err(|e| format!("invalid {ANN_CONTAINER_SCRATCH_SIZE} size for {name:?}: {e}"))?;
        if size_bytes < k7d::disks::MIN_SCRATCH_SIZE {
            return Err(format!(
                "{ANN_CONTAINER_SCRATCH_SIZE} gives {name:?} {size_bytes} bytes, below the \
                 {}-byte minimum for a usable ext4 filesystem",
                k7d::disks::MIN_SCRATCH_SIZE
            ));
        }
        out.push(k7d_proto::control::ContainerScratchConfig {
            name: name.to_string(),
            size_bytes,
        });
    }
    if out.is_empty() {
        return Err(format!(
            "{ANN_CONTAINER_SCRATCH_SIZE}={raw:?} names no containers"
        ));
    }
    Ok(out)
}

/// Named persistent data disks, from the `k7d.katakate.org/data-disks`
/// annotation.
///
/// Loud on every malformed entry: a pod that asked for a persistent disk
/// and silently did not get one would write its replicas to the
/// ephemeral scratch and lose them with the VM, which is the failure the
/// annotation exists to prevent.
fn data_disks_from_annotations(
    ann: &ShimAnnotations,
) -> Result<Vec<k7d_proto::control::DataDiskConfig>, String> {
    let Some(raw) = ann.data_disks.as_deref() else {
        return Ok(Vec::new());
    };
    let mut out: Vec<k7d_proto::control::DataDiskConfig> = Vec::new();
    for entry in raw.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let parts: Vec<&str> = entry.split(':').map(str::trim).collect();
        if parts.len() != 3 {
            return Err(format!(
                "invalid {ANN_DATA_DISKS} entry {entry:?} — expected \
                 <id>:<size>:<guest-mount>, e.g. longhorn:8Gi:/var/lib/longhorn"
            ));
        }
        let (id, size, guest_mount) = (parts[0], parts[1], parts[2]);
        k7d::disks::DataDisk::validate_id(id)
            .map_err(|e| format!("invalid {ANN_DATA_DISKS} id: {e}"))?;
        if out.iter().any(|d| d.id == id) {
            return Err(format!("{ANN_DATA_DISKS} names disk {id:?} twice"));
        }
        if !guest_mount.starts_with('/') {
            return Err(format!(
                "{ANN_DATA_DISKS} mount {guest_mount:?} for {id:?} must be an absolute path"
            ));
        }
        if out.iter().any(|d| d.guest_mount == guest_mount) {
            return Err(format!(
                "{ANN_DATA_DISKS} mounts two disks at {guest_mount:?}"
            ));
        }
        let size_bytes = parse_size_quantity(size)
            .map_err(|e| format!("invalid {ANN_DATA_DISKS} size for {id:?}: {e}"))?;
        if size_bytes < k7d::disks::MIN_DATA_DISK_SIZE {
            return Err(format!(
                "{ANN_DATA_DISKS} gives {id:?} {size_bytes} bytes, below the \
                 {}-byte minimum for a usable ext4 filesystem",
                k7d::disks::MIN_DATA_DISK_SIZE
            ));
        }
        out.push(k7d_proto::control::DataDiskConfig {
            id: id.to_string(),
            size_bytes,
            guest_mount: guest_mount.to_string(),
        });
    }
    if out.is_empty() {
        return Err(format!("{ANN_DATA_DISKS}={raw:?} names no disks"));
    }
    Ok(out)
}

// Pod resources → VM sizing.

/// Fixed VM overhead added on top of the pod's memory limit: guest
/// kernel text/data, page tables, and agent runtime that exist inside
/// the VM but that a container on runc would not pay for.
const VM_MEMORY_OVERHEAD_MB: u64 = 64;
/// Smallest guest that reliably boots the kernel + agent.
const VM_MEMORY_FLOOR_MB: u64 = 128;
/// `BestEffort` default (today's fixed sizing, unchanged).
const DEFAULT_VM_MEMORY_MB: u64 = 256;

/// VM sizing derived from the sandbox resource annotations.
#[derive(Debug, PartialEq, Eq)]
struct VmSizing {
    memory_mb: u64,
    vcpus: u32,
    cpu_quota: Option<u64>,
    cpu_period: Option<u64>,
}

/// Translate pod-level resources into VM sizing:
/// `memory_mb = limit/1Mi + 64 MB overhead` (floor 128 MB),
/// `vcpus = ceil(quota/period)` (floor 1), and the raw quota/period
/// passed through for the daemon's host-side CFS cap. Unset
/// annotations (`BestEffort`) keep today's defaults: 256 MB, 1 vCPU,
/// uncapped.
fn vm_sizing_from_annotations(ann: &ShimAnnotations) -> VmSizing {
    let memory_mb = match ann.sandbox_memory_bytes {
        Some(bytes) if bytes > 0 => {
            (bytes / (1024 * 1024) + VM_MEMORY_OVERHEAD_MB).max(VM_MEMORY_FLOOR_MB)
        }
        _ => DEFAULT_VM_MEMORY_MB,
    };
    match (ann.sandbox_cpu_quota, ann.sandbox_cpu_period) {
        (Some(quota), Some(period)) if quota > 0 && period > 0 => {
            let quota = quota as u64;
            let vcpus = u32::try_from(quota.div_ceil(period))
                .unwrap_or(u32::MAX)
                .max(1);
            VmSizing {
                memory_mb,
                vcpus,
                cpu_quota: Some(quota),
                cpu_period: Some(period),
            }
        }
        _ => VmSizing {
            memory_mb,
            vcpus: 1,
            cpu_quota: None,
            cpu_period: None,
        },
    }
}

/// Ask the k7d daemon to stop `vm_id`.
///
/// Best-effort by design: this runs on the Delete/Shutdown path where
/// failing loudly would wedge containerd's pod teardown. A daemon that
/// is unreachable (crashed, restarting) took the VM down with it, and
/// "no such VM" simply means an earlier call already stopped it. Both
/// are logged so operators can see them.
fn stop_daemon_vm(vm_id: &str) {
    let result = k7d_proto::control::Client::connect_env()
        .map_err(|e| format!("connect: {e}"))
        .and_then(|mut c| {
            c.call(&k7d_proto::control::Request::StopVm {
                vm_id: vm_id.to_string(),
            })
        });
    match result {
        Ok(k7d_proto::control::Response::Ok) => {
            debug_log_cni(&format!("stop_daemon_vm: {vm_id} stopped"));
        }
        Ok(other) => {
            debug_log_cni(&format!("stop_daemon_vm: {vm_id}: {other:?}"));
            log::warn!("k7d stop_vm({vm_id}): {other:?}");
        }
        Err(e) => {
            debug_log_cni(&format!("stop_daemon_vm: {vm_id}: {e}"));
            log::warn!("k7d stop_vm({vm_id}): {e}");
        }
    }
}

/// Ask the k7d daemon whether `sandbox_id` maps to a live VM; returns
/// its `vm_id`. Best-effort (used on cleanup paths where a missing
/// daemon simply means the VM died with it) — failures are logged.
fn lookup_daemon_sandbox(sandbox_id: &str) -> Option<String> {
    let result = k7d_proto::control::Client::connect_env()
        .map_err(|e| format!("connect: {e}"))
        .and_then(|mut c| {
            c.call(&k7d_proto::control::Request::LookupSandbox {
                sandbox_id: sandbox_id.to_string(),
            })
        });
    match result {
        Ok(k7d_proto::control::Response::SandboxFound { vm_id, .. }) => Some(vm_id),
        Ok(_) => None,
        Err(e) => {
            debug_log_cni(&format!("lookup_daemon_sandbox({sandbox_id}): {e}"));
            None
        }
    }
}

/// Resolve the live daemon VMs whose sandboxes sit on
/// `cluster_id`, sorted by `vm_index`. Returns `(vm_id, guest_cid)`
/// pairs — the CIDs feed the post-adopt invariant check in
/// [`run_tree_annotation_ops`]. Fails loud when the cluster has no
/// live members (nothing to adopt) or on any daemon transport error.
fn discover_cluster_vms(
    daemon: &mut k7d_proto::control::Client,
    cluster_id: &str,
) -> Result<Vec<(String, u64)>, String> {
    let k7d_proto::control::Response::VmList { vms } =
        daemon.call(&k7d_proto::control::Request::ListVms)?
    else {
        return Err("unexpected list_vms response".to_string());
    };
    let mut found: Vec<(u32, String, u64)> = Vec::new();
    for vm in vms {
        let Some(sandbox_id) = vm.sandbox_id else {
            continue;
        };
        match daemon.call(&k7d_proto::control::Request::LookupSandbox { sandbox_id })? {
            k7d_proto::control::Response::SandboxFound {
                vm_id,
                guest_cid,
                vm_index: Some(idx),
                cluster_id: Some(ref cid),
                ..
            } if cid == cluster_id => found.push((idx, vm_id, guest_cid)),
            _ => {}
        }
    }
    if found.is_empty() {
        return Err(format!(
            "tree-adopt-cluster: no live sandbox VMs on cluster-id {cluster_id}"
        ));
    }
    found.sort_by_key(|(idx, _, _)| *idx);
    Ok(found.into_iter().map(|(_, id, cid)| (id, cid)).collect())
}

/// Annotation-driven cluster-tree adopt + fork (the
/// operator-facing drive path over the tree primitives). Runs during
/// sandbox `Create` of the trigger pod, before its own VM is created —
/// a failed adopt/fork therefore fails Create with nothing to unwind.
///
/// The annotation contract is validated fail-loud (see the
/// `ANN_TREE_ADOPT_CLUSTER` block comment); no combination is silently
/// ignored. After the adopt, the response's `guest_cids` are compared
/// against the pre-adopt CIDs: the member pods' own shims cache their
/// CID at Create and have no refresh channel (the daemon drops the
/// sandbox records at adopt), so a changed CID would break every later
/// exec against those pods. `prepare_fork_source_in` preserves the
/// CID on both routes — virtiofs-backed sources stay running in
/// place, share-less sources are restored **onto the same CID**
/// (CHALLENGES.md #39) — so a mismatch here is a
/// broken daemon invariant and fails the Create loudly instead of
/// leaving half the cluster unreachable.
fn run_tree_annotation_ops(ann: &ShimAnnotations) -> Result<(), String> {
    let has_fork = ann.tree_fork_from.is_some() || ann.tree_fork_label.is_some();
    if ann.tree_adopt_cluster.is_none() && !has_fork {
        if ann.tree_budget.is_some() {
            return Err(format!(
                "{ANN_TREE_BUDGET} requires {ANN_TREE_ADOPT_CLUSTER}"
            ));
        }
        return Ok(());
    }
    let Some(ref tree_id) = ann.tree_id else {
        return Err(format!(
            "{ANN_TREE_ADOPT_CLUSTER} / {ANN_TREE_FORK_FROM} require {ANN_TREE_ID}"
        ));
    };
    let fork = match (&ann.tree_fork_from, &ann.tree_fork_label) {
        (Some(from), Some(label)) => Some((from.clone(), label.clone())),
        (None, None) => None,
        _ => {
            return Err(format!(
                "{ANN_TREE_FORK_FROM} and {ANN_TREE_FORK_LABEL} must be set together"
            ));
        }
    };
    if ann.tree_budget.is_some() && ann.tree_adopt_cluster.is_none() {
        return Err(format!(
            "{ANN_TREE_BUDGET} requires {ANN_TREE_ADOPT_CLUSTER}"
        ));
    }
    if ann.tree_adopt_cluster.is_some() && ann.tree_adopt_cluster == ann.cluster_id {
        return Err(format!(
            "the trigger pod cannot be a member of the cluster it adopts \
             ({ANN_CLUSTER_ID} == {ANN_TREE_ADOPT_CLUSTER})"
        ));
    }

    let mut daemon = k7d_proto::control::Client::connect_env().map_err(|e| {
        format!(
            "connect to k7d daemon at {}: {e}",
            k7d_proto::control::socket_path_from_env()
        )
    })?;

    if let Some(ref cluster_id) = ann.tree_adopt_cluster {
        let budget = match ann.tree_budget {
            Some(ref raw) => Some(
                serde_json::from_str::<k7d_proto::TreeBudget>(raw)
                    .map_err(|e| format!("parse {ANN_TREE_BUDGET} {raw:?}: {e}"))?,
            ),
            None => None,
        };
        annotation_adopt_cluster(&mut daemon, cluster_id, tree_id, budget)?;
    }

    if let Some((source_id, label)) = fork {
        annotation_fork_tree(&mut daemon, tree_id, source_id, label)?;
    }
    Ok(())
}

/// [`run_tree_annotation_ops`] adopt step: discover the cluster's live
/// VMs, `TreeAdoptCluster` them, and verify no member vsock CID
/// changed (see the caller's doc comment for why a change is fatal).
fn annotation_adopt_cluster(
    daemon: &mut k7d_proto::control::Client,
    cluster_id: &str,
    tree_id: &str,
    budget: Option<k7d_proto::TreeBudget>,
) -> Result<(), String> {
    let members = discover_cluster_vms(daemon, cluster_id)?;
    let vm_ids: Vec<String> = members.iter().map(|(id, _)| id.clone()).collect();
    let pre_adopt_cids: Vec<u64> = members.iter().map(|(_, cid)| *cid).collect();
    debug_log_cni(&format!(
        "tree annotations: adopting cluster {cluster_id} (vm_ids={vm_ids:?}) \
         into tree {tree_id}"
    ));
    match daemon.call(&k7d_proto::control::Request::TreeAdoptCluster {
        ksm: false,
        vm_ids,
        budget,
        tree_id: Some(tree_id.to_string()),
        egress: None,
        dilation_policy: None,
        dilation_config: None,
    })? {
        k7d_proto::control::Response::TreeCreated { ref guest_cids, .. } => {
            if *guest_cids != pre_adopt_cids {
                return Err(format!(
                    "tree_adopt_cluster changed member vsock CIDs \
                     ({pre_adopt_cids:?} -> {guest_cids:?}); the member pods' shims \
                     cache their CID and cannot be refreshed — exec against them \
                     would dial dead CIDs"
                ));
            }
            debug_log_cni(&format!(
                "tree annotations: adopted tree {tree_id} (cids {guest_cids:?} unchanged)"
            ));
            Ok(())
        }
        k7d_proto::control::Response::Error { message } => {
            Err(format!("tree_adopt_cluster: {message}"))
        }
        other => Err(format!("unexpected tree_adopt_cluster response: {other:?}")),
    }
}

/// [`run_tree_annotation_ops`] fork step: `TreeFork` the named tree.
fn annotation_fork_tree(
    daemon: &mut k7d_proto::control::Client,
    tree_id: &str,
    source_id: String,
    label: String,
) -> Result<(), String> {
    debug_log_cni(&format!(
        "tree annotations: forking tree {tree_id} from {source_id} (label {label})"
    ));
    match daemon.call(&k7d_proto::control::Request::TreeFork {
        tree_id: tree_id.to_string(),
        source_id,
        label,
        dilation: None,
        dilation_policy: None,
        dilation_config: None,
    })? {
        k7d_proto::control::Response::TreeForked {
            node_id,
            guest_cids,
            fork_memory_full_copy,
            ..
        } => {
            debug_log_cni(&format!(
                "tree annotations: forked node {node_id} (cids {guest_cids:?}, \
                 full_copy {fork_memory_full_copy:?})"
            ));
            Ok(())
        }
        k7d_proto::control::Response::Error { message } => Err(format!("tree_fork: {message}")),
        other => Err(format!("unexpected tree_fork response: {other:?}")),
    }
}

/// Where a fork pod's VM comes from.
#[derive(Debug, PartialEq, Eq)]
enum ForkSource {
    /// A live sandbox VM: `fork-source-vm` (its CRI sandbox id) on
    /// `fork-source-cluster`.
    Sandbox { sandbox: String, cluster: String },
    /// A named snapshot in this node's store: `k7.katakate.org/resume`.
    Snapshot(String),
}

/// Whether the pod carries a fork-source annotation. The combination
/// is validated by [`fork_source`]; this only routes the Create.
fn has_fork_source(ann: &ShimAnnotations) -> bool {
    ann.fork_source_vm.is_some() || ann.fork_source_cluster.is_some() || ann.resume.is_some()
}

/// The one fork source the annotations name. A half-specified live
/// pair, a snapshot next to a live pair, and a snapshot fork in
/// cluster mode (its VM gets its own bridge) all fail.
fn fork_source(ann: &ShimAnnotations) -> Result<ForkSource, String> {
    match (&ann.resume, &ann.fork_source_vm, &ann.fork_source_cluster) {
        (Some(_), None, None) if ann.cluster_id.is_some() => Err(format!(
            "{ANN_RESUME} forks onto the pod's own bridge; it cannot be \
             combined with {ANN_CLUSTER_ID}"
        )),
        (Some(snap), None, None) => Ok(ForkSource::Snapshot(snap.clone())),
        (Some(_), _, _) => Err(format!(
            "{ANN_RESUME} cannot be combined with {ANN_FORK_SOURCE_VM} / \
             {ANN_FORK_SOURCE_CLUSTER}: a fork has one source"
        )),
        (None, Some(v), Some(c)) => Ok(ForkSource::Sandbox {
            sandbox: v.clone(),
            cluster: c.clone(),
        }),
        (None, _, _) => Err(format!(
            "{ANN_FORK_SOURCE_VM} and {ANN_FORK_SOURCE_CLUSTER} must be set together"
        )),
    }
}

/// Sandbox Create of a fork pod. A live source is resolved through
/// the daemon (`LookupSandbox`) and its annotated cluster checked
/// against the source VM's actual cluster; a snapshot source goes to
/// the daemon by id. Either way the daemon forks it (`ForkVm`) and
/// this sandbox adopts the returned VM — no cold boot, no
/// `pending_vm`. Fail-loud on every half-specified or mismatched
/// input, naming the annotation keys.
fn sandbox_create_fork_adopt(
    state: &mut SandboxState,
    sandbox_id: &str,
    ann: &ShimAnnotations,
    pod_netns: Option<PathBuf>,
    pod_uid: Option<String>,
    pod_namespace: Option<String>,
) -> Result<(), String> {
    let source = fork_source(ann)?;

    let mut daemon = k7d_proto::control::Client::connect_env().map_err(|e| {
        format!(
            "connect to k7d daemon at {}: {e}",
            k7d_proto::control::socket_path_from_env()
        )
    })?;

    let (src_vm_id, snapshot_id, fork_of, from) = match source {
        ForkSource::Snapshot(snap) => (
            None,
            Some(snap.clone()),
            snap.clone(),
            format!("snapshot {snap}"),
        ),
        ForkSource::Sandbox {
            sandbox: src_sandbox,
            cluster: src_cluster,
        } => {
            let (src_vm_id, src_cluster_actual) =
                match daemon.call(&k7d_proto::control::Request::LookupSandbox {
                    sandbox_id: src_sandbox.clone(),
                })? {
                    k7d_proto::control::Response::SandboxFound {
                        vm_id, cluster_id, ..
                    } => (vm_id, cluster_id),
                    k7d_proto::control::Response::Error { message } => {
                        return Err(format!("{ANN_FORK_SOURCE_VM}={src_sandbox:?}: {message}"));
                    }
                    other => return Err(format!("unexpected lookup_sandbox response: {other:?}")),
                };
            if let Some(ref actual) = src_cluster_actual {
                if *actual != src_cluster {
                    return Err(format!(
                        "{ANN_FORK_SOURCE_CLUSTER}={src_cluster:?} does not match the source \
                         VM's cluster {actual:?}"
                    ));
                }
            }
            let from = format!("source sandbox {src_sandbox} (vm {src_vm_id})");
            (Some(src_vm_id), None, src_sandbox, from)
        }
    };

    let (fork_vm_id, endpoint) = match daemon.call(&k7d_proto::control::Request::ForkVm {
        vm_id: src_vm_id,
        snapshot_id,
        sandbox_id: Some(sandbox_id.to_string()),
        pod_uid,
        pod_namespace,
        // Cluster-mode pods stay on the shared host bridge, exactly as
        // at cold create.
        pod_netns: if ann.cluster_id.is_some() {
            None
        } else {
            pod_netns.map(|p| p.to_string_lossy().into_owned())
        },
        dilation: None,
    })? {
        k7d_proto::control::Response::VmForked {
            vm_id,
            guest_cid,
            agent_endpoint,
            ..
        } => {
            let endpoint = agent_endpoint.ok_or_else(|| {
                format!("k7d fork_vm of {from} returned no agent_endpoint for {vm_id}")
            })?;
            log::info!(
                "sandbox {sandbox_id}: adopted warm fork {vm_id} (cid {guest_cid}, \
                 agent={endpoint:?}) of {from}"
            );
            debug_log_cni(&format!(
                "Create: sandbox={sandbox_id} fork-adopted vm={vm_id} cid={guest_cid} \
                 agent={endpoint:?} from {from}"
            ));
            (vm_id, endpoint)
        }
        k7d_proto::control::Response::Error { message } => {
            return Err(format!("fork_vm of {from}: {message}"));
        }
        other => return Err(format!("unexpected fork_vm response: {other:?}")),
    };

    let state_dir = std::env::temp_dir().join(format!("k7d-shim-{sandbox_id}"));
    let _ = std::fs::create_dir_all(&state_dir);

    state.vm_id = Some(fork_vm_id);
    state.agent_endpoint = Some(endpoint);
    state.sandbox_id = Some(sandbox_id.to_string());
    state.state_dir = Some(state_dir);
    state.fork_of = Some(fork_of);
    state.pending_vm = None;
    // The daemon attached the fork's own bridge + TAP (inherited guest
    // identity) into this pod's CNI netns; the guest's eth0 config
    // came with its memory, so there is no `configure_guest_network`.
    state.cluster_id = None;
    state.cluster_mode = false;
    state.vm_index = None;
    Ok(())
}

/// Workload Create in a fork pod — adopt the container the
/// forked guest inherited from the source instead of pushing a fresh
/// bundle. Exactly one unclaimed guest container must exist: fork
/// adoption is defined for single-workload pods only (multi-container
/// pods have no reliable containerd-id → guest-name correspondence).
fn adopt_forked_workload(state: &mut SandboxState, container_id: &str) -> Result<(), String> {
    if state.agent.is_none() {
        state.connect_agent()?;
    }
    let claimed: Vec<String> = state.guest_names.values().cloned().collect();
    let agent = state.agent_mut()?;
    let listed = agent
        .container_list()
        .map_err(|e| format!("container_list in forked guest: {e}"))?;
    let available: Vec<String> = listed
        .containers
        .into_iter()
        .filter(|n| !claimed.contains(n))
        .collect();
    match available.as_slice() {
        [one] => {
            log::info!("fork workload {container_id}: adopting guest container {one}");
            state
                .guest_names
                .insert(container_id.to_string(), one.clone());
            Ok(())
        }
        [] => Err("forked guest reports no unclaimed running container to adopt".to_string()),
        many => Err(format!(
            "forked guest has {} unclaimed containers ({many:?}); fork of \
             multi-container pods is not supported",
            many.len()
        )),
    }
}

/// Unmount container rootfs overlays a dead shim left under its state
/// dir and remove the dir. Best-effort — this runs on containerd's
/// cleanup-after-dead-shim path where wedging teardown is worse than
/// leaking a mount.
fn cleanup_state_dir(sandbox_id: &str) {
    let dir = std::env::temp_dir().join(format!("k7d-shim-{sandbox_id}"));
    if !dir.exists() {
        return;
    }
    if let Ok(entries) = std::fs::read_dir(dir.join("containers")) {
        for entry in entries.flatten() {
            let rootfs = entry.path().join("rootfs");
            if rootfs.exists() {
                let _ = std::process::Command::new("umount")
                    .arg("-l")
                    .arg(&rootfs)
                    .status();
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Rebuild a freshly spawned shim's
/// `SandboxState` from the k7d daemon (the source of truth for VM
/// identity) and dial the guest agent. Fails loudly — the caller
/// surfaces the error so kubelet recreates the pod instead of
/// operating on a silently empty shim.
///
/// The container table is intentionally NOT rebuilt here: containerd
/// re-issues Create/Start for workload containers as it drives the
/// recovered sandbox.
fn reattach_sandbox_state(
    state: &Arc<Mutex<SandboxState>>,
    sandbox_id: &str,
) -> Result<(), String> {
    let mut daemon = k7d_proto::control::Client::connect_env().map_err(|e| {
        format!(
            "connect to k7d daemon at {}: {e}",
            k7d_proto::control::socket_path_from_env()
        )
    })?;
    let resp = daemon.call(&k7d_proto::control::Request::ReattachSandbox {
        sandbox_id: sandbox_id.to_string(),
    })?;
    match resp {
        k7d_proto::control::Response::SandboxFound {
            vm_id,
            vm_index,
            cluster_id,
            pod_netns_attached,
            agent_endpoint,
            ..
        } => {
            // A daemon that answered without an endpoint predates the
            // Firecracker backend; its VMs are native, and `guest_cid`
            // is the endpoint. Anything else must not be guessed at.
            let endpoint = agent_endpoint.ok_or_else(|| {
                format!("reattach: sandbox {sandbox_id} came back with no agent endpoint")
            })?;
            debug_log_cni(&format!(
                "reattach: sandbox {sandbox_id} -> vm {vm_id} ({endpoint:?})"
            ));
            {
                let mut st = state.lock().unwrap();
                st.vm_id = Some(vm_id);
                st.agent_endpoint = Some(endpoint);
                st.sandbox_id = Some(sandbox_id.to_string());
                st.cluster_id = cluster_id;
                st.vm_index = vm_index;
                // The guest's eth0/route/ARP were configured by the
                // original Start; pod_netns only gates that one-time
                // setup, so it stays None here (`pod_netns_attached`
                // is bookkeeping only for a reattached shim).
                let _ = pod_netns_attached;
                let state_dir = std::env::temp_dir().join(format!("k7d-shim-{sandbox_id}"));
                // Reload the persisted block-path
                // snapshot (mount rewrites, attached rootfs erofs
                // devices, pushed etc-files) so workload Creates
                // replayed at this fresh shim still resolve.
                st.load_block_state(&state_dir)?;
                st.state_dir = Some(state_dir);
                st.connect_agent()?;
            }
            Ok(())
        }
        k7d_proto::control::Response::Error { message } => Err(message),
        other => Err(format!("unexpected reattach_sandbox response: {other:?}")),
    }
}

#[allow(clippy::cast_possible_wrap)]
fn now_timestamp() -> MessageField<Timestamp> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    MessageField::some(Timestamp {
        seconds: now.as_secs() as i64,
        nanos: now.subsec_nanos() as i32,
        ..Default::default()
    })
}

#[async_trait]
impl shim::asynchronous::Shim for K7Service {
    type T = Self;

    async fn new(_runtime_id: &str, args: &shim::Flags, _config: &mut shim::Config) -> Self {
        // Runs before the crate dials `TTRPC_ADDRESS`, so the sink is
        // listening by then. A bind failure leaves that dial to fail
        // loudly on its own.
        if !args.socket.is_empty() && args.action != "start" && args.action != "delete" {
            if let Ok(path) = std::env::var(EVENT_SINK_ENV) {
                if let Err(e) = serve_event_sink(&path) {
                    debug_log_cni(&format!("event sink {path}: {e}"));
                }
            }
        }
        Self {
            state: Arc::new(Mutex::new(SandboxState::new())),
            bridges: Arc::new(Mutex::new(HashMap::new())),
            pty_sessions: crate::exec::new_sessions(),
            publisher: None,
            namespace: args.namespace.clone(),
            id: args.id.clone(),
            usage: crate::usage::UsageTracker::default(),
            exit: Arc::new(tokio::sync::Notify::new()),
        }
    }

    async fn start_shim(&mut self, opts: shim::StartOpts) -> shim::Result<String> {
        // containerd 2.x writes its own (non-Any-wrapped) bootstrap protobuf
        // to the start command's stdin. The containerd-shim crate's spawn()
        // helper later re-reads stdin and tries to parse it as Any<runc
        // Options> for shim-cgroup placement, failing loudly with
        // Protobuf(WireError(IncorrectTag)). Drain stdin first so that parse
        // sees EOF and is skipped (we don't use shim_cgroup placement).
        {
            use std::io::Read as _;
            let mut sink = Vec::new();
            let _ = std::io::stdin().read_to_end(&mut sink);
        }
        // Group per POD, like the upstream runc shim: the socket address
        // is derived from (namespace, grouping), so the grouping key is
        // the sandbox id — its own id for a sandbox bundle, the
        // `io.kubernetes.cri.sandbox-id` annotation for workload
        // containers (routing them to their pod's existing shim).
        //
        // The empty grouping this used before collapsed EVERY k7 pod in
        // the namespace onto one socket: with two pods running
        // concurrently, containerd routed the second pod's sandbox
        // Create at the first pod's shim process, whose singleton
        // `SandboxState` (vm_id / guest_cid / sandbox_id) was silently
        // overwritten — execs then dialed the wrong VM's agent and hung,
        // and sandbox teardowns stopped sibling VMs (earlier tests
        // only ever ran one kubectl pod at a time).
        let grouping = annotations_from_spec(".")
            .sandbox_id
            .unwrap_or_else(|| opts.id.clone());
        // CRI-O's vm runtime hands the shim an empty `TTRPC_ADDRESS`
        // (it never subscribes to shim events), and the server process
        // dials that address before it listens. Point it at a sink the
        // child serves itself.
        let sink = (opts.ttrpc_address.is_empty()).then(|| {
            let address = shim::socket_address(&opts.address, &opts.namespace, &grouping);
            format!("{}.events", address.trim_start_matches("unix://"))
        });
        let vars: Vec<(&str, &str)> = sink
            .as_deref()
            .map(|s| vec![("TTRPC_ADDRESS", s), (EVENT_SINK_ENV, s)])
            .unwrap_or_default();
        let address = shim::asynchronous::spawn(opts, &grouping, vars).await?;
        Ok(address)
    }

    async fn delete_shim(&mut self) -> shim::Result<api::DeleteResponse> {
        // Containerd runs the binary `delete`
        // subcommand to clean up after a shim it can no longer reach
        // (cleanup-after-dead-shim) — the path taken when a shim is
        // SIGKILLed. The dead shim's VM is still running inside the
        // k7d daemon; stop it here so kubelet's recreated sandbox
        // doesn't compete with (and leak) the orphan forever.
        debug_log_cni(&format!("delete_shim: id={}", self.id));
        if !self.id.is_empty() {
            if let Some(vm_id) = lookup_daemon_sandbox(&self.id) {
                debug_log_cni(&format!(
                    "delete_shim: stopping orphaned VM {vm_id} of dead sandbox {}",
                    self.id
                ));
                stop_daemon_vm(&vm_id);
            }
            cleanup_state_dir(&self.id);
        }
        Ok(api::DeleteResponse::new())
    }

    async fn wait(&mut self) {
        self.exit.notified().await;
    }

    async fn create_task_service(&self, publisher: RemotePublisher) -> Self::T {
        // Nothing answers `Forward` on the event sink, so a publisher
        // aimed at it would wedge its queue; CRI-O reads exits via Wait.
        let publisher = std::env::var_os(EVENT_SINK_ENV)
            .is_none()
            .then(|| Arc::new(publisher));
        Self {
            state: Arc::clone(&self.state),
            bridges: Arc::clone(&self.bridges),
            pty_sessions: Arc::clone(&self.pty_sessions),
            publisher,
            namespace: self.namespace.clone(),
            id: self.id.clone(),
            usage: self.usage.clone(),
            exit: Arc::clone(&self.exit),
        }
    }
}

impl K7Service {
    async fn publish_event(&self, topic: &str, event: Box<dyn MessageDyn>) {
        if let Some(ref p) = self.publisher {
            let _ = p
                .publish(Context::default(), topic, &self.namespace, event)
                .await;
        }
    }

    /// Watch a workload container for its NATURAL exit.
    ///
    /// A dedicated thread dials the guest agent over its own fresh
    /// vsock connection (never the shared `state.agent` — a blocked
    /// watcher must not starve Kill/Delete/Exec) and polls
    /// `container_wait_poll` until the init process exits. First
    /// writer wins on `exit_code`: if `Kill` already stamped one, the
    /// watcher backs off entirely (no bridge stop, no event). On an
    /// observed exit it lets the output bridge flush one more poll
    /// cycle, closes the containerd FIFOs, and publishes `TaskExit` so
    /// the kubelet sees Terminated with the real exit code —
    /// `restartPolicy` and init-container sequencing depend on this.
    fn spawn_exit_watcher(
        &self,
        container_id: String,
        guest_name: String,
        endpoint: k7d_proto::AgentEndpoint,
        exit_code: Arc<Mutex<Option<i32>>>,
        pid: u32,
    ) {
        let bridges = Arc::clone(&self.bridges);
        let publisher = self.publisher.clone();
        let namespace = self.namespace.clone();
        let handle = tokio::runtime::Handle::current();
        std::thread::spawn(move || {
            let Some(code) = watch_container_exit(&endpoint, &guest_name, &exit_code) else {
                return;
            };
            {
                let mut ec = exit_code.lock().unwrap();
                if ec.is_some() {
                    return; // Kill won the race — nothing left to report
                }
                *ec = Some(code);
            }
            debug_log_cni(&format!(
                "exit watcher: container {container_id} exited naturally with code {code}"
            ));
            // One more output-bridge poll cycle so the tail of the logs
            // reaches the FIFOs before they close.
            std::thread::sleep(Duration::from_millis(500));
            bridges.lock().unwrap().remove(&container_id);
            if let Some(p) = publisher {
                let mut event = TaskExit::new();
                event.container_id.clone_from(&container_id);
                event.id = container_id;
                event.pid = pid;
                event.exit_status = code as u32;
                event.exited_at = now_timestamp();
                let _ = handle.block_on(p.publish(
                    Context::default(),
                    "/tasks/exit",
                    &namespace,
                    Box::new(event),
                ));
            }
        });
    }
}

/// Poll the guest agent for a workload container's exit.
/// Returns the exit code, or `None` when watching should stop
/// silently: Kill/Delete already stamped an exit code, the container
/// is gone from the agent (stopped/torn down), or the VM's vsock died
/// (sandbox teardown is normal shutdown, not an error). Never panics —
/// the shim must not be taken down by its watchers.
fn watch_container_exit(
    endpoint: &k7d_proto::AgentEndpoint,
    name: &str,
    exit_code: &Mutex<Option<i32>>,
) -> Option<i32> {
    use k7d::api::{AgentClient, AgentError};
    let mut agent: Option<AgentClient> = None;
    let mut connect_failures = 0u32;
    loop {
        if exit_code.lock().unwrap().is_some() {
            return None;
        }
        let Some(ref mut a) = agent else {
            if let Ok(a) = AgentClient::connect_endpoint(endpoint, Duration::from_secs(2)) {
                agent = Some(a);
                connect_failures = 0;
            } else {
                connect_failures += 1;
                if connect_failures >= 10 {
                    return None; // VM gone — normal teardown
                }
                std::thread::sleep(Duration::from_millis(500));
            }
            continue;
        };
        match a.container_wait_poll(name) {
            Ok(Some(code)) => return Some(code),
            Ok(None) => std::thread::sleep(Duration::from_millis(250)),
            Err(AgentError::Remote(e)) => {
                // The agent no longer tracks the container (stop /
                // teardown) or cannot observe its init — logged for
                // diagnosability, then quiet exit.
                debug_log_cni(&format!("exit watcher: {name}: agent said: {e}"));
                return None;
            }
            // Transport hiccup: retry on a fresh connection.
            Err(_) => agent = None,
        }
    }
}

#[async_trait]
impl Task for K7Service {
    async fn state(
        &self,
        _ctx: &TtrpcContext,
        req: api::StateRequest,
    ) -> TtrpcResult<api::StateResponse> {
        let state = self.state.lock().unwrap();
        let mut resp = api::StateResponse::new();
        resp.id.clone_from(&req.id);

        if let Some(c) = state.containers.get(&req.id) {
            if req.exec_id.is_empty() {
                resp.pid = c.init.pid;
                resp.bundle.clone_from(&c.init.bundle);
                let exit_code = c.init.exit_code.lock().unwrap();
                if let Some(code) = *exit_code {
                    resp.status = Status::STOPPED.into();
                    resp.exit_status = code as u32;
                    resp.exited_at = now_timestamp();
                } else if c.init.created {
                    resp.status = Status::CREATED.into();
                } else {
                    resp.status = Status::RUNNING.into();
                }
            } else if let Some(exec) = c.execs.get(&req.exec_id) {
                resp.pid = exec.pid;
                resp.exec_id = req.exec_id;
                let exit_code = exec.exit_code.lock().unwrap();
                if let Some(code) = *exit_code {
                    resp.status = Status::STOPPED.into();
                    resp.exit_status = code as u32;
                    resp.exited_at = now_timestamp();
                } else {
                    resp.status = Status::RUNNING.into();
                }
            } else {
                resp.status = Status::UNKNOWN.into();
            }
        } else {
            resp.status = Status::UNKNOWN.into();
        }

        Ok(resp)
    }

    #[allow(clippy::too_many_lines)]
    async fn create(
        &self,
        _ctx: &TtrpcContext,
        req: api::CreateTaskRequest,
    ) -> TtrpcResult<api::CreateTaskResponse> {
        log::info!("Create: id={} bundle={}", req.id, req.bundle);

        let mut ann = annotations_from_spec(&req.bundle);
        let container_type = ann.container_type.clone();
        let crio = ann.crio;
        if container_type == "sandbox" {
            apply_crio_pod_resources(&mut ann).map_err(containerd_shim::Error::Other)?;
            if crio {
                join_crio_sandbox_scope(&req.bundle, &req.id)
                    .map_err(containerd_shim::Error::Other)?;
            }
        }
        log::info!(
            "container_type={container_type} cluster_id={:?} fork_source={:?} \
             resume={:?} vm_index={:?} tree_id={:?} tree_source_node_id={:?} for {}",
            ann.cluster_id,
            ann.fork_source_cluster,
            ann.resume,
            ann.fork_vm_index,
            ann.tree_id,
            ann.tree_source_node_id,
            req.id
        );

        let pid = {
            let mut state = self.state.lock().unwrap();

            if container_type == "sandbox" && has_fork_source(&ann) {
                // A pod carrying `k7d.katakate.org/
                // fork-source-{cluster,vm}` boots as a WARM FORK of the
                // named live sandbox VM instead of cold-booting, and
                // one carrying `k7.katakate.org/resume` as a fork of
                // that keyframe (k7's resume pod). The
                // daemon does the fork; this sandbox adopts the
                // returned VM (and later, at workload Create, the
                // container already running inside it). Fail-loud:
                // unknown source / half-specified annotations fail
                // Create with an error naming the annotation keys.
                let pod_netns = pod_netns_from_spec(&req.bundle);
                let pod_uid = pod_uid_from_spec(&req.bundle);
                let pod_namespace = pod_namespace_from_spec(&req.bundle);
                sandbox_create_fork_adopt(
                    &mut state,
                    &req.id,
                    &ann,
                    pod_netns,
                    pod_uid,
                    pod_namespace,
                )
                .map_err(|e| {
                    debug_log_cni(&format!("Create: fork adopt for {} failed: {e}", req.id));
                    containerd_shim::Error::Other(format!("k7d fork-source annotations: {e}"))
                })?;
            } else if container_type == "sandbox" {
                // Annotation-driven cluster-tree adopt +
                // fork runs FIRST, before this trigger pod's own VM is
                // created — a failed adopt/fork fails Create with
                // nothing to unwind, and the pod only reaches Running
                // when the fork landed.
                run_tree_annotation_ops(&ann).map_err(|e| {
                    debug_log_cni(&format!("Create: tree annotation ops failed: {e}"));
                    containerd_shim::Error::Other(format!("k7d tree annotations: {e}"))
                })?;

                let state_dir = std::env::temp_dir().join(format!("k7d-shim-{}", req.id));
                let _ = std::fs::create_dir_all(&state_dir);

                // (block path): kubelet volumes ride
                // on virtio-blk / guest tmpfs instead of virtiofs.
                // RO classes (configmap/secret/downwardAPI/projected)
                // pack into one erofs image; emptyDir becomes a
                // guest tmpfs dir (`k7d.mkdir=`). Pod UID comes from
                // the CRI annotation kubelet sets on the sandbox;
                // non-kubelet callers get an empty translation.
                let cache_dir = std::path::Path::new(k7d::erofs::DEFAULT_CACHE_DIR);
                let pod_uid = pod_uid_from_spec(&req.bundle);
                let pod_namespace = pod_namespace_from_spec(&req.bundle);
                let block_volumes = k7d::volumes_blk::BlockVolumes::prepare(
                    pod_uid.as_deref().unwrap_or(""),
                    cache_dir,
                )
                .map_err(|e| {
                    containerd_shim::Error::Other(format!("BlockVolumes::prepare: {e}"))
                })?;
                debug_log_cni(&format!(
                    "Create: pod_uid={pod_uid:?} block_volumes rewrites={} ro_image={:?} \
                     emptydirs={}",
                    block_volumes.rewrites.len(),
                    block_volumes.ro_image,
                    block_volumes.emptydir_guest_dirs.len()
                ));

                // The static runc rides into the guest on a cached
                // "tools" erofs image (RO virtio-blk) mounted at
                // /run/k7d/tools — the block-path replacement for
                // the old /mnt/state/bin/runc virtiofs placement.
                let tools_image = prepare_tools_image(cache_dir).map_err(|e| {
                    containerd_shim::Error::Other(format!("prepare tools erofs image: {e}"))
                })?;

                // Resolve the cluster identity: if this pod opted into a
                // cluster, its VM joins the shared `k7-br-{cluster_id}`
                // bridge (created and refcounted by the k7d daemon).
                // Otherwise fall back to the legacy single-VM behavior
                // where `cluster_id == sandbox_id`.
                let cluster_id = ann.cluster_id.clone().unwrap_or_else(|| req.id.clone());

                // If kubelet handed us a CNI-assigned pod
                // netns, the daemon will move the VM's TAP into it,
                // bridge it to `eth0` (the CNI veth), and install
                // pod_ip ↔ guest_ip NAT. Pods on hostNetwork: true
                // come through with no `network` namespace entry —
                // we refuse them upfront with a clear error.
                let pod_netns = pod_netns_from_spec(&req.bundle);
                debug_log_cni(&format!(
                    "Create: sandbox={} bundle={} pod_netns={:?}",
                    req.id, req.bundle, pod_netns
                ));
                if pod_netns.is_none() && spec_has_host_network(&req.bundle) {
                    debug_log_cni(&format!(
                        "Create: refusing hostNetwork=true sandbox {}",
                        req.id
                    ));
                    return Err(containerd_shim::Error::Other(
                        "hostNetwork=true pods are not supported by runtimeClassName=k7 \
                         (the VM has its own network stack and cannot share the host netns)"
                            .into(),
                    )
                    .into());
                }
                // Preservation: if the pod carries a
                // `k7d.katakate.org/cluster-id` annotation it is opting
                // into the shared-bridge cluster-mode (zero-restart
                // cluster fork), where every pod in the cluster shares
                // one host-side `k7-br-{cluster_id}` and the VMs talk
                // to each other at L2 with stable 10.200.0.X guest IPs.
                // The CNI per-pod-netns plumbing moves the TAP out of
                // that shared bridge into the pod's private netns,
                // which silently breaks L2 sharing — pods in the
                // same "cluster" can no longer reach each other on
                // their guest IPs, and warm-fork loses its network
                // identity invariant. Skip CNI integration entirely
                // for these pods and preserve the legacy
                // host-bridge behaviour. Non-cluster pods (the
                // overwhelmingly common case for runtimeClassName=k7)
                // get the full CNI flow below.
                //
                // NOTE: For this gate to fire on a kubectl-deployed
                // pod, the containerd runtime config for k7 needs
                // `pod_annotations = ["k7d.katakate.org/*"]` so the
                // CRI plugin forwards pod-level annotations into the
                // OCI spec's `annotations` map (where
                // `ShimAnnotations::lookup` reads them). Today the
                // k7 runtime config template (see AGENTS.md) does
                // NOT set `pod_annotations`, so `ann.cluster_id` is
                // always None for kubectl-deployed pods. The gate is
                // here as the correct preventative measure for when
                // that config gets added — without it, the day
                // annotation forwarding lands, every kubectl-
                // deployed cluster-mode pod silently breaks. Direct
                // `Vm`-API-based cluster-mode tests (test_cluster_*)
                // never go through this path, so they're unaffected
                // either way.
                let cluster_mode_pod = ann.cluster_id.is_some();
                if cluster_mode_pod {
                    debug_log_cni(&format!(
                        "Create: cluster-mode pod (cluster-id={:?}); \
                         skipping CNI integration to preserve \
                         shared-bridge L2",
                        ann.cluster_id
                    ));
                }
                let cni_netns = if cluster_mode_pod {
                    None
                } else {
                    pod_netns.clone()
                };

                // The k7d daemon owns the VM —
                // KVM, guest memory, vsock, and the whole network
                // attachment (cluster bridge + TAP + pod-netns NAT).
                //
                // The VM is NOT created here. Its
                // rootfs is an erofs image on virtio-blk, and
                // virtio-blk devices are boot-time declarations (no
                // hotplug) — but the container image is only known at
                // the first workload Create. So sandbox Create only
                // ASSEMBLES the `VmConfig` (zero virtiofs shares;
                // tools + packed-RO-volume erofs devices; emptyDir
                // guest dirs) and parks it in `pending_vm`; the first
                // workload Create appends the rootfs device (plus any
                // k7d disk images / explicit virtiofs fallback
                // shares) and submits `create_vm`.
                // Size the VM from the pod's CPU/memory
                // limits (BestEffort pods keep today's 256 MB / 1
                // vCPU defaults) and pass the CFS quota through so
                // the daemon caps the vCPU threads host-side.
                let sizing = vm_sizing_from_annotations(&ann);
                log::info!(
                    "sandbox {}: VM sizing memory_mb={} vcpus={} cpu_quota={:?} cpu_period={:?} \
                     (sandbox-memory={:?} sandbox-cpu-quota={:?} sandbox-cpu-period={:?})",
                    req.id,
                    sizing.memory_mb,
                    sizing.vcpus,
                    sizing.cpu_quota,
                    sizing.cpu_period,
                    ann.sandbox_memory_bytes,
                    ann.sandbox_cpu_quota,
                    ann.sandbox_cpu_period,
                );
                debug_log_cni(&format!(
                    "Create: sandbox={} sizing memory_mb={} vcpus={} cpu_quota={:?} \
                     cpu_period={:?}",
                    req.id, sizing.memory_mb, sizing.vcpus, sizing.cpu_quota, sizing.cpu_period
                ));

                // Which guest a VM boots is the daemon's answer alone —
                // it is the process whose environment an operator sets
                // (`K7D_KERNEL` / `K7D_INITRD` in k7d.service), and it
                // fails loudly when they are unset. The shim used to
                // resolve the pair itself and send it, which *overrode*
                // that; and since containerd spawns a shim with no
                // environment of its own, the shim's answer came from
                // the workspace path baked into the binary at compile
                // time. On a node that both builds and runs k7d that
                // path exists and holds whatever guest was last built
                // there — rsync deliberately never updates it — so pods
                // booted a kernel nobody deployed. See CHALLENGES #72.
                let mut block_devices = vec![k7d_proto::control::BlockDeviceConfig {
                    host_path: tools_image.to_string_lossy().into_owned(),
                    readonly: true,
                    guest_mount: Some(GUEST_TOOLS_MOUNT.to_string()),
                    fstype: Some("erofs".to_string()),
                }];
                if let Some(ref img) = block_volumes.ro_image {
                    block_devices.push(k7d_proto::control::BlockDeviceConfig {
                        host_path: img.to_string_lossy().into_owned(),
                        readonly: true,
                        guest_mount: Some(k7d::volumes_blk::VM_VOLUMES_RO_MOUNT.to_string()),
                        fstype: Some("erofs".to_string()),
                    });
                }
                // Every container in this pod writes to a
                // host-backed scratch disk, not to guest RAM. Sized
                // from the annotation (default 8 GiB), never from
                // `sizing.memory_mb`. A malformed annotation fails
                // Create loudly — silently falling back to the
                // RAM-sized tmpfs is the bug this replaces.
                let scratch_size_bytes = scratch_size_from_annotations(&ann).map_err(|e| {
                    debug_log_cni(&format!("Create: scratch size for {} failed: {e}", req.id));
                    containerd_shim::Error::Other(e)
                })?;
                // Containers that asked for a writable-space
                // limit of their own. Same fail-loud rule.
                let container_scratch = container_scratch_from_annotations(&ann).map_err(|e| {
                    debug_log_cni(&format!(
                        "Create: container scratch for {} failed: {e}",
                        req.id
                    ));
                    containerd_shim::Error::Other(e)
                })?;
                // Named persistent disks this pod asked for. Same
                // fail-loud rule: a pod that thinks it has a disk that
                // outlives it, and does not, loses data at teardown.
                let data_disks = data_disks_from_annotations(&ann).map_err(|e| {
                    debug_log_cni(&format!("Create: data disks for {} failed: {e}", req.id));
                    containerd_shim::Error::Other(e)
                })?;
                let docker = docker_from_annotations(&ann).map_err(|e| {
                    debug_log_cni(&format!("Create: docker for {} failed: {e}", req.id));
                    containerd_shim::Error::Other(e)
                })?;
                let config_backend = config_backend_from_create(&req).map_err(|e| {
                    debug_log_cni(&format!(
                        "Create: ConfigPath backend for {} failed: {e}",
                        req.id
                    ));
                    containerd_shim::Error::Other(e)
                })?;
                let backend = resolve_backend(&ann, config_backend).map_err(|e| {
                    debug_log_cni(&format!("Create: backend for {} failed: {e}", req.id));
                    containerd_shim::Error::Other(e)
                })?;
                debug_log_cni(&format!(
                    "Create: sandbox={} backend={backend:?} handler={:?} explicit={:?} config={config_backend:?}",
                    req.id,
                    ann.runtime_handler,
                    ann.backend,
                ));
                if docker.is_some() {
                    let payload = prepare_docker_payload_image(cache_dir).map_err(|e| {
                        debug_log_cni(&format!(
                            "Create: docker payload for {} failed: {e}",
                            req.id
                        ));
                        containerd_shim::Error::Other(format!("docker payload: {e}"))
                    })?;
                    block_devices.push(k7d_proto::control::BlockDeviceConfig {
                        host_path: payload.to_string_lossy().into_owned(),
                        readonly: true,
                        guest_mount: Some(GUEST_DOCKER_TOOLS_MOUNT.to_string()),
                        fstype: Some("erofs".to_string()),
                    });
                }
                let mut config = k7d_proto::control::VmConfig {
                    kernel: None,
                    initrd: None,
                    cmdline: None,
                    memory_mb: sizing.memory_mb,
                    vcpus: sizing.vcpus,
                    cpu_quota: sizing.cpu_quota,
                    cpu_period: sizing.cpu_period,
                    vsock: true,
                    virtiofs: Vec::new(),
                    block_devices,
                    guest_dirs: block_volumes.emptydir_guest_dirs.clone(),
                    scratch_size_bytes: Some(scratch_size_bytes),
                    container_scratch,
                    data_disks,
                    docker,
                    sandbox_id: Some(req.id.clone()),
                    pod_uid: pod_uid.clone(),
                    pod_namespace: pod_namespace.clone(),
                    network: Some(k7d_proto::control::NetConfig {
                        cluster_id: cluster_id.clone(),
                        vm_index: ann.fork_vm_index,
                        pod_netns: cni_netns.as_ref().map(|p| p.to_string_lossy().into_owned()),
                    }),
                    // Dilation is a bench mechanism, not
                    // something a pod asks for.
                    dilation: None,
                    backend,
                    // A tree option; a pod sandbox is not a tree root.
                    fc_shared_load_mem: false,
                    // Pods boot the mmio guest; the PCI bus is for
                    // kernels without CONFIG_VIRTIO_MMIO (spec: RHCOS).
                    transport: k7d_proto::control::Transport::Mmio,
                };
                // Declare the spare image-slot devices
                // while the VmConfig is still parked — they must be in
                // the boot-time declaration for a post-boot distinct
                // image to have somewhere to attach.
                let image_slots =
                    declare_image_slots(&mut config, &ann, &state_dir).map_err(|e| {
                        debug_log_cni(&format!("Create: image slots for {} failed: {e}", req.id));
                        containerd_shim::Error::Other(format!("image slots for {}: {e}", req.id))
                    })?;

                debug_log_cni(&format!(
                    "Create: sandbox={} VM deferred to first workload Create \
                     (block_devices={}, image_slots={}, guest_dirs={}, scratch={} MiB, \
                     zero virtiofs)",
                    req.id,
                    config.block_devices.len(),
                    image_slots.len(),
                    config.guest_dirs.len(),
                    scratch_size_bytes / (1024 * 1024)
                ));

                state.image_slots = image_slots;
                state.container_scratch = config
                    .container_scratch
                    .iter()
                    .map(|cs| (cs.name.clone(), cs.size_bytes))
                    .collect();
                state.pending_vm = Some(config);
                state.rewrites = block_volumes.rewrites;
                // Only record the pod netns when the daemon actually
                // attaches the TAP into it (first workload Create).
                state.pod_netns = None;
                state.state_dir = Some(state_dir);
                state.sandbox_id = Some(req.id.clone());
                state.cluster_id = Some(cluster_id);
                state.cluster_mode = cluster_mode_pod;
                state.docker = state
                    .pending_vm
                    .as_ref()
                    .is_some_and(|c| c.docker.is_some());
                state.docker_https_proxy.clone_from(&ann.docker_https_proxy);
                state.backend = backend;
                state.vm_index = ann.fork_vm_index;
                state.pod_volumes = None;
                state
                    .fork_source_cluster
                    .clone_from(&ann.fork_source_cluster);
                // Opt-in cluster-tree association. The actual
                // tree-side fork / suspend / resume is the k7d daemon's
                // job — the shim merely records the annotations so the
                // future shim ↔ k7d Unix-socket call can route to the
                // right tree. When `tree_id` is None the cluster is not
                // tree-managed (legacy behaviour, unchanged).
                state.tree_id.clone_from(&ann.tree_id);
                state
                    .tree_source_node_id
                    .clone_from(&ann.tree_source_node_id);
                if let Some(ref tid) = ann.tree_id {
                    log::info!(
                        "sandbox {} opted into cluster tree '{tid}' (source_node_id={:?})",
                        req.id,
                        ann.tree_source_node_id,
                    );
                }
            } else if state.fork_of.is_some() {
                // Workload Create in a fork pod — the
                // container is ALREADY RUNNING inside the forked
                // guest (inherited from the source, warm memory and
                // all). Adopt it: map this containerd id to the
                // guest's runc container name so Start/Exec/Kill/
                // Delete route to the inherited container instead of
                // pushing a fresh bundle.
                adopt_forked_workload(&mut state, &req.id).map_err(|e| {
                    debug_log_cni(&format!(
                        "Create: fork workload adopt {} failed: {e}",
                        req.id
                    ));
                    containerd_shim::Error::Other(format!("fork workload adopt {}: {e}", req.id))
                })?;
            } else if state.state_dir.is_some() {
                // The block-path workload Create —
                // resolve the container's rootfs into a cached erofs
                // image, boot the VM on the first workload (the
                // pending config from sandbox Create plus the rootfs
                // device, k7d disk images, and any explicit virtiofs
                // fallback shares), push runc-independent state over
                // vsock, and write the fixed OCI bundle into guest
                // tmpfs. Fail-loud throughout: a pod must never
                // reach Running without its rootfs or volumes.
                workload_create_block(&mut state, &req).map_err(|e| {
                    debug_log_cni(&format!("Create: workload {} failed: {e}", req.id));
                    containerd_shim::Error::Other(format!("workload create {}: {e}", req.id))
                })?;
            }

            let pid = create_response_pid(crio, state.alloc_pid());
            state.containers.insert(
                req.id.clone(),
                ContainerState {
                    init: ProcessState {
                        pid,
                        exit_code: Arc::new(Mutex::new(None)),
                        bundle: req.bundle.clone(),
                        stdout: req.stdout.clone(),
                        stderr: req.stderr.clone(),
                        stdin: req.stdin.clone(),
                        args: Vec::new(),
                        terminal: false,
                        term: String::new(),
                        created: crio,
                    },
                    execs: HashMap::new(),
                },
            );
            pid
        }; // state lock released here

        let mut event = TaskCreate::new();
        event.container_id = req.id;
        event.bundle = req.bundle;
        event.pid = pid;
        self.publish_event("/tasks/create", Box::new(event)).await;

        let mut resp = api::CreateTaskResponse::new();
        resp.pid = pid;
        Ok(resp)
    }

    #[allow(clippy::too_many_lines)]
    async fn start(
        &self,
        _ctx: &TtrpcContext,
        req: api::StartRequest,
    ) -> TtrpcResult<api::StartResponse> {
        log::info!("Start: id={} exec_id={}", req.id, req.exec_id);

        // (agent endpoint, exit_code, guest container name)
        // of a workload whose natural exit must be watched — set inside
        // the lock, spawned after it is released. Sandboxes keep their
        // synthetic exit behaviour (there is no runc container for the
        // pause task). The guest name differs from the containerd id
        // only for fork-adopted containers.
        let mut exit_watch: Option<(k7d_proto::AgentEndpoint, Arc<Mutex<Option<i32>>>, String)> =
            None;

        let pid = {
            let mut state = self.state.lock().unwrap();

            if !req.exec_id.is_empty() {
                let endpoint = state.endpoint().map_err(containerd_shim::Error::Other)?;
                let container = state.containers.get(&req.id).ok_or_else(|| {
                    containerd_shim::Error::NotFoundError(format!("container {} not found", req.id))
                })?;
                let exec = container.execs.get(&req.exec_id).ok_or_else(|| {
                    containerd_shim::Error::NotFoundError(format!("exec {} not found", req.exec_id))
                })?;
                let pid = exec.pid;
                // PTY execs bridge containerd's attach FIFOs
                // to the agent's PTY session, starting here (the
                // non-PTY bridge was already spawned in `Exec`).
                if exec.terminal {
                    let params = crate::exec::PtyBridgeParams {
                        endpoint,
                        container: state.guest_name(&req.id),
                        exec_id: req.exec_id.clone(),
                        args: exec.args.clone(),
                        term: exec.term.clone(),
                        stdin_path: exec.stdin.clone(),
                        stdout_path: exec.stdout.clone(),
                        exit_code: Arc::clone(&exec.exit_code),
                    };
                    let sessions = Arc::clone(&self.pty_sessions);
                    std::thread::spawn(move || {
                        crate::exec::run_pty_exec_bridge(&sessions, &params);
                    });
                }
                return Ok({
                    let mut resp = api::StartResponse::new();
                    resp.pid = pid;
                    resp
                });
            }

            let is_sandbox = state.sandbox_id.as_ref().is_some_and(|sid| *sid == req.id);

            if is_sandbox {
                if state.pending_vm.is_some() {
                    // The VM boots at the FIRST
                    // workload Create (the earliest moment the
                    // container's rootfs erofs image is known), so
                    // sandbox Start has nothing to dial yet.
                    debug_log_cni(&format!(
                        "Start: sandbox {} VM deferred to first workload Create (block path)",
                        req.id
                    ));
                } else {
                    // Reattached / legacy sandboxes whose VM already
                    // exists: dial the agent (retries absorb any
                    // remaining boot time) and configure the guest
                    // network exactly as before. Fork-adopted VMs
                    // inherit the source guest's fully
                    // configured eth0 — reconfiguring it here would
                    // clobber the inherited identity.
                    state
                        .connect_agent()
                        .map_err(|e| containerd_shim::Error::Other(e.to_string()))?;
                    if state.fork_of.is_none() {
                        configure_guest_network(&mut state);
                    }
                }
            } else {
                // Fork-adopted workloads are already running
                // inside the forked guest — starting them again would
                // fail in runc. Bridges and the exit watcher poll the
                // MAPPED guest container name.
                let guest_name = state.guest_name(&req.id);
                let adopted = state.fork_of.is_some();
                if !adopted {
                    let guest_bundle = format!("{GUEST_BUNDLES_BASE}/{}", req.id);
                    let agent = state.agent_mut().map_err(containerd_shim::Error::Other)?;
                    agent.container_start(&req.id, &guest_bundle).map_err(|e| {
                        containerd_shim::Error::Other(format!("container start failed: {e}"))
                    })?;
                }

                let endpoint = state.endpoint().map_err(containerd_shim::Error::Other)?;
                if let Some(container) = state.containers.get(&req.id) {
                    if !container.init.stdout.is_empty() || !container.init.stderr.is_empty() {
                        let bridge = io_bridge::start_output_bridge(
                            guest_name.clone(),
                            endpoint.clone(),
                            container.init.stdout.clone(),
                            container.init.stderr.clone(),
                        );
                        let mut bridges = self.bridges.lock().unwrap();
                        bridges.insert(req.id.clone(), bridge);
                    }
                    exit_watch =
                        Some((endpoint, Arc::clone(&container.init.exit_code), guest_name));
                }
            }

            state.containers.get_mut(&req.id).map_or(1, |c| {
                c.init.created = false;
                c.init.pid
            })
        }; // state lock released here

        if let Some((endpoint, exit_code, guest_name)) = exit_watch {
            self.spawn_exit_watcher(req.id.clone(), guest_name, endpoint, exit_code, pid);
        }

        let mut event = TaskStart::new();
        event.container_id = req.id;
        event.pid = pid;
        self.publish_event("/tasks/start", Box::new(event)).await;

        let mut resp = api::StartResponse::new();
        resp.pid = pid;
        Ok(resp)
    }

    async fn kill(&self, _ctx: &TtrpcContext, req: api::KillRequest) -> TtrpcResult<api::Empty> {
        log::info!(
            "Kill: id={} exec_id={} signal={}",
            req.id,
            req.exec_id,
            req.signal
        );

        let mut state = self.state.lock().unwrap();
        let is_sandbox = state.sandbox_id.as_ref().is_some_and(|sid| *sid == req.id);

        if !req.exec_id.is_empty() {
            // A live PTY session must also be hung up guest-
            // side, or the exec process would outlive its bookkeeping.
            if let Some(crate::exec::PtySessionState::Active(w)) =
                self.pty_sessions.lock().unwrap().get(&req.exec_id)
            {
                let _ = w.send_eof();
            }
            if let Some(container) = state.containers.get(&req.id) {
                if let Some(exec) = container.execs.get(&req.exec_id) {
                    let mut ec = exec.exit_code.lock().unwrap();
                    if ec.is_none() {
                        *ec = Some(137);
                    }
                }
            }
            return Ok(api::Empty::new());
        }

        if is_sandbox {
            // CRI-O's vm runtime tears a sandbox down with Kill and
            // never calls Delete or Shutdown (those are what stop the
            // daemon VM). The VM is the daemon's child, so killing the
            // shim leaves Firecracker and the graph disk behind.
            // Containerd still Deletes afterwards; vm_id is already
            // taken, so that second stop does not run.
            let vm_id = state.vm_id.take();
            for container in state.containers.values() {
                let mut ec = container.init.exit_code.lock().unwrap();
                if ec.is_none() {
                    *ec = Some(0);
                }
            }
            // Containerd's exit handling (client task.Delete) blocks in
            // io.Wait() until the shim closes the write end of the
            // container stdio FIFOs. Bridges hold those FIFOs open, so
            // they must die with the task — waiting for the Delete RPC
            // deadlocks: containerd only sends Delete *after* io.Wait().
            self.bridges.lock().unwrap().clear();
            drop(state);
            if let Some(vm_id) = vm_id {
                stop_daemon_vm(&vm_id);
            }
            return Ok(api::Empty::new());
        }
        let guest_name = state.guest_name(&req.id);
        // Dial a FRESH agent connection instead of trusting the cached
        // one: after this pod's VM was prepared as a fork source
        // (share swap), the cached connection is silently dead and a
        // signal through it blocks until the 30s request deadline WHILE
        // HOLDING THE STATE LOCK — containerd's own Kill deadline is
        // shorter, so kubelet retries forever and the pod can never
        // terminate. A fresh dial reaches the swapped VM on the same
        // CID in milliseconds (the same pattern the exec bridges use).
        let already_exited = state
            .containers
            .get(&req.id)
            .is_some_and(|c| c.init.exit_code.lock().unwrap().is_some());
        if already_exited {
            // containerd's exit handling Deletes with
            // `WithProcessKill` (a SIGKILL after the exit was
            // observed): nothing left to signal, and `runc kill`
            // would only report "not running".
            self.bridges.lock().unwrap().remove(&req.id);
            return Ok(api::Empty::new());
        }
        #[allow(clippy::cast_possible_wrap)]
        let signal = req.signal as i32;
        let delivered = match state.agent_endpoint {
            Some(ref endpoint) => {
                k7d::api::AgentClient::connect_endpoint(endpoint, Duration::from_secs(2))
                    .map_err(|e| format!("agent dial: {e}"))
                    .and_then(|mut agent| {
                        agent
                            .container_signal(&guest_name, signal)
                            .map_err(|e| format!("container_signal: {e}"))
                    })
            }
            None => Err("no agent endpoint".to_string()),
        };
        // The exit code is OWNED by the exit watcher: a SIGTERM'd
        // container may trap the signal and exit with its own
        // status, or (as PID 1 of its pid namespace) ignore it and
        // keep running until containerd's grace period sends
        // SIGKILL. Stamping `0` here — as this branch did from
        // milestone 6 until docs/bug-candidates.md #46 — reported
        // "Completed" for every `kubectl delete`, unblocked `Wait`
        // while the process was still alive (so `Delete`'s
        // `container_stop` SIGKILLed it a few ms after SIGTERM,
        // defeating `terminationGracePeriodSeconds`), and hid a
        // failed delivery behind a clean exit. Only SIGKILL has a
        // deterministic outcome, so only SIGKILL is stamped eagerly
        // (137 — what the watcher would report anyway); it is also
        // the backstop that terminates a pod whose watcher already
        // gave up (#47), because containerd always follows an
        // unanswered SIGTERM with SIGKILL.
        if let Err(e) = &delivered {
            if req.signal == 9 {
                // Usually the process died between the watcher's
                // polls; 137 is stamped below either way.
                log::warn!("Kill: id={} SIGKILL not delivered ({e})", req.id);
            } else {
                log::error!(
                    "Kill: id={} signal={} NOT delivered ({e}); exit status left to the \
                         watcher / containerd's SIGKILL follow-up",
                    req.id,
                    req.signal
                );
            }
        }
        if req.signal == 9 {
            if let Some(container) = state.containers.get(&req.id) {
                let mut ec = container.init.exit_code.lock().unwrap();
                if ec.is_none() {
                    *ec = Some(137);
                }
                // Close the stdio FIFOs now that the task is dead —
                // see the sandbox branch above for why this cannot
                // wait for the Delete RPC.
                self.bridges.lock().unwrap().remove(&req.id);
            }
        }

        Ok(api::Empty::new())
    }

    async fn delete(
        &self,
        _ctx: &TtrpcContext,
        req: api::DeleteRequest,
    ) -> TtrpcResult<api::DeleteResponse> {
        log::info!("Delete: id={} exec_id={}", req.id, req.exec_id);

        let (pid, exit_code, known) = {
            let mut state = self.state.lock().unwrap();

            if !req.exec_id.is_empty() {
                // Drop any leftover PTY session entry.
                self.pty_sessions.lock().unwrap().remove(&req.exec_id);
                let (pid, exit_code) = if let Some(container) = state.containers.get_mut(&req.id) {
                    if let Some(exec) = container.execs.remove(&req.exec_id) {
                        let ec = exec.exit_code.lock().unwrap().unwrap_or(0);
                        (exec.pid, ec)
                    } else {
                        (0, 0)
                    }
                } else {
                    (0, 0)
                };

                let mut resp = api::DeleteResponse::new();
                resp.pid = pid;
                resp.exit_status = exit_code as u32;
                resp.exited_at = now_timestamp();
                return Ok(resp);
            }

            let is_sandbox = state.sandbox_id.as_ref().is_some_and(|sid| *sid == req.id);

            {
                let mut bridges = self.bridges.lock().unwrap();
                bridges.remove(&req.id);
            }
            // This container's writable layer is going away
            // with it; keep no sample for it.
            self.usage.forget(&req.id);

            let known = state.containers.contains_key(&req.id) || is_sandbox;

            let (pid, exit_code) = if let Some(container) = state.containers.get(&req.id) {
                let ec = container.init.exit_code.lock().unwrap().unwrap_or(0);
                (container.init.pid, ec)
            } else {
                (0, 0)
            };

            if !is_sandbox && known {
                let guest_name = state.guest_name(&req.id);
                // Fresh dial, not the cached agent — see Kill above (a
                // fork-prepared source's cached connection is dead and
                // would block teardown while holding the state lock).
                if let Some(ref endpoint) = state.agent_endpoint {
                    if let Ok(mut agent) =
                        k7d::api::AgentClient::connect_endpoint(endpoint, Duration::from_secs(2))
                    {
                        let _ = agent.container_stop(&guest_name);
                    }
                }
                if let Some(ref state_dir) = state.state_dir {
                    let rootfs = state_dir.join("containers").join(&req.id).join("rootfs");
                    if rootfs.exists() {
                        let _ = std::process::Command::new("umount").arg(&rootfs).status();
                    }
                }
                release_container_rootfs(&mut state, &req.id)
                    .map_err(containerd_shim::Error::Other)?;
            }

            state.containers.remove(&req.id);

            if is_sandbox {
                // The daemon owns the VM, the
                // TAP, the in-pod-netns bridge, and the (refcounted)
                // cluster bridge — one `stop_vm` tears all of it down
                // in the right order. Best-effort: if the daemon is
                // already gone the VM died with it.
                if let Some(vm_id) = state.vm_id.take() {
                    stop_daemon_vm(&vm_id);
                }
                state.pod_netns = None;
                state.agent = None;
                // A sandbox deleted before its first
                // workload Create never booted a VM — drop the parked
                // config.
                state.pending_vm = None;

                // Tear down the per-pod kubelet volume
                // bind-mount tree AFTER the VM is gone (so the
                // virtiofsd children have released their file
                // handles into the binds) and BEFORE the state_dir
                // cleanup. `cleanup()` is best-effort — kubelet
                // GCs `/var/lib/kubelet/pods/<uid>/` shortly after
                // pod delete, so a stray bind eventually goes away
                // even if our umount fails.
                if let Some(pv) = state.pod_volumes.take() {
                    pv.cleanup();
                }

                if let Some(ref dir) = state.state_dir {
                    let _ = std::fs::remove_dir_all(dir);
                }
                state.state_dir = None;

                let mut bridges = self.bridges.lock().unwrap();
                bridges.clear();
            }

            (pid, exit_code, known)
        }; // state lock released here

        // An id this shim has never seen can be
        // a dead predecessor's sandbox routed here through the shared
        // shim socket. If the daemon still holds a VM for it, that VM
        // is an orphan — stop it and sweep the dead shim's state dir.
        if !known {
            if let Some(vm_id) = lookup_daemon_sandbox(&req.id) {
                debug_log_cni(&format!(
                    "Delete: foreign sandbox {} still had VM {vm_id}; stopping orphan",
                    req.id
                ));
                stop_daemon_vm(&vm_id);
                cleanup_state_dir(&req.id);
            }
        }

        let mut event = TaskDelete::new();
        event.container_id = req.id;
        event.pid = pid;
        event.exit_status = exit_code as u32;
        event.exited_at = now_timestamp();
        self.publish_event("/tasks/delete", Box::new(event)).await;

        let mut resp = api::DeleteResponse::new();
        resp.pid = pid;
        resp.exit_status = exit_code as u32;
        resp.exited_at = now_timestamp();
        Ok(resp)
    }

    async fn exec(
        &self,
        _ctx: &TtrpcContext,
        req: api::ExecProcessRequest,
    ) -> TtrpcResult<api::Empty> {
        log::info!(
            "Exec: id={} exec_id={} terminal={}",
            req.id,
            req.exec_id,
            req.terminal
        );

        let (args, spec_terminal, term) = parse_exec_process_spec(req.spec.as_ref());
        // Containerd sets `terminal` on the request AND in
        // the OCI process spec — honor either.
        let terminal = req.terminal || spec_terminal;

        let exit_code = Arc::new(Mutex::new(None));

        let (endpoint, guest_name, sandbox_id) = {
            let mut state = self.state.lock().unwrap();
            let pid = state.alloc_pid();

            if let Some(container) = state.containers.get_mut(&req.id) {
                container.execs.insert(
                    req.exec_id.clone(),
                    ProcessState {
                        pid,
                        exit_code: Arc::clone(&exit_code),
                        bundle: String::new(),
                        stdout: req.stdout.clone(),
                        stderr: req.stderr.clone(),
                        stdin: req.stdin.clone(),
                        args: args.clone(),
                        terminal,
                        term: term.clone(),
                        created: false,
                    },
                );
            } else {
                return Err(containerd_shim::Error::NotFoundError(format!(
                    "container {} not found",
                    req.id
                ))
                .into());
            }
            // Capture the endpoint while we hold the lock so the
            // spawned exec bridge thread doesn't need to re-lock. The
            // guest container name differs from `req.id` only for
            // fork-adopted containers.
            (
                state.endpoint().map_err(containerd_shim::Error::Other)?,
                state.guest_name(&req.id),
                state.sandbox_id.clone(),
            )
        }; // state lock released here

        // PTY execs start their bridge at `Start(exec_id)`
        // (containerd's attach is set up by then). Non-PTY execs keep
        // the historical behavior: bridge spawned right here.
        if !args.is_empty() && !terminal {
            let container_name = guest_name;
            let exit_code_clone = Arc::clone(&exit_code);
            let stdin_path = req.stdin.clone();
            let stdout_path = req.stdout.clone();
            let stderr_path = req.stderr.clone();
            std::thread::spawn(move || {
                let mut endpoint = endpoint;
                if let Some(sid) = sandbox_id.as_deref() {
                    match daemon_sandbox_view(sid) {
                        Ok(Some(view)) if view.frozen => {
                            let code =
                                frozen_exec_code(&args, &view.liveness_exec, &view.readiness_exec);
                            answer_frozen_exec(
                                sid,
                                &exit_code_clone,
                                &stdout_path,
                                &stderr_path,
                                code,
                            );
                            return;
                        }
                        Ok(Some(SandboxExecView {
                            frozen: false,
                            endpoint: Some(live),
                            ..
                        })) => endpoint = live,
                        Ok(Some(_) | None) => {}
                        Err(e) => log::warn!(
                            "exec bridge: lookup_sandbox({sid}) failed: {e}; dialing the \
                             agent endpoint cached at create"
                        ),
                    }
                }
                run_exec_bridge(
                    &endpoint,
                    &container_name,
                    &args,
                    &exit_code_clone,
                    &stdin_path,
                    &stdout_path,
                    &stderr_path,
                );
            });
        }

        let mut event = TaskExecAdded::new();
        event.container_id = req.id;
        event.exec_id = req.exec_id;
        self.publish_event("/tasks/exec-added", Box::new(event))
            .await;

        Ok(api::Empty::new())
    }

    async fn wait(
        &self,
        _ctx: &TtrpcContext,
        req: api::WaitRequest,
    ) -> TtrpcResult<api::WaitResponse> {
        log::info!("Wait: id={} exec_id={}", req.id, req.exec_id);

        let exit_code_arc = {
            let state = self.state.lock().unwrap();
            if let Some(container) = state.containers.get(&req.id) {
                if req.exec_id.is_empty() {
                    Arc::clone(&container.init.exit_code)
                } else if let Some(exec) = container.execs.get(&req.exec_id) {
                    Arc::clone(&exec.exit_code)
                } else {
                    return Err(containerd_shim::Error::NotFoundError(format!(
                        "exec {} not found",
                        req.exec_id
                    ))
                    .into());
                }
            } else {
                return Err(containerd_shim::Error::NotFoundError(format!(
                    "container {} not found",
                    req.id
                ))
                .into());
            }
        }; // state lock released here

        loop {
            {
                let ec = exit_code_arc.lock().unwrap();
                if let Some(code) = *ec {
                    let mut resp = api::WaitResponse::new();
                    resp.exit_status = code as u32;
                    resp.exited_at = now_timestamp();
                    return Ok(resp);
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn stats(
        &self,
        _ctx: &TtrpcContext,
        req: api::StatsRequest,
    ) -> TtrpcResult<api::StatsResponse> {
        // Use the poll as a clock for per-container writable
        // usage (logged; see `crate::usage` for why the number cannot
        // ride in the payload below) — never as a reason to change the
        // payload's shape. Returns without waiting on the guest.
        {
            let (endpoint, guest_name, is_workload) = {
                let state = self.state.lock().unwrap();
                (
                    state.agent_endpoint.clone(),
                    state.guest_name(&req.id),
                    state.containers.contains_key(&req.id)
                        && state.sandbox_id.as_deref() != Some(req.id.as_str()),
                )
            };
            if let (true, Some(endpoint)) = (is_workload, endpoint) {
                self.usage.sample(&req.id, &guest_name, endpoint);
            }
        }

        // An empty response (no `stats` Any) poisons the CRI plugin's
        // ListContainerStats for the WHOLE node: containerd fails the
        // aggregate call with `failed to decode container metrics: type
        // with url : not found`, kubelet's summary API loses container
        // stats, and metrics-server serves nothing (which even blocks
        // namespace deletion via the stale aggregated-API discovery).
        // Return a valid empty cgroups Metrics payload instead — the VM's
        // real resource accounting lives host-side in the k7d daemon's
        // per-VM cgroup. The guest's per-container writable-layer usage
        // deliberately does NOT go in here: `Metrics` has no filesystem
        // field, so every candidate would mean writing storage bytes
        // into a counter kubelet reads as cpu/memory/blkio.
        let metrics = containerd_shim_protos::cgroups::metrics::Metrics::new();
        let any = containerd_shim::util::convert_to_any(Box::new(metrics))
            .map_err(|e| containerd_shim::Error::Other(format!("stats Any: {e}")))?;
        let mut resp = api::StatsResponse::new();
        resp.set_stats(any);
        Ok(resp)
    }

    async fn connect(
        &self,
        _ctx: &TtrpcContext,
        req: api::ConnectRequest,
    ) -> TtrpcResult<api::ConnectResponse> {
        log::info!("Connect: id={}", req.id);

        // A shim that receives Connect without
        // ever having run Create is a fresh process containerd pointed
        // at an existing sandbox (e.g. reconnect after a containerd
        // restart raced a shim respawn). Rebuild the sandbox state
        // from the k7d daemon instead of answering with an empty shim.
        // "No such sandbox" is returned as NotFound — loudly — so
        // kubelet recreates the pod.
        //
        // A sandbox whose VM is DEFERRED to the first
        // workload Create legitimately has `vm_id == None` right after
        // its own Create — the daemon knows nothing about it yet, so a
        // reattach would fail "no such sandbox" and containerd would
        // tear the fresh sandbox down in a loop. Only reattach ids
        // this shim has truly never seen.
        let needs_reattach = {
            let state = self.state.lock().unwrap();
            state.vm_id.is_none()
                && state.pending_vm.is_none()
                && state.sandbox_id.as_deref() != Some(req.id.as_str())
                && !state.containers.contains_key(&req.id)
                && !req.id.is_empty()
        };
        if needs_reattach {
            reattach_sandbox_state(&self.state, &req.id).map_err(|e| {
                debug_log_cni(&format!("Connect: reattach {} failed: {e}", req.id));
                containerd_shim::Error::NotFoundError(format!(
                    "sandbox {}: reattach failed: {e}",
                    req.id
                ))
            })?;
            debug_log_cni(&format!("Connect: reattached sandbox {}", req.id));
        }

        let mut resp = api::ConnectResponse::new();
        resp.shim_pid = std::process::id();
        resp.version = "0.1.0".to_string();
        Ok(resp)
    }

    async fn shutdown(
        &self,
        _ctx: &TtrpcContext,
        req: api::ShutdownRequest,
    ) -> TtrpcResult<api::Empty> {
        log::info!("Shutdown requested: id={}", req.id);

        if is_live_workload(&self.state.lock().unwrap(), &req.id) {
            debug_log_cni(&format!(
                "Shutdown: {} is a workload of this pod; VM stays up",
                req.id
            ));
            return Ok(api::Empty::new());
        }

        // Shims now group per pod (sandbox-id
        // grouping in start_shim), but a crashed predecessor of the
        // SAME pod leaves its socket path behind, so containerd can
        // still route the dead shim's Shutdown at a freshly spawned
        // shim serving a *different* sandbox. Tearing down our own VM
        // for a foreign id would take a healthy pod with it — stop the
        // predecessor's orphaned VM instead and stay alive.
        let foreign = {
            let state = self.state.lock().unwrap();
            !req.id.is_empty()
                && state
                    .sandbox_id
                    .as_ref()
                    .is_some_and(|sid| *sid != req.id && !state.containers.contains_key(&req.id))
        };
        if foreign {
            debug_log_cni(&format!(
                "Shutdown: foreign id {} (ours: {:?}); stopping its daemon VM only",
                req.id,
                self.state.lock().unwrap().sandbox_id
            ));
            if let Some(vm_id) = lookup_daemon_sandbox(&req.id) {
                stop_daemon_vm(&vm_id);
            }
            cleanup_state_dir(&req.id);
            return Ok(api::Empty::new());
        }

        {
            let mut state = self.state.lock().unwrap();
            // Parallel to the sandbox Delete cleanup: ask the daemon
            // to stop the VM (no-op when Delete already did).
            if let Some(vm_id) = state.vm_id.take() {
                stop_daemon_vm(&vm_id);
            }
            state.agent = None;
            state.pending_vm = None;

            // Parallel to the sandbox Delete cleanup, also
            // tear down per-pod kubelet volume binds on Shutdown.
            if let Some(pv) = state.pod_volumes.take() {
                pv.cleanup();
            }

            if let Some(ref dir) = state.state_dir {
                let _ = std::fs::remove_dir_all(dir);
            }
        }

        {
            let mut bridges = self.bridges.lock().unwrap();
            bridges.clear();
        }

        self.exit.notify_one();

        Ok(api::Empty::new())
    }

    async fn close_io(
        &self,
        _ctx: &TtrpcContext,
        req: api::CloseIORequest,
    ) -> TtrpcResult<api::Empty> {
        log::info!(
            "CloseIO: id={} exec_id={} stdin={}",
            req.id,
            req.exec_id,
            req.stdin
        );
        // Closing stdin of a TTY exec means the client
        // detached — hang the guest-side session up (SIGHUP).
        if !req.exec_id.is_empty() && req.stdin {
            if let Some(crate::exec::PtySessionState::Active(w)) =
                self.pty_sessions.lock().unwrap().get(&req.exec_id)
            {
                let _ = w.send_eof();
            }
        }
        Ok(api::Empty::new())
    }

    async fn resize_pty(
        &self,
        _ctx: &TtrpcContext,
        req: api::ResizePtyRequest,
    ) -> TtrpcResult<api::Empty> {
        log::info!(
            "ResizePty: id={} exec_id={} {}x{}",
            req.id,
            req.exec_id,
            req.width,
            req.height
        );
        // Only PTY exec processes have a window to resize.
        if req.exec_id.is_empty() {
            return Ok(api::Empty::new());
        }
        let rows = u16::try_from(req.height).unwrap_or(u16::MAX);
        let cols = u16::try_from(req.width).unwrap_or(u16::MAX);
        let mut sessions = self.pty_sessions.lock().unwrap();
        match sessions.get(&req.exec_id) {
            Some(crate::exec::PtySessionState::Active(w)) => {
                if let Err(e) = w.send_winch(rows, cols) {
                    log::warn!("ResizePty {}: {e}", req.exec_id);
                }
            }
            // Bridge not connected yet (containerd sends the initial
            // size racing Start) — remember it for the handshake.
            _ => {
                sessions.insert(
                    req.exec_id.clone(),
                    crate::exec::PtySessionState::Pending { rows, cols },
                );
            }
        }
        Ok(api::Empty::new())
    }

    async fn pause(&self, _ctx: &TtrpcContext, _req: api::PauseRequest) -> TtrpcResult<api::Empty> {
        Ok(api::Empty::new())
    }

    async fn resume(
        &self,
        _ctx: &TtrpcContext,
        _req: api::ResumeRequest,
    ) -> TtrpcResult<api::Empty> {
        Ok(api::Empty::new())
    }

    async fn pids(
        &self,
        _ctx: &TtrpcContext,
        _req: api::PidsRequest,
    ) -> TtrpcResult<api::PidsResponse> {
        Ok(api::PidsResponse::new())
    }

    async fn checkpoint(
        &self,
        _ctx: &TtrpcContext,
        _req: api::CheckpointTaskRequest,
    ) -> TtrpcResult<api::Empty> {
        Ok(api::Empty::new())
    }

    async fn update(
        &self,
        _ctx: &TtrpcContext,
        _req: api::UpdateTaskRequest,
    ) -> TtrpcResult<api::Empty> {
        Ok(api::Empty::new())
    }
}

/// Parse the OCI Process spec containerd attaches to `Exec` requests.
/// Returns `(args, terminal, term)` where `term` falls back to `xterm`
/// when the env carries no `TERM=` entry.
fn parse_exec_process_spec(
    spec: Option<&containerd_shim::protos::protobuf::well_known_types::any::Any>,
) -> (Vec<String>, bool, String) {
    let Some(process) = spec
        .and_then(|any| std::str::from_utf8(&any.value).ok())
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
    else {
        return (Vec::new(), false, "xterm".to_string());
    };
    let args = process
        .get("args")
        .and_then(|a| a.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let terminal = process
        .get("terminal")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let term = process
        .get("env")
        .and_then(|e| e.as_array())
        .and_then(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .find_map(|kv| kv.strip_prefix("TERM="))
        })
        .unwrap_or("xterm")
        .to_string();
    (args, terminal, term)
}

/// One of containerd's exec stdio FIFOs, opened for writing. Containerd
/// opened the read end before it issued `Exec`, so this does not block;
/// an empty path is an exec without that stream.
fn open_exec_fifo(path: &str) -> Option<std::fs::File> {
    if path.is_empty() {
        return None;
    }
    match std::fs::OpenOptions::new().write(true).open(path) {
        Ok(f) => Some(f),
        Err(e) => {
            log::warn!("exec bridge: open FIFO {path}: {e}");
            None
        }
    }
}

/// What a non-interactive exec needs from `lookup_sandbox`.
struct SandboxExecView {
    frozen: bool,
    endpoint: Option<k7d_proto::AgentEndpoint>,
    liveness_exec: Vec<Vec<String>>,
    readiness_exec: Vec<Vec<String>>,
}

/// The daemon's view of `sandbox_id` now. `Ok(None)` when the daemon
/// does not index the sandbox (a VM it no longer tracks by sandbox,
/// e.g. one adopted into a tree).
fn daemon_sandbox_view(sandbox_id: &str) -> Result<Option<SandboxExecView>, String> {
    let mut client =
        k7d_proto::control::Client::connect_env().map_err(|e| format!("connect: {e}"))?;
    match client.call(&k7d_proto::control::Request::LookupSandbox {
        sandbox_id: sandbox_id.to_string(),
    })? {
        k7d_proto::control::Response::SandboxFound {
            frozen,
            agent_endpoint,
            liveness_exec,
            readiness_exec,
            ..
        } => Ok(Some(SandboxExecView {
            frozen,
            endpoint: agent_endpoint,
            liveness_exec,
            readiness_exec,
        })),
        k7d_proto::control::Response::Error { message } => {
            log::debug!("exec bridge: lookup_sandbox({sandbox_id}): {message}");
            Ok(None)
        }
        other => Err(format!("unexpected lookup_sandbox response: {other:?}")),
    }
}

/// Exit code for a non-interactive exec on a frozen sandbox.
///
/// An argv equal to a recorded liveness probe exits 0, so kubelet does
/// not restart the pod. Every other exec exits 1, including a readiness
/// probe, so the pod drops Ready and Services stop sending it traffic.
/// A sandbox paused with no recorded probes (no pod UID) has nothing to
/// split, and keeps the previous exit 0.
fn frozen_exec_code(args: &[String], liveness: &[Vec<String>], readiness: &[Vec<String>]) -> i32 {
    let passes = liveness.iter().any(|cmd| cmd.as_slice() == args)
        || (liveness.is_empty() && readiness.is_empty());
    i32::from(!passes)
}

/// Answer a non-interactive exec on a frozen sandbox without entering
/// the guest. `exit` is 0 for a liveness probe and 1 otherwise. A
/// failing answer writes the reason on stderr; a passing liveness probe
/// does not, so a probe that only checks the exit code stays green.
fn answer_frozen_exec(
    sandbox_id: &str,
    exit_code: &Arc<Mutex<Option<i32>>>,
    stdout_path: &str,
    stderr_path: &str,
    exit: i32,
) {
    let stdout = open_exec_fifo(stdout_path);
    let mut stderr = open_exec_fifo(stderr_path);
    if exit != 0 {
        if let Some(f) = stderr.as_mut() {
            let _ = std::io::Write::write_all(
                f,
                format!("k7d: sandbox {sandbox_id} is frozen (sandbox_pause); command not run\n")
                    .as_bytes(),
            );
        }
    }
    drop((stdout, stderr));
    log::info!(
        "exec bridge: sandbox {sandbox_id} is frozen; answered without the guest (exit {exit})"
    );
    *exit_code.lock().unwrap() = Some(exit);
}

fn run_exec_bridge(
    endpoint: &k7d_proto::AgentEndpoint,
    container_name: &str,
    args: &[String],
    exit_code: &Arc<Mutex<Option<i32>>>,
    stdin_path: &str,
    stdout_path: &str,
    stderr_path: &str,
) {
    // Containerd's `ExecSync` returns only after the exit code *and*
    // EOF on both FIFOs — and its reader side is a blocking `open(2)`
    // that nothing but a writer completes. So the FIFOs are opened
    // before anything can fail and closed on every exit from this
    // function, like a real exec process's stdio. When a bridge that
    // could not reach the guest (paused VM) returned without touching
    // them, kubelet's probe worker sat in `ExecSync` for its two-minute
    // gRPC deadline and the pod stayed Ready through a whole pause.
    let mut stdout = open_exec_fifo(stdout_path);
    let mut stderr = open_exec_fifo(stderr_path);
    // A failed write means that the reader is gone. The command goes on.
    let send = |fifo: &mut Option<std::fs::File>, bytes: &[u8]| {
        if fifo.as_mut().is_some_and(|f| f.write_all(bytes).is_err()) {
            *fifo = None;
        }
    };
    let code = match AgentClient::connect_pipe_exec(
        endpoint,
        Duration::from_secs(10),
        container_name,
        args,
    ) {
        Err(e) => {
            log::error!("exec bridge: {e}");
            send(&mut stderr, format!("exec bridge: {e}\n").as_bytes());
            -1
        }
        Ok(mut session) => {
            if stdin_path.is_empty() {
                let _ = session.send_eof();
            } else {
                crate::exec::spawn_stdin_pump(
                    session.writer(),
                    stdin_path.to_string(),
                    container_name.to_string(),
                );
            }
            loop {
                match session.read_event() {
                    Ok(PtyEvent::Stdout(bytes)) => send(&mut stdout, &bytes),
                    Ok(PtyEvent::Stderr(bytes)) => send(&mut stderr, &bytes),
                    Ok(PtyEvent::Exit(code)) => break code,
                    // `Kill` sets the code. The guest can be paused then,
                    // and the caller still waits for both FIFOs to close.
                    Err(AgentError::Timeout) => {
                        if let Some(code) = *exit_code.lock().unwrap() {
                            break code;
                        }
                    }
                    Err(e) => {
                        log::error!("exec bridge: {e}");
                        send(&mut stderr, format!("exec bridge: {e}\n").as_bytes());
                        break -1;
                    }
                }
            }
        }
    };
    drop((stdout, stderr));
    let mut ec = exit_code.lock().unwrap();
    *ec = Some(code);
}

/// Mount the container rootfs on the host using the mount
/// specifications from containerd (overlayfs lowerdir/upperdir/
/// workdir) so it can be packed into an erofs image. Fail-loud: a
/// rootfs that cannot be materialized must fail the workload Create.
fn mount_rootfs(
    mounts: &[containerd_shim::protos::types::mount::Mount],
    target: &Path,
) -> Result<(), String> {
    let mut last_err = "no rootfs mounts provided".to_string();
    for m in mounts {
        let fs_type = &m.type_;
        let source = if m.source.is_empty() {
            "none"
        } else {
            &m.source
        };
        let options = m.options.join(",");

        log::info!(
            "mounting rootfs: type={fs_type} source={source} target={} options={options}",
            target.display()
        );

        let status = std::process::Command::new("mount")
            .args(["-t", fs_type, "-o", &options, source])
            .arg(target)
            .status();

        match status {
            Ok(s) if s.success() => return Ok(()),
            Ok(s) => {
                last_err = format!(
                    "mount -t {fs_type} {source} -> {}: exit {s}",
                    target.display()
                );
            }
            Err(e) => last_err = format!("mount -t {fs_type} {source}: {e}"),
        }
    }
    Err(last_err)
}

/// Fix an already-parsed OCI config.json for our minimal guest
/// kernel and return the serialized result:
/// - Point `root.path` at the agent-mounted erofs rootfs device
///   (`guest_root`) — the agent assembles overlay(erofs, tmpfs) and
///   patches its own copy of the bundle
/// - Strip namespace types the kernel doesn't support (keep pid,
///   mount, cgroup — this restores the cgroup namespace for
///   Kata-like per-container cgroup2 views)
/// - Strip mount types the kernel doesn't support (mqueue, hugetlbfs)
/// - Translate `cgroup`/`cgroup2` mounts to the OCI `cgroup` type so
///   guest runc mounts the guest's cgroup2 hierarchy (the
///   guest is cgroup2-only; stripping these left
///   `/sys/fs/cgroup` empty and forced nested daemons like dockerd to
///   `mount -t cgroup2` themselves)
/// - Rewrite kubelet-volume mount sources to their in-VM
///   paths via the [`k7d::volumes::MountRewriteMap`]
/// - Strip remaining bind mounts whose source is outside the
///   container rootfs and wasn't covered by the rewrite map
/// - Strip only confinement the guest cannot honour:
///   `cgroupsPath` (host path; runc creates a fresh guest path),
///   `process.apparmorProfile`, `process.selinuxLabel` and
///   `linux.mountLabel` (no LSM in `config-minimal`), and
///   namespace `path`s (host `/proc/<pid>/ns/*`). Keep
///   `linux.seccomp`, `maskedPaths`, and `readonlyPaths` — the
///   guest has `CONFIG_SECCOMP_FILTER` and runc links libseccomp
/// - Preserve CRI `linux.resources` (memory/cpu/…) so guest runc
///   enforces per-container cgroup limits. Pass `devices` through
///   from CRI (deny-all for unprivileged, allow-all for
///   privileged) instead of forcing allow-all (CHALLENGES #36 / #210)
///
/// Fail-loud: the caller reads and parses
/// `config.json` once and propagates any read/parse error before
/// reaching here, so this function never falls back to copying a
/// raw, unfixed config (which would leave host-only bind mounts and
/// namespace paths the guest can't satisfy). A serialization
/// failure is returned as an `io::Error` so Create fails.
#[allow(clippy::too_many_lines)]
fn fix_oci_config(
    mut spec: serde_json::Value,
    rewrites: &k7d::volumes::MountRewriteMap,
    guest_root: Option<&str>,
    docker: bool,
) -> std::io::Result<String> {
    // The container rootfs lives on an erofs
    // virtio-blk device mounted in the guest — rewrite `root.path`
    // to it. The agent detects the read-only erofs lower and builds
    // the tmpfs-upper overlay before handing the bundle to runc.
    if let Some(guest_root) = guest_root {
        match spec.get_mut("root").and_then(|r| r.as_object_mut()) {
            Some(root) => {
                root.insert(
                    "path".to_string(),
                    serde_json::Value::String(guest_root.to_string()),
                );
            }
            None => {
                spec["root"] = serde_json::json!({ "path": guest_root, "readonly": false });
            }
        }
    }
    // Apply the per-pod rewrite map FIRST (before the
    // strip pass below), so a kubelet-set mount whose host source
    // we know how to translate ends up with an in-VM source string
    // and survives the bind-mount strip downstream. Untranslated
    // bind mounts (hostPath, /etc/resolv.conf, etc.) are still
    // dropped by the strip pass — a later pass extends the rewrite map
    // to cover those cases too.
    if !rewrites.is_empty() {
        let summary = rewrites.rewrite_oci_mounts(&mut spec);
        if !summary.rewritten.is_empty() || !summary.stripped.is_empty() {
            log::info!(
                "OCI rewrite: translated {} mount source(s), {} bind mount(s) without a \
                 rewrite will fall through to the strip pass below",
                summary.rewritten.len(),
                summary.stripped.len(),
            );
        }
    }

    // Containerd's OCI config includes namespace entries with `path` fields
    // like "/proc/{sandbox_pid}/ns/ipc" — these reference host namespace files
    // that don't exist inside the guest VM. Strip the `path` so runc creates
    // fresh namespaces instead of trying to join non-existent host ones.
    // Also remove the network namespace entirely — the guest VM has its own
    // network stack, and runc can't create a useful netns inside the VM.
    if let Some(namespaces) = spec
        .pointer_mut("/linux/namespaces")
        .and_then(|v| v.as_array_mut())
    {
        // The cgroup namespace is KEPT: with cgroupns, the
        // translated cgroup2 mount below shows each container its own
        // private subtree — exactly what Kata/stock k8s containers
        // see. Nested daemons (dockerd, k3s) handle cgroup2's
        // no-internal-process constraint themselves via the standard
        // dind-style evacuation (moby hack/dind), so the guest-root
        // shortcut (dropping cgroupns) is unnecessary and
        // over-permissive.
        namespaces.retain(|ns| {
            let ns_type = ns.get("type").and_then(|t| t.as_str()).unwrap_or_default();
            ns_type != "network"
        });
        for ns in namespaces.iter_mut() {
            if let Some(obj) = ns.as_object_mut() {
                obj.remove("path");
            }
        }
    }

    let unsupported_mount_types = ["mqueue", "hugetlbfs"];
    let virtual_fs_types = ["proc", "tmpfs", "sysfs", "devpts", "devtmpfs"];
    if let Some(mounts) = spec.get_mut("mounts").and_then(|v| v.as_array_mut()) {
        // Translate cgroup/cgroup2 mounts to the OCI `cgroup`
        // type instead of stripping them. The guest mounts cgroup2 at
        // /sys/fs/cgroup (init.sh), so guest runc's
        // cgroup-mount special case mounts the unified hierarchy at the
        // requested destination, honoring the CRI-set options (ro for
        // regular containers, rw for privileged ones). The cgroup
        // namespace is kept, so the mount shows each
        // container its own private namespaced subtree.
        for m in mounts.iter_mut() {
            let mount_type = m.get("type").and_then(|t| t.as_str()).unwrap_or_default();
            if mount_type == "cgroup" || mount_type == "cgroup2" {
                if let Some(obj) = m.as_object_mut() {
                    obj.insert("type".into(), serde_json::Value::String("cgroup".into()));
                    obj.insert("source".into(), serde_json::Value::String("cgroup".into()));
                }
            }
        }
        mounts.retain(|m| {
            let mount_type = m.get("type").and_then(|t| t.as_str()).unwrap_or_default();
            if unsupported_mount_types.contains(&mount_type) {
                return false;
            }
            if mount_type == "cgroup" {
                return true;
            }
            // Keep virtual filesystem mounts (proc, tmpfs, sysfs, devpts)
            if virtual_fs_types.contains(&mount_type) {
                return true;
            }
            // Strip bind mounts whose source is a HOST path (kubelet's
            // etc-hosts, hostname, resolv.conf, service account
            // tokens, hostPath volumes). Those host paths don't
            // exist inside the guest VM. The container rootfs is
            // already on virtiofs.
            //
            // CARVE-OUT: keep bind mounts whose source
            // has already been rewritten by the rewrite map above to
            // an in-VM path — anything under `/mnt/` (virtiofs-era
            // volume shares and the packed block-volume erofs image)
            // or `/run/k7d/` (block-path mounts: emptyDir guest
            // tmpfs, pushed etc-files, erofs rootfs/tools devices,
            // k7d ext4 disk volumes). runc inside the VM can and
            // should bind-mount from them into the container's
            // rootfs as kubelet asked. Without this carve-out the
            // strip pass would drop every kubelet volume right
            // after the rewrite pass put it in the right place.
            let src = m.get("source").and_then(|s| s.as_str()).unwrap_or_default();
            let is_in_vm_source = src.starts_with("/mnt/") || src.starts_with("/run/k7d/");
            let is_bind = mount_type.is_empty()
                || mount_type == "bind"
                || m.get("options")
                    .and_then(|o| o.as_array())
                    .is_some_and(|arr| {
                        arr.iter()
                            .any(|v| v.as_str().is_some_and(|s| s == "bind" || s == "rbind"))
                    });
            !is_bind || is_in_vm_source
        });
        if docker {
            insert_docker_mounts(mounts);
        }
        ensure_dev_shm(mounts);
    } else {
        let mut mounts = Vec::new();
        if docker {
            insert_docker_mounts(&mut mounts);
        }
        ensure_dev_shm(&mut mounts);
        spec["mounts"] = serde_json::Value::Array(mounts);
    }

    if docker {
        ensure_docker_host_env(&mut spec);
    }

    // Detect privileged from the CRI-expanded spec *before* we
    // mutate linux: kubelet omits maskedPaths/readonlyPaths and
    // grants CAP_SYS_ADMIN. The k7 runtime sets
    // `privileged_without_host_devices`, so CRI still emits a
    // devices deny-all (no host /dev); guest kubelet then dies on
    // /dev/kmsg (CHALLENGES #36 / #210).
    let privileged = oci_spec_is_privileged(&spec);
    if let Some(linux) = spec.get_mut("linux").and_then(|v| v.as_object_mut()) {
        // Host cgroup path; guest runc allocates its own.
        linux.remove("cgroupsPath");
        match linux.remove("resources") {
            Some(resources) => {
                linux.insert(
                    "resources".to_string(),
                    sanitize_guest_resources(resources, privileged)?,
                );
            }
            None if privileged => {
                linux.insert(
                    "resources".to_string(),
                    sanitize_guest_resources(serde_json::json!({}), privileged)?,
                );
            }
            None => {}
        }
    }

    // Guest kernel has no AppArmor/SELinux; applying a host profile
    // would make runc fail. Strip rather than invent a no-op.
    if let Some(process) = spec.get_mut("process").and_then(|v| v.as_object_mut()) {
        process.remove("apparmorProfile");
        process.remove("selinuxLabel");
    }
    if let Some(linux) = spec.get_mut("linux").and_then(|v| v.as_object_mut()) {
        linux.remove("mountLabel");
    }

    serde_json::to_string_pretty(&spec)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// Bind the docker socket **directory** and the RO payload after the
/// `/run` tmpfs (mount order matters — a bind before tmpfs is hidden).
/// k3s containerd CRI does not add a `/run` tmpfs (that was a dockerd
/// runtime default); inject one after `/proc` so later `/run/secrets`
/// mounts still overlay and the docker binds cannot be hidden.
/// CRI bind-mounts the host's `/dev/shm`. That source is not inside
/// the guest, so the strip pass drops it. Python's `multiprocessing`
/// then fails `SemLock` with `FileNotFoundError` and no path.
/// A private tmpfs is the mount runc would have created.
fn ensure_dev_shm(mounts: &mut Vec<serde_json::Value>) {
    let present = mounts
        .iter()
        .any(|m| m.get("destination").and_then(|d| d.as_str()) == Some("/dev/shm"));
    if present {
        return;
    }
    mounts.push(serde_json::json!({
        "destination": "/dev/shm",
        "type": "tmpfs",
        "source": "shm",
        "options": ["nosuid", "noexec", "nodev", "mode=1777", "size=65536k"]
    }));
}

fn insert_docker_mounts(mounts: &mut Vec<serde_json::Value>) {
    let run_idx = mounts.iter().position(|m| {
        m.get("destination").and_then(|d| d.as_str()) == Some("/run")
            && m.get("type").and_then(|t| t.as_str()) == Some("tmpfs")
    });
    let run_idx = if let Some(idx) = run_idx {
        idx
    } else {
        let insert_at = mounts
            .iter()
            .position(|m| m.get("destination").and_then(|d| d.as_str()) == Some("/proc"))
            .map_or(0, |i| i + 1);
        mounts.insert(
            insert_at,
            serde_json::json!({
                "destination": "/run",
                "type": "tmpfs",
                "source": "tmpfs",
                "options": ["nosuid", "strictatime", "mode=755", "size=65536k"]
            }),
        );
        insert_at
    };
    mounts.insert(
        run_idx + 1,
        serde_json::json!({
            "destination": GUEST_DOCKER_SOCK_DIR,
            "type": "bind",
            "source": GUEST_DOCKER_SOCK_DIR,
            "options": ["rbind", "rw", "rprivate"]
        }),
    );
    mounts.insert(
        run_idx + 2,
        serde_json::json!({
            "destination": GUEST_DOCKER_TOOLS_MOUNT,
            "type": "bind",
            "source": GUEST_DOCKER_TOOLS_MOUNT,
            "options": ["rbind", "ro", "rprivate"]
        }),
    );
}

/// Set `DOCKER_HOST` unless the user already did. Never marks the
/// container privileged.
fn ensure_docker_host_env(spec: &mut serde_json::Value) {
    const HOST: &str = "DOCKER_HOST=unix:///run/k7d/docker/docker.sock";
    let Some(process) = spec.get_mut("process").and_then(|v| v.as_object_mut()) else {
        spec["process"] = serde_json::json!({ "env": [HOST] });
        return;
    };
    match process.get_mut("env") {
        Some(serde_json::Value::Array(env)) => {
            let already = env.iter().any(|e| {
                e.as_str()
                    .is_some_and(|s| s == HOST || s.starts_with("DOCKER_HOST="))
            });
            if !already {
                env.push(serde_json::Value::String(HOST.into()));
            }
        }
        _ => {
            process.insert("env".into(), serde_json::json!([HOST]));
        }
    }
}

/// Keep CRI memory/cpu (and other) resource fields so
/// guest runc enforces per-container cgroup limits. Pass `devices`
/// through for unprivileged containers (CRI deny-all + runc's
/// implicit default node set). For privileged containers the k7
/// runtime's `privileged_without_host_devices` makes CRI emit the
/// same deny-all — that is *host* devices. Replace it with an
/// explicit `/dev/kmsg` allow (`1:11`) plus a guest allow-all so
/// in-guest kubelet can open kmsg without the shim deleting the
/// filter on every container (CHALLENGES #36 / #210). A missing
/// `devices` list on an unprivileged spec stays missing.
/// Drop swap fields/unified keys the no-swap guest kernel cannot
/// honour (CHALLENGES #54).
fn sanitize_guest_resources(
    resources: serde_json::Value,
    privileged: bool,
) -> std::io::Result<serde_json::Value> {
    let mut resources = match resources {
        serde_json::Value::Object(map) => map,
        other => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("linux.resources must be an object, got {other}"),
            ));
        }
    };
    // Structured OCI `memory.swap` maps to memory.swap.max — absent
    // when CONFIG_SWAP=n.
    if let Some(serde_json::Value::Object(mem)) = resources.get_mut("memory") {
        mem.remove("swap");
    }
    // CONFIG_CGROUP_HUGETLB=n: a zero limit (CRI-O emits one per host
    // page size) is what a hugetlb-less guest enforces anyway; a real
    // hugepages request cannot be served.
    if let Some(limits) = resources.remove("hugepageLimits") {
        let asks = limits.as_array().is_none_or(|a| {
            a.iter()
                .any(|l| l.get("limit").and_then(serde_json::Value::as_u64) != Some(0))
        });
        if asks {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("hugepages are not available in the k7 guest: {limits}"),
            ));
        }
    }
    let drop_unified = match resources.get_mut("unified") {
        Some(serde_json::Value::Object(unified)) => {
            for key in [
                "memory.swap.max",
                "memory.swap.high",
                "memory.zswap.max",
                "memory.zswap.writeback",
                // oom.group=1 kills every task in the container cgroup
                // on soft OOM (including an over-limit kubectl exec).
                // Without exit observation the shim never
                // publishes that death, so kubelet cannot restart and
                // the container stays Stopped. Default (process-level)
                // OOM still enforces memory.max; the main-process
                // hog test covers whole-container OOMKilled.
                "memory.oom.group",
            ] {
                unified.remove(key);
            }
            unified.is_empty()
        }
        _ => false,
    };
    if drop_unified {
        resources.remove("unified");
    }
    apply_guest_device_rules(&mut resources, privileged);
    Ok(serde_json::Value::Object(resources))
}

/// CRI-expanded privileged: no path masks and `CAP_SYS_ADMIN`.
fn oci_spec_is_privileged(spec: &serde_json::Value) -> bool {
    let linux = spec.get("linux");
    if linux.and_then(|l| l.get("maskedPaths")).is_some()
        || linux.and_then(|l| l.get("readonlyPaths")).is_some()
    {
        return false;
    }
    spec.pointer("/process/capabilities/bounding")
        .and_then(|v| v.as_array())
        .is_some_and(|caps| caps.iter().any(|c| c.as_str() == Some("CAP_SYS_ADMIN")))
}

fn linux_device_kmsg_allow() -> serde_json::Value {
    serde_json::json!({
        "allow": true,
        "type": "c",
        "major": 1,
        "minor": 11,
        "access": "rwm"
    })
}

fn linux_device_allow_all() -> serde_json::Value {
    serde_json::json!({ "allow": true, "access": "rwm" })
}

fn devices_is_wildcard_allow(rules: &[serde_json::Value]) -> bool {
    rules.iter().any(|rule| {
        rule.get("allow") == Some(&serde_json::Value::Bool(true))
            && rule.get("access").and_then(|a| a.as_str()) == Some("rwm")
            && rule.get("type").is_none()
            && rule.get("major").is_none()
            && rule.get("minor").is_none()
    })
}

fn devices_is_deny_all_only(rules: &[serde_json::Value]) -> bool {
    rules.len() == 1
        && rules[0].get("allow") == Some(&serde_json::Value::Bool(false))
        && rules[0].get("access").and_then(|a| a.as_str()) == Some("rwm")
        && rules[0].get("type").is_none()
        && rules[0].get("major").is_none()
}

fn is_kmsg_allow(rule: &serde_json::Value) -> bool {
    rule.get("allow") == Some(&serde_json::Value::Bool(true))
        && rule.get("type").and_then(|t| t.as_str()) == Some("c")
        && rule.get("major") == Some(&serde_json::json!(1))
        && rule.get("minor") == Some(&serde_json::json!(11))
}

/// Privileged + CRI deny-all (`privileged_without_host_devices`):
/// explicit `/dev/kmsg` allow plus a guest allow-all. Unprivileged
/// specs keep the CRI list untouched.
fn apply_guest_device_rules(
    resources: &mut serde_json::Map<String, serde_json::Value>,
    privileged: bool,
) {
    if !privileged {
        return;
    }
    let mut rules = match resources.get("devices") {
        Some(serde_json::Value::Array(arr)) => arr.clone(),
        None | Some(_) => Vec::new(),
    };
    if devices_is_deny_all_only(&rules) {
        rules.clear();
    }
    if !rules.iter().any(is_kmsg_allow) {
        rules.insert(0, linux_device_kmsg_allow());
    }
    if !devices_is_wildcard_allow(&rules) {
        rules.push(linux_device_allow_all());
    }
    resources.insert("devices".into(), serde_json::Value::Array(rules));
}

/// `runc --version` stdout includes a `libseccomp:` line when the
/// binary was linked against libseccomp. A static runc without it
/// is a build error — guest `linux.seccomp` would be rejected at
/// `runc run`, not silently dropped.
fn runc_version_has_libseccomp(stdout: &str) -> bool {
    stdout.lines().any(|line| {
        let line = line.trim();
        line.to_ascii_lowercase()
            .split_once(':')
            .is_some_and(|(k, v)| k.trim() == "libseccomp" && !v.trim().is_empty())
    })
}

/// Fail loud if `runc --version` does not report libseccomp.
fn assert_runc_links_libseccomp(runc: &Path) -> Result<(), String> {
    use std::io::Read;
    let err = |e: std::io::Error| format!("{} --version: {e}", runc.display());
    let mut child = std::process::Command::new(runc)
        .arg("--version")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .map_err(err)?;
    let mut raw = Vec::new();
    child
        .stdout
        .take()
        .ok_or_else(|| format!("{}: no stdout pipe", runc.display()))?
        .read_to_end(&mut raw)
        .map_err(err)?;
    let stdout = String::from_utf8_lossy(&raw);
    match child.wait() {
        Ok(status) if !status.success() => {
            return Err(format!(
                "{} --version failed ({status}): {stdout}",
                runc.display()
            ));
        }
        Err(e) => return Err(err(e)),
        Ok(_) => {}
    }
    if !runc_version_has_libseccomp(&stdout) {
        return Err(format!(
            "{} is a build error: `runc --version` has no libseccomp line \
             (guest seccomp would fail at runc run):\n{stdout}",
            runc.display()
        ));
    }
    Ok(())
}

/// Locate the static runc binary on the host for the guest tools
/// image (replaces the virtiofs
/// `/mnt/state/bin/runc` placement).
fn find_runc_binary() -> Option<PathBuf> {
    let candidates = [
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .map(|p| p.join("guest/rootfs/runc.amd64"))
            .unwrap_or_default(),
        std::path::PathBuf::from("/root/k7d/guest/rootfs/runc.amd64"),
        // Release install location (k7 Ansible playbook).
        std::path::PathBuf::from("/opt/k7d/runc.amd64"),
        std::path::PathBuf::from("/usr/bin/runc"),
        std::path::PathBuf::from("/usr/sbin/runc"),
    ];
    candidates.into_iter().find(|c| c.exists())
}

/// Build (or cache-hit) the "tools" erofs image carrying the static
/// runc, attached to every pod VM as a read-only virtio-blk device
/// mounted at [`GUEST_TOOLS_MOUNT`]. Content-walk keyed, so a runc
/// upgrade on the host produces a new image while running pods keep
/// theirs. Fail-loud: a pod without runc cannot start containers.
fn prepare_tools_image(cache_dir: &Path) -> Result<PathBuf, String> {
    let runc = find_runc_binary().ok_or(
        "runc binary not found on host (looked for guest/rootfs/runc.amd64, \
         /usr/bin/runc, /usr/sbin/runc) — container start would fail",
    )?;
    assert_runc_links_libseccomp(&runc)?;
    let staging = std::env::temp_dir().join(format!(
        "k7d-tools-stage-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&staging).map_err(|e| format!("create {}: {e}", staging.display()))?;
    let result = (|| {
        let dst = staging.join("runc");
        std::fs::copy(&runc, &dst).map_err(|e| format!("copy {} -> tools: {e}", runc.display()))?;
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("chmod tools runc: {e}"))?;
        }
        k7d::erofs::cached_erofs_image(cache_dir, &staging, None)
            .map_err(|e| format!("tools erofs image: {e}"))
    })();
    let _ = std::fs::remove_dir_all(&staging);
    result
}

/// Build (or cache-hit) the Docker payload erofs: static
/// dockerd/CLI/plugins/iptables, attached read-only at
/// [`GUEST_DOCKER_TOOLS_MOUNT`]. Content-walk keyed. Fail-loud if the
/// payload has not been built (`guest/docker/build.sh`).
fn prepare_docker_payload_image(cache_dir: &Path) -> Result<PathBuf, String> {
    let payload = find_docker_payload().ok_or(
        "docker payload not found (looked for guest/docker/payload, \
         /root/k7d/guest/docker/payload, /usr/local/share/k7d/docker) — \
         run guest/docker/build.sh",
    )?;
    if !payload.join("bin/dockerd").exists() {
        return Err(format!(
            "docker payload at {} is missing bin/dockerd",
            payload.display()
        ));
    }
    let net = k7d::config::GuestNetConfig::load()?;
    let staged = match &net.ca {
        None => {
            if !payload.join("etc/ssl/certs/ca-certificates.crt").is_file() {
                return Err(format!(
                    "docker payload at {} is missing etc/ssl/certs/ca-certificates.crt",
                    payload.display()
                ));
            }
            None
        }
        Some(ca) => {
            k7d::config::require_ca_file(ca)?;
            Some(stage_payload_with_ca(&payload, ca)?)
        }
    };
    let root = staged.as_deref().unwrap_or(payload.as_path());
    let cached = k7d::erofs::cached_erofs_image(cache_dir, root, None)
        .map_err(|e| format!("docker payload erofs image: {e}"));
    if let Some(dir) = &staged {
        let _ = std::fs::remove_dir_all(dir);
    }
    let cached = cached?;
    let key = cached
        .file_stem()
        .map_or_else(|| "payload".into(), |s| s.to_string_lossy().into_owned());
    let named = cache_dir.join(format!("docker-payload-{key}.erofs"));
    if !named.exists() {
        std::fs::hard_link(&cached, &named)
            .or_else(|_| std::fs::copy(&cached, &named).map(|_| ()))
            .map_err(|e| format!("name docker payload image {}: {e}", named.display()))?;
    }
    Ok(named)
}

fn find_docker_payload() -> Option<PathBuf> {
    let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(|r| r.join("guest/docker/payload"));
    let mut candidates = Vec::new();
    if let Some(w) = workspace {
        candidates.push(w);
    }
    candidates.push(PathBuf::from("/root/k7d/guest/docker/payload"));
    candidates.push(PathBuf::from("/usr/local/share/k7d/docker"));
    candidates
        .into_iter()
        .find(|c| c.join("bin/dockerd").is_file())
}

/// Configure the guest's eth0 / default route once its VM is up.
///
/// If the daemon moved this VM's TAP into a pod netns and
/// put a 10.200.0.1 gateway on the in-netns bridge, configure the
/// guest's eth0 with the matching `10.200.0.{2 + vm_index}` address
/// and a default route via that gateway (plus a pinned gateway ARP
/// entry — see the inline comment). Cluster-mode
/// pods (TAP on the shared host bridge) get the same eth0 identity
/// without the ARP pin.
///
/// Best-effort: log on failure and continue. `test_shim` (today)
/// doesn't need pod-IP-routed traffic to its pods so this can fail
/// without breaking the suite.
fn configure_guest_network(state: &mut SandboxState) {
    if state.pod_netns.is_some() {
        let guest_ip = format!("10.200.0.{}", 2 + state.vm_index.unwrap_or(0));
        if let Ok(agent) = state.agent_mut() {
            debug_log_cni(&format!(
                "Create: configuring guest eth0={guest_ip} gateway=10.200.0.1"
            ));
            if let Err(e) = agent.exec(&[
                "ifconfig",
                "eth0",
                &guest_ip,
                "netmask",
                "255.255.255.0",
                "up",
            ]) {
                debug_log_cni(&format!("Create: guest ifconfig eth0 failed: {e}"));
            } else if let Err(e) =
                agent.exec(&["ip", "route", "add", "default", "via", "10.200.0.1"])
            {
                debug_log_cni(&format!("Create: guest add default route failed: {e}"));
            } else if let Err(e) = agent.exec(&[
                "ip",
                "neigh",
                "replace",
                "10.200.0.1",
                "lladdr",
                "aa:bb:00:00:00:01",
                "dev",
                "eth0",
                "nud",
                "permanent",
            ]) {
                // Pin the gateway MAC. Without this the guest ARPs
                // for 10.200.0.1, the bridge floods the request, and
                // a stray pod on flannel's cni0 may reply first with
                // a wrong MAC — bridges then L2-forward the guest's
                // reply traffic out `eth0` instead of letting it
                // L3-route + SNAT. The bridge MAC is pinned in
                // create_bridge_in_netns; keep these in sync.
                debug_log_cni(&format!(
                    "Create: guest add static ARP for gateway failed: {e}"
                ));
            } else {
                debug_log_cni("Create: guest eth0 + default route + gateway ARP configured");
            }
        }
    } else if state.cluster_mode {
        // Cluster-mode pods skip the CNI attach (their TAP stays on
        // the shared host bridge), so nothing else gives the guest
        // its stable IP. 10.200.0.1 lives on the host bridge, which
        // also masquerades 10.200.0.0/24 egress. No static ARP pin
        // is needed: the gateway IP is the host bridge device
        // itself, so ARP resolves unambiguously.
        let guest_ip = format!("10.200.0.{}", 2 + state.vm_index.unwrap_or(0));
        if let Ok(agent) = state.agent_mut() {
            debug_log_cni(&format!(
                "Start: cluster-mode guest eth0={guest_ip} gateway=10.200.0.1"
            ));
            if let Err(e) = agent.exec(&[
                "ifconfig",
                "eth0",
                &guest_ip,
                "netmask",
                "255.255.255.0",
                "up",
            ]) {
                debug_log_cni(&format!(
                    "Start: cluster-mode guest ifconfig eth0 failed: {e}"
                ));
            } else if let Err(e) =
                agent.exec(&["ip", "route", "add", "default", "via", "10.200.0.1"])
            {
                debug_log_cni(&format!(
                    "Start: cluster-mode guest default route failed: {e}"
                ));
            } else {
                debug_log_cni("Start: cluster-mode guest eth0 + default route set");
            }
        }
    }
    if let Some(url) = state.docker_https_proxy.clone() {
        apply_docker_https_proxy(state, &url);
    }
}

/// Tell dockerd to pull through `url`, then restart it so the new
/// environment is the one the supervisor applies.
fn apply_docker_https_proxy(state: &mut SandboxState, url: &str) {
    if !url.starts_with("http://") && !url.starts_with("https://") {
        debug_log_cni(&format!("docker https proxy refused (not http): {url}"));
        return;
    }
    if url
        .chars()
        .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '/' | '_')))
    {
        debug_log_cni(&format!("docker https proxy refused (bad char): {url}"));
        return;
    }
    // dockerd is usually already up (it starts at boot, before this
    // exec). Its pidfile can lag the process, so match the process
    // name too. The supervisor respawns and re-reads the file.
    let script = format!(
        "mkdir -p /run/k7d/docker; printf '%s' '{url}' > /run/k7d/docker/https-proxy; \
         i=0; while [ \"$i\" -lt 25 ]; do \
           if pidof dockerd >/dev/null 2>&1; then kill $(pidof dockerd) || true; exit 0; fi; \
           if [ -s /run/k7d/docker/dockerd.pid ]; then kill \"$(cat /run/k7d/docker/dockerd.pid)\" || true; exit 0; fi; \
           i=$((i+1)); sleep 0.2; \
         done; exit 0"
    );
    if let Ok(agent) = state.agent_mut() {
        if let Err(e) = agent.exec(&["sh", "-c", &script]) {
            debug_log_cni(&format!("docker https proxy: {e}"));
        } else {
            debug_log_cni(&format!("docker https proxy {url}"));
        }
    }
}

/// Release a deleted container's claim on its rootfs
/// erofs key. The guest erofs mounts (boot rootfs devices and image
/// slots) are NEVER unmounted at container Delete — a live sibling
/// may still run from the same mount (same-image init + main), and an
/// assigned slot is immutable until VM teardown (fork backing-file
/// sharing). The agent only tears down the exited container's private
/// overlay (tmpfs upper), never the shared erofs lower. The refcount
/// makes that invariant checkable: fail loud if a still-referenced
/// key lost its device entry — Delete would be yanking a live
/// container's rootfs.
fn release_container_rootfs(state: &mut SandboxState, container_id: &str) -> Result<(), String> {
    let Some((key, remaining)) = state.release_rootfs_key(container_id) else {
        return Ok(()); // no rootfs recorded (pause task / failed Create)
    };
    let mount_live = state.rootfs_devices.iter().any(|d| d.key == key);
    if remaining > 0 && !mount_live {
        return Err(format!(
            "Delete {container_id}: rootfs erofs key {key} is still used by {remaining} \
             live container(s) but its guest mount is gone (refcount \
             invariant violated)"
        ));
    }
    debug_log_cni(&format!(
        "Delete {container_id}: released rootfs key {key} ({remaining} live user(s) \
         remain; guest erofs mount retained until VM teardown)"
    ));
    if let Err(e) = state.persist_block_state() {
        log::warn!("Delete {container_id}: persist block state: {e}");
    }
    Ok(())
}

/// The block-path workload `Create`.
///
/// 1. Resolve the container's rootfs into a cached erofs image and
///    attach it as a read-only virtio-blk device (dedup per image).
/// 2. Translate whitelisted etc-files to guest-tmpfs pushes, k7d
///    disk-volume binds to raw ext4 virtio-blk devices, and any
///    remaining hostPath / unsupported-PVC binds to the **explicit
///    virtiofs fallback** (slow-fork, loudly logged).
/// 3. Boot the VM on the first workload (the `pending_vm` config
///    from sandbox Create plus everything gathered above), connect
///    the agent, and configure the guest network.
/// 4. Push the etc-files and the fixed OCI bundle over vsock into
///    guest tmpfs (`/run/k7d/bundles/<id>/config.json`).
///
/// Fail-loud throughout: a pod must never reach Running without its
/// rootfs or volumes.
fn workload_create_block(
    state: &mut SandboxState,
    req: &api::CreateTaskRequest,
) -> Result<(), String> {
    let sandbox_id = state
        .sandbox_id
        .clone()
        .ok_or("workload Create before sandbox Create (no sandbox_id)")?;

    // Read + parse the workload's OCI config ONCE (fail-loud): an
    // unreadable/unparseable config.json must
    // NOT let the pod reach Running without its mounts.
    let src_config = Path::new(&req.bundle).join("config.json");
    let spec_data = std::fs::read_to_string(&src_config)
        .map_err(|e| format!("read {}: {e}", src_config.display()))?;
    let mut spec_val: serde_json::Value = serde_json::from_str(&spec_data)
        .map_err(|e| format!("parse {}: {e}", src_config.display()))?;
    alias_crio_container_name(&mut spec_val);

    log_container_scratch_placement(state, &req.id, &spec_val);

    let cache_dir = Path::new(k7d::erofs::DEFAULT_CACHE_DIR);
    let guest_root = prepare_rootfs_device(state, req, &spec_val, cache_dir)?;
    let etc_to_push = collect_etc_files(state, &spec_val);
    prepare_k7d_disks(state, &spec_val)?;
    prepare_ro_hostpath_images(state, &spec_val, cache_dir)?;
    prepare_hostpath_fallback(state, &sandbox_id, &spec_val)?;

    // First workload: submit the accumulated VmConfig to the daemon
    // and bring the guest up.
    if state.pending_vm.is_some() {
        boot_pending_vm(state)?;
    }
    if state.agent.is_none() {
        state.connect_agent()?;
    }

    push_etc_files(state, &etc_to_push)?;

    // Fix the OCI config for the guest (root.path -> erofs overlay,
    // volume sources -> in-VM paths, host-only mounts stripped) and
    // push the bundle over vsock into guest tmpfs.
    let rewrites = state.mount_rewrite_map();
    let fixed = fix_oci_config(spec_val, &rewrites, Some(&guest_root), state.docker)
        .map_err(|e| format!("fix OCI config for {}: {e}", req.id))?;
    // Host-side copy for debugging (best-effort — the guest copy is
    // the one runc consumes).
    if let Some(ref dir) = state.state_dir {
        let container_dir = dir.join("containers").join(&req.id);
        let _ = std::fs::create_dir_all(&container_dir);
        let _ = std::fs::write(container_dir.join("config.json"), &fixed);
    }
    let guest_config = format!("{GUEST_BUNDLES_BASE}/{}/config.json", req.id);
    state
        .agent_mut()?
        .write_file(&guest_config, fixed.as_bytes())
        .map_err(|e| format!("push bundle {guest_config}: {e}"))?;
    debug_log_cni(&format!(
        "Create: workload {} bundle pushed to {guest_config} (root.path={guest_root})",
        req.id
    ));

    state.persist_block_state()?;
    Ok(())
}

/// Say in the log which writable layer this container got.
///
/// The agent does the actual matching (it reads the container's
/// `io.kubernetes.cri.container-name` off the bundle and looks for a
/// mount of that name), so the shim cannot fail a mismatch: a name in
/// [`ANN_CONTAINER_SCRATCH_SIZE`] that belongs to no container in the
/// pod provisions an image nobody mounts, and the container the author
/// meant goes on sharing the pod scratch. Printing both the container's
/// name and the declared set makes that visible on the spot instead of
/// as an unexplained `ENOSPC` later.
fn log_container_scratch_placement(
    state: &SandboxState,
    container_id: &str,
    spec: &serde_json::Value,
) {
    if state.container_scratch.is_empty() {
        return;
    }
    let k8s_name = spec
        .pointer("/annotations")
        .and_then(|a| a.get(CRI_CONTAINER_NAME))
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    match state.container_scratch.get(k8s_name) {
        Some(size) => debug_log_cni(&format!(
            "Create: workload {container_id} ({k8s_name}) gets its own {} MiB writable image \
             ({ANN_CONTAINER_SCRATCH_SIZE})",
            size / (1024 * 1024)
        )),
        None => debug_log_cni(&format!(
            "Create: workload {container_id} ({k8s_name}) shares the pod scratch disk — \
             {ANN_CONTAINER_SCRATCH_SIZE} names {:?}, which does not include it",
            state.container_scratch.keys().collect::<Vec<_>>()
        )),
    }
}

/// Resolve the workload's container rootfs into a cached erofs image
/// and ensure it is attached to the pod VM as a read-only virtio-blk
/// device. Returns the guest mount point for the OCI `root.path`.
///
/// Image identity: the containerd overlayfs `lowerdir` chain when
/// present (stable per image on a node; the per-container upperdir
/// is empty at Create and deliberately excluded), else a SHA-256
/// content walk. Cache hits on the lowerdir key skip mounting the
/// snapshot entirely.
fn prepare_rootfs_device(
    state: &mut SandboxState,
    req: &api::CreateTaskRequest,
    spec: &serde_json::Value,
    cache_dir: &Path,
) -> Result<String, String> {
    let overlay_lower = req.rootfs.iter().find_map(|m| {
        if m.type_ == "overlay" {
            m.options.iter().find_map(|o| o.strip_prefix("lowerdir="))
        } else {
            None
        }
    });

    let image = if let Some(lower) = overlay_lower {
        let key = k7d::erofs::snapshot_cache_key(lower);
        let cached = cache_dir.join(format!("{key}.erofs"));
        if cached.exists() {
            log::info!(
                "rootfs erofs cache hit for {}: {}",
                req.id,
                cached.display()
            );
            cached
        } else {
            pack_mounted_rootfs(state, req, cache_dir, Some(&key))?
        }
    } else if !req.rootfs.is_empty() {
        // Non-overlay snapshotters (bind of a merged dir): the
        // source path is unique per container, so identity must be
        // a content walk.
        pack_mounted_rootfs(state, req, cache_dir, None)?
    } else {
        // No snapshotter mounts (direct-bundle callers, CRI-O): pack
        // the already-mounted image dir, content-walk keyed.
        let dir = unmounted_rootfs_dir(&req.bundle, spec);
        if !dir.is_dir() {
            return Err(format!(
                "no rootfs mounts and no {} — cannot resolve the container image",
                dir.display()
            ));
        }
        k7d::erofs::cached_erofs_image(cache_dir, &dir, None)
            .map_err(|e| format!("pack bundle rootfs: {e}"))?
    };

    let key = image
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("erofs image {} has no file stem", image.display()))?
        .to_string();

    if let Some(dev) = state.rootfs_devices.iter().find(|d| d.key == key) {
        let guest_mount = dev.guest_mount.clone();
        // A second container of the SAME image (e.g.
        // a main container after a same-image init) shares the mount —
        // record its claim so Delete of the other container knows the
        // mount is still live.
        state
            .container_rootfs_keys
            .insert(req.id.clone(), key.clone());
        return Ok(guest_mount);
    }
    if state.pending_vm.is_none() {
        // virtio-blk devices are boot-time declarations (userspace
        // MMIO, no hotplug), and the VM booted at the FIRST workload
        // Create. A later workload with a DISTINCT image attaches
        // through one of the spare image slots declared at sandbox
        // Create: fill the slot's backing file with
        // the erofs image, then have the agent mount it.
        let guest_mount = assign_image_slot(state, &key, &image, "erofs")?;
        state.rootfs_devices.push(RootfsDevice {
            key: key.clone(),
            guest_mount: guest_mount.clone(),
        });
        state.container_rootfs_keys.insert(req.id.clone(), key);
        return Ok(guest_mount);
    }
    let guest_mount = format!("{GUEST_ROOTFS_PREFIX}-{}", state.rootfs_devices.len());
    let cfg = state
        .pending_vm
        .as_mut()
        .ok_or("pending_vm vanished (checked above)")?;
    cfg.block_devices
        .push(k7d_proto::control::BlockDeviceConfig {
            host_path: image.to_string_lossy().into_owned(),
            readonly: true,
            guest_mount: Some(guest_mount.clone()),
            fstype: Some("erofs".to_string()),
        });
    state.rootfs_devices.push(RootfsDevice {
        key: key.clone(),
        guest_mount: guest_mount.clone(),
    });
    state.container_rootfs_keys.insert(req.id.clone(), key);
    Ok(guest_mount)
}

/// Declare `N` spare "image slot" virtio-blk devices
/// on the parked [`k7d_proto::control::VmConfig`] — RO, backed by per-pod
/// sparse files of fixed capacity, with **no** `guest_mount` (empty
/// slots must not appear in `k7d.blk=`; the agent would automount
/// garbage). The blk backend reads capacity from backing-file size at
/// boot, hence the up-front ftruncate. Count/size come from the
/// `k7d.katakate.org/image-slots` / `image-slot-size` pod annotations
/// (defaults 2 / 2 GiB); invalid values fail loud.
fn declare_image_slots(
    config: &mut k7d_proto::control::VmConfig,
    ann: &ShimAnnotations,
    state_dir: &Path,
) -> Result<Vec<ImageSlot>, String> {
    let count = match ann.image_slots.as_deref() {
        Some(raw) => raw
            .parse::<u32>()
            .map_err(|e| format!("invalid {ANN_IMAGE_SLOTS} {raw:?}: {e}"))?,
        None => {
            if config.docker.is_some() {
                DEFAULT_IMAGE_SLOTS_DOCKER
            } else {
                DEFAULT_IMAGE_SLOTS
            }
        }
    };
    let size = match ann.image_slot_size.as_deref() {
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|e| format!("invalid {ANN_IMAGE_SLOT_SIZE} {raw:?}: {e}"))?,
        None => DEFAULT_IMAGE_SLOT_SIZE,
    };
    if size == 0 || size % 512 != 0 {
        return Err(format!(
            "{ANN_IMAGE_SLOT_SIZE} must be a positive multiple of the 512-byte \
             sector size, got {size}"
        ));
    }
    // Pin-budget check at declaration time so the error can name the
    // annotation. The first workload Create appends more devices
    // (rootfs, k7d disks, RO hostPath images); the VMM re-checks the
    // final total at build.
    let declared = usize::from(config.vsock)
        + config.virtiofs.len()
        + config.block_devices.len()
        + usize::from(config.network.is_some())
        // The daemon appends the sandbox scratch device
        // and every per-container one after the devices declared here,
        // so they spend pins too.
        + usize::from(config.scratch_size_bytes.is_some())
        + config.container_scratch.len()
        // Named persistent disks are appended by the daemon too.
        + config.data_disks.len()
        // Docker graph scratch is appended last by the daemon; the
        // payload slot is already in `block_devices`.
        + usize::from(config.docker.is_some());
    if declared + count as usize > MMIO_DEVICE_BUDGET {
        return Err(format!(
            "{ANN_IMAGE_SLOTS}={count} exceeds the MMIO/PIC pin budget: {declared} \
             devices already declared, at most {MMIO_DEVICE_BUDGET} total"
        ));
    }
    let dir = state_dir.join("image-slots");
    std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let mut slots = Vec::with_capacity(count as usize);
    for i in 0..count {
        let device_index = config.block_devices.len();
        if device_index >= 26 {
            return Err(format!(
                "image slot {i} would be block device #{device_index} — the guest \
                 device namespace is vda..vdz (26)"
            ));
        }
        let backing = dir.join(format!("slot-{i}.img"));
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&backing)
            .map_err(|e| format!("create slot backing {}: {e}", backing.display()))?;
        f.set_len(size)
            .map_err(|e| format!("ftruncate slot backing {}: {e}", backing.display()))?;
        config
            .block_devices
            .push(k7d_proto::control::BlockDeviceConfig {
                host_path: backing.to_string_lossy().into_owned(),
                readonly: true,
                guest_mount: None,
                fstype: None,
            });
        slots.push(ImageSlot {
            device_index,
            backing: backing.to_string_lossy().into_owned(),
            key: None,
            guest_mount: None,
        });
    }
    Ok(slots)
}

/// Attach `image` to the RUNNING VM through a spare
/// image slot. The fill goes through the slot backing file's **same
/// inode** (open + FICLONE / `copy_file_range`, never rename — the blk
/// backend holds an fd from boot), then ftruncates back to slot
/// capacity so backend `pread`s past the image tail don't hit EOF.
/// The agent then `BLKFLSBUF`s + mounts the device. A slot's content
/// is immutable once assigned (RO erofs; a new image takes a new
/// slot), which keeps forked clones sharing backing files. Fail-loud
/// on exhaustion and oversized images, naming the annotation knobs.
fn assign_image_slot(
    state: &mut SandboxState,
    key: &str,
    image: &Path,
    fstype: &str,
) -> Result<String, String> {
    // Same image already riding a slot (e.g. a rootfs and a RO
    // hostPath resolving to the same erofs key): reuse the mount.
    if let Some(slot) = state
        .image_slots
        .iter()
        .find(|s| s.key.as_deref() == Some(key))
    {
        return slot
            .guest_mount
            .clone()
            .ok_or_else(|| format!("image slot for key {key} has no guest mount"));
    }
    let Some(pos) = state.image_slots.iter().position(|s| s.key.is_none()) else {
        let assigned: Vec<_> = state
            .image_slots
            .iter()
            .filter_map(|s| s.key.as_deref())
            .collect();
        return Err(format!(
            "no free image slot for erofs key {key} — all {} slots are assigned \
             ({assigned:?}). virtio-blk devices are boot-time declarations (no \
             hotplug); raise the {ANN_IMAGE_SLOTS} pod annotation (default \
             {DEFAULT_IMAGE_SLOTS}) to attach more distinct post-boot images.",
            state.image_slots.len()
        ));
    };
    let (device_index, backing) = {
        let slot = &state.image_slots[pos];
        (slot.device_index, PathBuf::from(&slot.backing))
    };
    let image_len = std::fs::metadata(image)
        .map_err(|e| format!("stat image {}: {e}", image.display()))?
        .len();
    let capacity = std::fs::metadata(&backing)
        .map_err(|e| format!("stat slot backing {}: {e}", backing.display()))?
        .len();
    if image_len > capacity {
        return Err(format!(
            "image {} ({image_len} bytes, erofs key {key}) exceeds the image-slot \
             capacity ({capacity} bytes) — raise the {ANN_IMAGE_SLOT_SIZE} pod \
             annotation",
            image.display()
        ));
    }
    clone_or_copy_into(image, &backing)?;
    // Restore the declared capacity: FICLONE / copy leave the file at
    // image size, but the guest saw a `capacity`-sized disk at boot.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&backing)
        .and_then(|f| f.set_len(capacity))
        .map_err(|e| format!("ftruncate {} back to {capacity}: {e}", backing.display()))?;

    // A Firecracker VM does not see the fill: the file it has open is
    // a link staged into its chroot at boot, and on a node whose erofs
    // cache and jail filesystems differ that link is a copy, not the
    // slot's own inode. Repoint the drive instead.
    if state.backend == k7d_proto::Backend::Firecracker {
        let vm_id = state
            .vm_id
            .clone()
            .ok_or("image slot fill on a Firecracker sandbox with no VM")?;
        let response = k7d_proto::control::Client::connect_env()
            .map_err(|e| format!("connect to k7d for update_drive: {e}"))?
            .call(&k7d_proto::control::Request::UpdateDrive {
                vm_id: vm_id.clone(),
                device_index,
                host_path: backing.to_string_lossy().into_owned(),
            })
            .map_err(|e| format!("update_drive({vm_id}, {device_index}): {e}"))?;
        match response {
            k7d_proto::control::Response::Ok => {}
            k7d_proto::control::Response::Error { message } => {
                return Err(format!("update_drive({vm_id}, {device_index}): {message}"))
            }
            other => return Err(format!("update_drive: unexpected response {other:?}")),
        }
    }

    let letter = u8::try_from(device_index)
        .ok()
        .filter(|i| *i < 26)
        .map(|i| char::from(b'a' + i))
        .ok_or_else(|| format!("image slot device index {device_index} out of vda..vdz"))?;
    let device = format!("vd{letter}");
    let guest_mount = format!("{GUEST_IMAGE_SLOT_PREFIX}-{pos}");
    if state.agent.is_none() {
        state.connect_agent()?;
    }
    state
        .agent_mut()?
        .mount_blk(&device, fstype, &guest_mount, true)
        .map_err(|e| format!("agent mount_blk {device} ({fstype}) at {guest_mount}: {e}"))?;

    let slot = &mut state.image_slots[pos];
    slot.key = Some(key.to_string());
    slot.guest_mount = Some(guest_mount.clone());
    log::info!(
        "image slot {pos} (dev {device}): {} -> {guest_mount} ({fstype} ro)",
        image.display()
    );
    state.persist_block_state()?;
    Ok(guest_mount)
}

/// Fill `dst`'s content from `src` **via the same inode**: FICLONE
/// (O(1) reflink on XFS/btrfs), then `copy_file_range`, then a plain
/// read/write copy (kernels ≥ 5.19 return `EXDEV` for cross-
/// filesystem `copy_file_range`, and the erofs cache and the slot
/// backing file usually live on different filesystems). Never a
/// rename — the blk backend's boot-time fd must observe the new bytes.
fn clone_or_copy_into(src: &Path, dst: &Path) -> Result<(), String> {
    use std::io::Seek;
    use std::os::fd::AsRawFd;
    let mut src_file =
        std::fs::File::open(src).map_err(|e| format!("open {}: {e}", src.display()))?;
    let mut dst_file = std::fs::OpenOptions::new()
        .write(true)
        .open(dst)
        .map_err(|e| format!("open {}: {e}", dst.display()))?;
    // SAFETY: both fds are valid for the duration of the call; FICLONE
    // takes the source fd as its integer argument.
    let rc = unsafe { libc::ioctl(dst_file.as_raw_fd(), libc::FICLONE, src_file.as_raw_fd()) };
    if rc == 0 {
        return Ok(());
    }
    log::debug!(
        "FICLONE {} -> {}: {}; falling back to copy_file_range",
        src.display(),
        dst.display(),
        std::io::Error::last_os_error()
    );
    let len = src_file
        .metadata()
        .map_err(|e| format!("stat {}: {e}", src.display()))?
        .len();
    let mut off_in: libc::loff_t = 0;
    let mut off_out: libc::loff_t = 0;
    while (off_in as u64) < len {
        let remaining = (len - off_in as u64) as usize;
        // SAFETY: fds are valid; the offset pointers outlive the call
        // and are advanced by the kernel.
        let n = unsafe {
            libc::copy_file_range(
                src_file.as_raw_fd(),
                &raw mut off_in,
                dst_file.as_raw_fd(),
                &raw mut off_out,
                remaining,
                0,
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if off_in == 0
                && matches!(
                    err.raw_os_error(),
                    Some(libc::EXDEV | libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP)
                )
            {
                // Cross-filesystem / unsupported: plain read/write copy.
                log::debug!(
                    "copy_file_range {} -> {}: {err}; falling back to read/write copy",
                    src.display(),
                    dst.display()
                );
                dst_file
                    .rewind()
                    .map_err(|e| format!("rewind {}: {e}", dst.display()))?;
                std::io::copy(&mut src_file, &mut dst_file)
                    .map_err(|e| format!("copy {} -> {}: {e}", src.display(), dst.display()))?;
                return Ok(());
            }
            return Err(format!(
                "copy_file_range {} -> {} at offset {off_in}: {err}",
                src.display(),
                dst.display()
            ));
        }
        if n == 0 {
            return Err(format!(
                "copy_file_range {} -> {}: premature EOF at offset {off_in} of {len}",
                src.display(),
                dst.display()
            ));
        }
    }
    Ok(())
}

/// Mount the containerd-provided rootfs (overlayfs) at a scratch
/// point under the sandbox state dir, pack it into a cached erofs
/// image, and unmount. The mount exists only for the pack — the
/// guest never sees it.
fn pack_mounted_rootfs(
    state: &SandboxState,
    req: &api::CreateTaskRequest,
    cache_dir: &Path,
    digest: Option<&str>,
) -> Result<PathBuf, String> {
    let state_dir = state
        .state_dir
        .as_ref()
        .ok_or("no state_dir for rootfs packing")?;
    let target = state_dir.join("containers").join(&req.id).join("rootfs");
    std::fs::create_dir_all(&target).map_err(|e| format!("create {}: {e}", target.display()))?;
    mount_rootfs(&req.rootfs, &target)?;
    let result = k7d::erofs::cached_erofs_image(cache_dir, &target, digest)
        .map_err(|e| format!("pack rootfs erofs: {e}"));
    let umount = std::process::Command::new("umount").arg(&target).status();
    if let Ok(s) = umount {
        if !s.success() {
            log::warn!("umount {} after erofs pack: exit {s}", target.display());
        }
    }
    result
}

/// Whitelisted etc-files (`/etc/{resolv.conf,hosts,hostname}`): the
/// kubelet/CRI-generated host sources are read here and pushed into
/// guest tmpfs over vsock after the VM is up (the block-path
/// replacement for the virtiofs etc-file binds). Returns the
/// `(host, guest)` pairs to push; the rewrite-map entries are added
/// immediately so `fix_oci_config` translates the mounts.
fn collect_etc_files(state: &mut SandboxState, spec: &serde_json::Value) -> Vec<(String, String)> {
    let mut to_push = Vec::new();
    let Some(mounts) = spec.get("mounts").and_then(|m| m.as_array()) else {
        return to_push;
    };
    for mount in mounts {
        let dst = mount
            .get("destination")
            .and_then(|d| d.as_str())
            .unwrap_or_default();
        if !k7d::volumes::ETC_FILE_WHITELIST.contains(&dst) {
            continue;
        }
        let src = mount
            .get("source")
            .and_then(|s| s.as_str())
            .unwrap_or_default();
        if src.is_empty() || !Path::new(src).is_file() {
            continue;
        }
        let leaf = dst.rsplit('/').next().unwrap_or("etc-file");
        // Deterministic per host source, so workloads of the same
        // pod (and shim restarts) agree on the guest path.
        let hash = k7d::erofs::snapshot_cache_key(src);
        let guest = format!("{GUEST_ETC_BASE}/{}-{leaf}", &hash[5..17]);
        state
            .rewrites
            .insert(PathBuf::from(src), PathBuf::from(&guest), true);
        to_push.push((src.to_string(), guest));
    }
    to_push
}

/// Push collected etc-files into guest tmpfs (idempotent across the
/// pod's workloads via [`SandboxState::etc_pushed`]). Fail-loud: a
/// pod without its `/etc/resolv.conf` has broken DNS in ways that
/// are painful to diagnose later.
fn push_etc_files(state: &mut SandboxState, to_push: &[(String, String)]) -> Result<(), String> {
    let net = k7d::config::GuestNetConfig::load()?;
    if state.docker {
        if let Some(url) = &net.mirror {
            let body = docker_registry_mirror_config(url);
            state
                .agent_mut()?
                .write_file("/etc/docker/daemon.json", body.as_bytes())
                .map_err(|e| format!("push docker registry mirror: {e}"))?;
            debug_log_cni(&format!("Create: docker registry mirror {url}"));
        }
    }
    for (host, guest) in to_push {
        if state.etc_pushed.get(host) == Some(guest) {
            continue;
        }
        let data =
            std::fs::read(host).map_err(|e| format!("read etc-file {host} for push: {e}"))?;
        state
            .agent_mut()?
            .write_file(guest, &data)
            .map_err(|e| format!("push etc-file {host} -> {guest}: {e}"))?;
        state.etc_pushed.insert(host.clone(), guest.clone());
        debug_log_cni(&format!("Create: pushed etc-file {host} -> {guest}"));
        if state.docker {
            let leaf = guest.rsplit('/').next().unwrap_or("");
            let name = leaf.rsplit_once('-').map_or(leaf, |(_, n)| n);
            let guest_etc = match name {
                "resolv.conf" => Some("/etc/resolv.conf"),
                "hosts" => Some("/etc/hosts"),
                "hostname" => Some("/etc/hostname"),
                _ => None,
            };
            if let Some(path) = guest_etc {
                let payload = if path == "/etc/resolv.conf" {
                    guest_dockerd_resolv(&data, &net.dns)
                } else {
                    data.clone()
                };
                state
                    .agent_mut()?
                    .write_file(path, &payload)
                    .map_err(|e| format!("push docker guest {path} from {host}: {e}"))?;
                debug_log_cni(&format!(
                    "Create: docker planted {path} from {host} so dockerd can resolve"
                ));
            }
        }
    }
    if state.docker
        && !state.etc_pushed.values().any(|g| {
            g.rsplit('/')
                .next()
                .is_some_and(|l| l.ends_with("resolv.conf"))
        })
    {
        return Err(
            "docker pod OCI spec has no /etc/resolv.conf; dockerd would default to [::1]:53".into(),
        );
    }
    Ok(())
}

/// Dockerd lives in the guest root netns. CRI resolv.conf points at
/// `ClusterIP` (10.43.0.10 on k3s); after dockerd installs nft/iptables
/// that address is `network is unreachable` from guest root. Keep
/// search/options and use `dns` (the published resolvers; unset is
/// [`k7d::config::DEFAULT_GUEST_DNS`]).
fn guest_dockerd_resolv(cri: &[u8], dns: &[String]) -> Vec<u8> {
    let mut out = String::new();
    for line in String::from_utf8_lossy(cri).lines() {
        if line.trim_start().starts_with("nameserver ") {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    for ns in dns {
        out.push_str("nameserver ");
        out.push_str(ns);
        out.push('\n');
    }
    out.into_bytes()
}

/// dockerd's config file. One mirror, no other keys, so an unset
/// mirror leaves the file absent and pulls stay direct.
fn docker_registry_mirror_config(url: &str) -> String {
    format!("{{\"registry-mirrors\":[\"{url}\"]}}\n")
}

/// Copy of `payload` whose `etc/ssl/certs/ca-certificates.crt` is `ca`.
/// The payload tree itself is not modified. The returned directory is
/// the caller's to delete.
fn stage_payload_with_ca(payload: &Path, ca: &Path) -> Result<PathBuf, String> {
    let staging = std::env::temp_dir().join(format!(
        "k7d-docker-ca-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let result = (|| {
        mirror_tree(payload, &staging)?;
        let dest = staging.join("etc/ssl/certs/ca-certificates.crt");
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        // A hardlink of the payload CA would overwrite that file if we
        // copied onto it. Remove first so the operator bundle is a new inode.
        if dest.symlink_metadata().is_ok() {
            std::fs::remove_file(&dest).map_err(|e| format!("remove {}: {e}", dest.display()))?;
        }
        std::fs::copy(ca, &dest).map_err(|e| {
            format!(
                "install K7D_GUEST_CA {} -> {}: {e}",
                ca.display(),
                dest.display()
            )
        })?;
        Ok(staging.clone())
    })();
    if result.is_err() {
        let _ = std::fs::remove_dir_all(&staging);
    }
    result
}

fn mirror_tree(src: &Path, dst: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
    for ent in std::fs::read_dir(src).map_err(|e| format!("read {}: {e}", src.display()))? {
        let ent = ent.map_err(|e| format!("read {}: {e}", src.display()))?;
        let from = ent.path();
        let to = dst.join(ent.file_name());
        let ft = ent
            .file_type()
            .map_err(|e| format!("type {}: {e}", from.display()))?;
        if ft.is_dir() {
            mirror_tree(&from, &to)?;
        } else if ft.is_symlink() {
            let target = std::fs::read_link(&from)
                .map_err(|e| format!("readlink {}: {e}", from.display()))?;
            std::os::unix::fs::symlink(&target, &to)
                .map_err(|e| format!("symlink {}: {e}", to.display()))?;
        } else if std::fs::hard_link(&from, &to).is_err() {
            std::fs::copy(&from, &to)
                .map_err(|e| format!("copy {} -> {}: {e}", from.display(), to.display()))?;
        }
    }
    Ok(())
}

/// k7d-provisioned RWO disk volumes (static
/// provisioning): a bind mount whose source is a direct child of
/// `/var/lib/k7d/disks/` opts into a raw ext4 image on the reflink
/// loopback XFS, attached read-write as a virtio-blk device. The
/// image (`<name>.img`, [`K7D_DISK_DEFAULT_SIZE`], sparse) outlives
/// the pod — a restart reattaches it with data intact.
fn prepare_k7d_disks(state: &mut SandboxState, spec: &serde_json::Value) -> Result<(), String> {
    let Some(mounts) = spec.get("mounts").and_then(|m| m.as_array()) else {
        return Ok(());
    };
    let disks_prefix = format!("{}/", k7d::disks::DISKS_DIR);
    for mount in mounts {
        let src = mount
            .get("source")
            .and_then(|s| s.as_str())
            .unwrap_or_default();
        let Some(name) = src.strip_prefix(&disks_prefix) else {
            continue;
        };
        if name.is_empty() || name.contains('/') {
            return Err(format!(
                "k7d disk volume source {src} must be a direct child of {}",
                k7d::disks::DISKS_DIR
            ));
        }
        if state.rewrites.translate(Path::new(src)).is_some() {
            continue; // already wired by an earlier workload
        }
        let image = k7d::disks::ensure_ext4_volume(
            Path::new(k7d::disks::DISKS_DIR),
            &format!("{name}.img"),
            K7D_DISK_DEFAULT_SIZE,
        )
        .map_err(|e| format!("k7d disk volume {name}: {e}"))?;
        let guest = format!("{GUEST_DISKS_BASE}/{name}");
        let Some(cfg) = state.pending_vm.as_mut() else {
            return Err(format!(
                "k7d disk volume {src} appeared after the VM booted — virtio-blk \
                 devices are boot-time declarations (no hotplug) and the spare \
                 image slots are RO-only; mount the volume in the \
                 pod's first container"
            ));
        };
        cfg.block_devices
            .push(k7d_proto::control::BlockDeviceConfig {
                host_path: image.to_string_lossy().into_owned(),
                readonly: false,
                guest_mount: Some(guest.clone()),
                fstype: Some("ext4".to_string()),
            });
        state
            .rewrites
            .insert(PathBuf::from(src), PathBuf::from(&guest), false);
        log::info!("k7d disk volume {name}: {src} -> {guest} (rw ext4)");
    }
    Ok(())
}

/// Route `readOnly: true` hostPath mounts onto the
/// block path — pack the host dir (or a staging dir holding the host
/// file) into a cached erofs image (`cached_erofs_image`, content-walk
/// key) and attach it as one more RO virtio-blk device, rewriting the
/// mount like the packed kubelet-volume image. The pod then carries
/// zero virtiofs shares for RO hostPaths and stays on the `CoW`
/// fast-fork path (this is what puts the inner-k3s airgap dir — the
/// last virtiofs share on cluster pods — onto the block path).
///
/// Gate: only `ro` mounts whose source is a regular file or directory
/// qualify. RW hostPath and special files (sockets, devices) fall
/// through untouched to the virtiofs fallback, which preserves live
/// host-dir semantics. The trade the gate encodes: an erofs image is
/// a **snapshot at pod create** — later host-side writes are not
/// visible in-guest (virtiofs was live). RO consumers that need
/// liveness must use RW hostPath (explicitly slow-fork).
fn prepare_ro_hostpath_images(
    state: &mut SandboxState,
    spec: &serde_json::Value,
    cache_dir: &Path,
) -> Result<(), String> {
    // Never mix routes: once the pod is on the virtiofs fallback,
    // its shares are live and later RO binds appear in-guest for
    // free — adding erofs devices post-boot is impossible anyway
    // (boot-time declarations).
    if state.pod_volumes.is_some() {
        return Ok(());
    }
    let mounts = k7d::volumes::hostpath_mounts_for_workload(spec, &state.rewrites)
        .map_err(|e| format!("enumerate hostPath mounts: {e}"))?;
    for m in mounts {
        if !m.readonly {
            continue;
        }
        let src = m.source;
        let meta = std::fs::metadata(&src).map_err(|e| format!("stat {}: {e}", src.display()))?;
        let is_file = meta.is_file();
        if !is_file && !meta.is_dir() {
            // Sockets / devices / FIFOs cannot ride an erofs image —
            // leave them for the virtiofs fallback.
            continue;
        }

        // Files are packed via a staging dir holding a copy (mkfs.erofs
        // takes a directory); the mount rewrite then points at the file
        // inside the image's guest mount.
        let (pack_dir, file_name) = if is_file {
            let state_dir = state
                .state_dir
                .as_ref()
                .ok_or("no state_dir for RO hostPath file staging")?;
            let name = src
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| format!("RO hostPath file {} has no UTF-8 name", src.display()))?
                .to_string();
            let staging = state_dir
                .join("hostpath-pack")
                .join(k7d::erofs::snapshot_cache_key(&src.to_string_lossy()));
            std::fs::create_dir_all(&staging)
                .map_err(|e| format!("create {}: {e}", staging.display()))?;
            std::fs::copy(&src, staging.join(&name))
                .map_err(|e| format!("stage {} for erofs pack: {e}", src.display()))?;
            (staging, Some(name))
        } else {
            (src.clone(), None)
        };

        let image = k7d::erofs::cached_erofs_image(cache_dir, &pack_dir, None)
            .map_err(|e| format!("pack RO hostPath {} as erofs: {e}", src.display()))?;
        let key = image
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("erofs image {} has no file stem", image.display()))?
            .to_string();

        let guest_mount = if let Some(dev) = state.hostpath_devices.iter().find(|d| d.key == key) {
            dev.guest_mount.clone()
        } else if state.pending_vm.is_none() {
            // RO hostPath declared after the VM booted
            // rides a spare image slot — the same mechanism as a
            // post-boot distinct container image.
            let guest_mount = assign_image_slot(state, &key, &image, "erofs")?;
            state.hostpath_devices.push(RootfsDevice {
                key,
                guest_mount: guest_mount.clone(),
            });
            guest_mount
        } else {
            let guest_mount = format!("{GUEST_HOSTPATH_PREFIX}-{}", state.hostpath_devices.len());
            let cfg = state
                .pending_vm
                .as_mut()
                .ok_or("pending_vm vanished (checked above)")?;
            cfg.block_devices
                .push(k7d_proto::control::BlockDeviceConfig {
                    host_path: image.to_string_lossy().into_owned(),
                    readonly: true,
                    guest_mount: Some(guest_mount.clone()),
                    fstype: Some("erofs".to_string()),
                });
            state.hostpath_devices.push(RootfsDevice {
                key,
                guest_mount: guest_mount.clone(),
            });
            guest_mount
        };

        let in_vm = match file_name {
            Some(ref name) => format!("{guest_mount}/{name}"),
            None => guest_mount.clone(),
        };
        state
            .rewrites
            .insert(src.clone(), PathBuf::from(&in_vm), true);
        log::info!(
            "RO hostPath on block path: {} -> {in_vm} (erofs image {})",
            src.display(),
            image.display()
        );
        debug_log_cni(&format!(
            "Create: RO hostPath {} -> {in_vm} (erofs on virtio-blk)",
            src.display()
        ));
    }
    Ok(())
}

/// The **explicit virtiofs fallback**: hostPath
/// volumes and PVC plugins the block path does not support stay on
/// virtiofs — the pod is thereby marked slow-fork by the daemon
/// (virtiofs shares force a full-copy fork, `allow_slow_fork()`)
/// and the shim logs which volume forced it. Everything the block
/// path already handles (kubelet RO volumes, emptyDir, etc-files,
/// k7d disks, RO hostPath erofs images —) is
/// pre-seeded into the probe's rewrite map so only genuinely
/// unsupported binds (RW hostPath, special files) trigger the
/// fallback.
fn prepare_hostpath_fallback(
    state: &mut SandboxState,
    sandbox_id: &str,
    spec: &serde_json::Value,
) -> Result<(), String> {
    if k7d::volumes::virtiofs_fallback_denied()? {
        return Err(k7d::volumes::DENY_VIRTIOFS_FALLBACK_MSG.to_string());
    }
    if let Some(ref mut pv) = state.pod_volumes {
        // Shares already attached at boot: the share roots are live
        // virtiofs directories, so new binds under them appear in
        // the guest immediately.
        pv.rewrites.merge(&state.rewrites);
        let before = pv.rewrites.len();
        pv.add_hostpath_mounts_for_workload(spec)
            .map_err(|e| format!("virtiofs-fallback hostPath wiring: {e}"))?;
        if pv.rewrites.len() > before {
            log::warn!(
                "virtiofs fallback: workload added {} hostPath bind(s) to the \
                 already-attached fallback shares",
                pv.rewrites.len() - before
            );
        }
        return Ok(());
    }

    // Probe: would this workload leave any bind the block path can't
    // serve? Seed with everything already handled so only leftovers
    // count.
    let mut pv = k7d::volumes::PodVolumes::prepare(None, sandbox_id)
        .map_err(|e| format!("virtiofs-fallback scratch tree: {e}"))?
        .with_vm_mounts(FALLBACK_MOUNT_RO, FALLBACK_MOUNT_RW);
    pv.rewrites.merge(&state.rewrites);
    let baseline = pv.rewrites.len();
    let sources: Vec<String> = k7d::volumes::hostpath_mounts_for_workload(spec, &pv.rewrites)
        .map_err(|e| format!("virtiofs-fallback hostPath wiring: {e}"))?
        .iter()
        .map(|m| m.source.display().to_string())
        .collect();
    pv.add_hostpath_mounts_for_workload(spec)
        .map_err(|e| format!("virtiofs-fallback hostPath wiring: {e}"))?;
    if pv.rewrites.len() == baseline {
        // No fallback needed — drop the scratch tree again.
        pv.cleanup();
        return Ok(());
    }

    // A Firecracker VM has no vhost-user-fs device, and never will.
    // Refusing here rather than letting `create_vm` reject the share
    // keeps the failure at the volume that caused it.
    if state.backend == k7d_proto::Backend::Firecracker {
        pv.cleanup();
        return Err(format!(
            "{} (backend firecracker has no virtiofs): {sources:?}",
            k7d::volumes::DENY_VIRTIOFS_FALLBACK_MSG
        ));
    }

    let Some(cfg) = state.pending_vm.as_mut() else {
        return Err(
            "hostPath volume(s) appeared after the VM booted share-less — virtiofs \
             shares are boot-time declarations; mount the hostPath in the pod's \
             first container"
                .to_string(),
        );
    };
    let added = pv.rewrites.len() - baseline;
    log::warn!(
        "virtiofs FALLBACK for sandbox {sandbox_id}: {added} hostPath / unsupported-PVC \
         bind(s) cannot ride the block path — attaching {FALLBACK_MOUNT_RO} + \
         {FALLBACK_MOUNT_RW} virtiofs shares; this pod will SLOW-FORK (full memory \
         copy) because virtiofs sessions cannot be CoW-forked"
    );
    debug_log_cni(&format!(
        "Create: virtiofs fallback for {sandbox_id} ({added} hostPath bind(s)) — slow-fork: \
         {sources:?}"
    ));
    cfg.virtiofs.push(k7d_proto::control::ShareConfig {
        host_dir: pv.host_volumes_ro.to_string_lossy().into_owned(),
        guest_mount: FALLBACK_MOUNT_RO.to_string(),
        readonly: true,
    });
    cfg.virtiofs.push(k7d_proto::control::ShareConfig {
        host_dir: pv.host_volumes_rw.to_string_lossy().into_owned(),
        guest_mount: FALLBACK_MOUNT_RW.to_string(),
        readonly: false,
    });
    state.pod_volumes = Some(pv);
    Ok(())
}

/// Submit the sandbox's parked `VmConfig` to the k7d daemon (which
/// owns KVM, guest memory, vsock, and the network
/// attachment), record the returned identity, dial the agent, and
/// configure the guest network. `pending_vm` is consumed only on
/// success so a kubelet retry of a failed Create replays cleanly.
fn boot_pending_vm(state: &mut SandboxState) -> Result<(), String> {
    let config = state
        .pending_vm
        .clone()
        .ok_or("boot_pending_vm without a pending VmConfig")?;
    let pod_netns = config
        .network
        .as_ref()
        .and_then(|n| n.pod_netns.clone())
        .map(PathBuf::from);
    debug_log_cni(&format!(
        "Create: booting deferred VM (virtiofs={}, block_devices={}, guest_dirs={})",
        config.virtiofs.len(),
        config.block_devices.len(),
        config.guest_dirs.len()
    ));

    let mut daemon = k7d_proto::control::Client::connect_env().map_err(|e| {
        format!(
            "connect to k7d daemon at {}: {e} — is the k7d daemon running?",
            k7d_proto::control::socket_path_from_env()
        )
    })?;
    let created = daemon.call(&k7d_proto::control::Request::CreateVm { config })?;
    let (vm_id, agent_endpoint, vm_index, pod_netns_attached) = match created {
        k7d_proto::control::Response::VmCreated {
            vm_id,
            guest_cid: _,
            vm_index,
            pod_netns_attached,
            pooled: _,
            agent_endpoint,
        } => {
            // No fallback to `guest_cid`: a daemon that did not say how
            // to reach the agent may have booted the VM on a backend
            // this shim would then dial the wrong way, and dialling a
            // stale CID reaches somebody else's VM.
            let endpoint = agent_endpoint
                .ok_or_else(|| format!("k7d create_vm returned no agent_endpoint for {vm_id}"))?;
            (vm_id, endpoint, vm_index, pod_netns_attached)
        }
        k7d_proto::control::Response::Error { message } => {
            return Err(format!("k7d create_vm: {message}"));
        }
        other => {
            return Err(format!("unexpected k7d create_vm response: {other:?}"));
        }
    };
    debug_log_cni(&format!(
        "Create: daemon vm_id={vm_id} agent={agent_endpoint:?} vm_index={vm_index:?} \
         pod_netns_attached={pod_netns_attached}"
    ));
    state.vm_id = Some(vm_id);
    state.agent_endpoint = Some(agent_endpoint);
    state.vm_index = vm_index;
    state.pod_netns = if pod_netns_attached { pod_netns } else { None };
    state.pending_vm = None;

    state.connect_agent()?;
    if state.docker {
        match state.agent_mut()?.ping() {
            Ok(pong) => debug_log_cni(&format!("Create: docker Pong.services={:?}", pong.services)),
            Err(e) => debug_log_cni(&format!("Create: docker ping failed: {e}")),
        }
    }
    configure_guest_network(state);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Clears `K7D_GUEST_*` for one test and puts the previous values back.
    struct GuestEnv {
        prev: Vec<(&'static str, Option<String>)>,
    }

    impl GuestEnv {
        fn unset() -> Self {
            let keys = ["K7D_GUEST_DNS", "K7D_GUEST_MIRROR", "K7D_GUEST_CA"];
            let prev = keys
                .iter()
                .map(|key| (*key, std::env::var(key).ok()))
                .collect();
            for key in keys {
                std::env::remove_var(key);
            }
            Self { prev }
        }
    }

    impl Drop for GuestEnv {
        fn drop(&mut self) {
            for (key, value) in &self.prev {
                match value {
                    Some(val) => std::env::set_var(key, val),
                    None => std::env::remove_var(key),
                }
            }
        }
    }

    #[test]
    fn frozen_exec_passes_liveness_and_fails_readiness() {
        let live = vec![vec!["/bin/true".to_string()]];
        let ready = vec![vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "echo ready".to_string(),
        ]];
        assert_eq!(frozen_exec_code(&["/bin/true".into()], &live, &ready), 0);
        assert_eq!(
            frozen_exec_code(
                &["/bin/sh".into(), "-c".into(), "echo ready".into()],
                &live,
                &ready
            ),
            1
        );
        assert_eq!(
            frozen_exec_code(&["echo".into(), "hello".into()], &live, &ready),
            1
        );
        assert_eq!(
            frozen_exec_code(&["echo".into(), "hello".into()], &[], &[]),
            0
        );
    }

    fn slot_ann(slots: Option<&str>, size: Option<&str>) -> ShimAnnotations {
        ShimAnnotations {
            image_slots: slots.map(str::to_string),
            image_slot_size: size.map(str::to_string),
            ..Default::default()
        }
    }

    fn backend_ann(handler: Option<&str>, backend: Option<&str>) -> ShimAnnotations {
        ShimAnnotations {
            runtime_handler: handler.map(str::to_string),
            backend: backend.map(str::to_string),
            ..Default::default()
        }
    }

    #[test]
    fn k7_fc_handler_selects_firecracker_without_annotation() {
        assert_eq!(
            resolve_backend(&backend_ann(Some("k7-fc"), None), None).unwrap(),
            k7d_proto::Backend::Firecracker
        );
    }

    fn bundle_with_spec(tag: &str, spec: &serde_json::Value) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("k7d-crio-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config.json"), spec.to_string()).unwrap();
        dir
    }

    #[test]
    fn resume_annotation_routes_sandbox_create_to_a_snapshot_fork() {
        let bundle = bundle_with_spec(
            "fork-snap",
            &serde_json::json!({ "annotations": {
                "io.kubernetes.cri.container-type": "sandbox",
                "k7.katakate.org/resume": "snap-caadba35255eadea",
            }}),
        );
        let ann = annotations_from_spec(bundle.to_str().unwrap());
        let _ = std::fs::remove_dir_all(&bundle);
        assert!(has_fork_source(&ann), "a resume pod must not cold-boot");
        assert_eq!(
            fork_source(&ann).unwrap(),
            ForkSource::Snapshot("snap-caadba35255eadea".into())
        );

        let live = ShimAnnotations {
            fork_source_vm: Some("sb-src".into()),
            fork_source_cluster: Some("c1".into()),
            ..Default::default()
        };
        assert_eq!(
            fork_source(&live).unwrap(),
            ForkSource::Sandbox {
                sandbox: "sb-src".into(),
                cluster: "c1".into()
            }
        );
        let two = ShimAnnotations {
            resume: Some("snap-aa".into()),
            ..live.clone()
        };
        let e = fork_source(&two).unwrap_err();
        assert!(
            e.contains(ANN_RESUME) && e.contains(ANN_FORK_SOURCE_VM),
            "{e}"
        );
        let cluster = ShimAnnotations {
            resume: Some("snap-aa".into()),
            cluster_id: Some("c1".into()),
            ..Default::default()
        };
        let e = fork_source(&cluster).unwrap_err();
        assert!(e.contains(ANN_CLUSTER_ID), "{e}");
        let half = ShimAnnotations {
            fork_source_vm: Some("sb-src".into()),
            ..Default::default()
        };
        assert!(fork_source(&half).is_err());
    }

    #[test]
    fn crio_identity_keys_alias_containerd_keys() {
        let sandbox = bundle_with_spec(
            "sb",
            &serde_json::json!({ "annotations": {
                "io.kubernetes.cri-o.ContainerType": "sandbox",
                "io.kubernetes.cri-o.SandboxID": "sb1",
                "io.kubernetes.cri-o.RuntimeHandler": "k7-fc",
            }}),
        );
        let ann = annotations_from_spec(sandbox.to_str().unwrap());
        assert!(ann.crio);
        assert_eq!(create_response_pid(ann.crio, 100), std::process::id());
        assert_eq!(
            create_response_pid(false, 100),
            100,
            "containerd keeps synthetic"
        );
        assert_eq!(ann.container_type, "sandbox");
        assert_eq!(ann.sandbox_id.as_deref(), Some("sb1"));
        assert_eq!(ann.runtime_handler.as_deref(), Some("k7-fc"));
        assert_eq!(
            resolve_backend(&ann, None).unwrap(),
            k7d_proto::Backend::Firecracker
        );

        let both = bundle_with_spec(
            "both",
            &serde_json::json!({ "annotations": {
                "io.kubernetes.cri.container-type": "container",
                "io.kubernetes.cri-o.ContainerType": "sandbox",
                "io.kubernetes.cri.sandbox-id": "containerd-sb",
                "io.kubernetes.cri-o.SandboxID": "crio-sb",
            }}),
        );
        let ann = annotations_from_spec(both.to_str().unwrap());
        assert_eq!(ann.container_type, "container", "containerd key wins");
        assert_eq!(ann.sandbox_id.as_deref(), Some("containerd-sb"));
        let _ = std::fs::remove_dir_all(sandbox);
        let _ = std::fs::remove_dir_all(both);
    }

    #[test]
    fn crio_pod_resources_size_the_vm() {
        for key in CRIO_POD_RESOURCES {
            let bundle = bundle_with_spec(
                "res",
                &serde_json::json!({ "annotations": {
                    "io.kubernetes.cri-o.ContainerType": "sandbox",
                    (key): r#"{"cpu_period":100000,"cpu_quota":250000,"memory_limit_in_bytes":536870912}"#,
                }}),
            );
            let mut ann = annotations_from_spec(bundle.to_str().unwrap());
            apply_crio_pod_resources(&mut ann).unwrap();
            assert_eq!(
                vm_sizing_from_annotations(&ann),
                VmSizing {
                    memory_mb: 512 + VM_MEMORY_OVERHEAD_MB,
                    vcpus: 3,
                    cpu_quota: Some(250_000),
                    cpu_period: Some(100_000),
                },
                "{key}"
            );
            let _ = std::fs::remove_dir_all(bundle);
        }
    }

    #[test]
    fn crio_pod_resources_never_override_containerd_sizing() {
        let mut ann = ShimAnnotations {
            sandbox_memory_bytes: Some(64 * 1024 * 1024),
            crio_pod_resources: Some(r#"{"memory_limit_in_bytes":536870912}"#.into()),
            ..Default::default()
        };
        apply_crio_pod_resources(&mut ann).unwrap();
        assert_eq!(ann.sandbox_memory_bytes, Some(64 * 1024 * 1024));
    }

    #[test]
    fn crio_pod_resources_besteffort_and_garbage() {
        for raw in ["null", "{}"] {
            let mut ann = ShimAnnotations {
                crio_pod_resources: Some(raw.into()),
                ..Default::default()
            };
            apply_crio_pod_resources(&mut ann).unwrap();
            assert_eq!(
                vm_sizing_from_annotations(&ann).memory_mb,
                DEFAULT_VM_MEMORY_MB
            );
        }
        for raw in ["{", r#"{"cpu_quota":"lots"}"#] {
            let mut ann = ShimAnnotations {
                crio_pod_resources: Some(raw.into()),
                ..Default::default()
            };
            assert!(apply_crio_pod_resources(&mut ann).is_err(), "{raw}");
        }
    }

    #[test]
    fn crio_workload_gets_containerd_container_name() {
        let mut spec = serde_json::json!({ "annotations": {
            "io.kubernetes.cri-o.ContainerType": "container",
            "io.kubernetes.container.name": "builder",
        }});
        alias_crio_container_name(&mut spec);
        assert_eq!(spec["annotations"][CRI_CONTAINER_NAME], "builder");

        let mut sandbox = serde_json::json!({ "annotations": {
            "io.kubernetes.cri-o.ContainerType": "sandbox",
            "io.kubernetes.container.name": "POD",
        }});
        alias_crio_container_name(&mut sandbox);
        assert!(sandbox["annotations"].get(CRI_CONTAINER_NAME).is_none());

        let mut containerd = serde_json::json!({ "annotations": {
            "io.kubernetes.cri.container-name": "app",
            "io.kubernetes.container.name": "other",
        }});
        alias_crio_container_name(&mut containerd);
        assert_eq!(containerd["annotations"][CRI_CONTAINER_NAME], "app");
    }

    #[test]
    fn crio_cgroups_path_names_runcs_scope() {
        assert_eq!(
            systemd_scope_of("kubepods-besteffort-podab_cd.slice:crio:0123"),
            Some((
                "kubepods-besteffort-podab_cd.slice".into(),
                "crio-0123.scope".into()
            ))
        );
        assert_eq!(
            systemd_scope_of("system.slice::k7"),
            Some(("system.slice".into(), "k7.scope".into()))
        );
        assert_eq!(systemd_scope_of("/kubepods/besteffort/podab/0123"), None);
    }

    #[test]
    fn crio_rootfs_is_the_absolute_root_path() {
        let crio = serde_json::json!({
            "root": { "path": "/var/lib/containers/storage/overlay/abc/merged" },
            "annotations": { "io.kubernetes.cri-o.ContainerType": "container" },
        });
        assert_eq!(
            unmounted_rootfs_dir("/b", &crio),
            PathBuf::from("/var/lib/containers/storage/overlay/abc/merged")
        );
        let plain = serde_json::json!({ "root": { "path": "/abs/elsewhere" } });
        assert_eq!(
            unmounted_rootfs_dir("/b", &plain),
            PathBuf::from("/b/rootfs")
        );
        let relative = serde_json::json!({
            "root": { "path": "rootfs" },
            "annotations": { "io.kubernetes.cri-o.ContainerType": "container" },
        });
        assert_eq!(
            unmounted_rootfs_dir("/b", &relative),
            PathBuf::from("/b/rootfs")
        );
    }

    #[test]
    fn zero_hugepage_limits_are_dropped_and_real_ones_refused() {
        let zero = serde_json::json!({
            "hugepageLimits": [{ "pageSize": "2MB", "limit": 0 }, { "pageSize": "1GB", "limit": 0 }],
            "memory": { "limit": 1 }
        });
        let out = sanitize_guest_resources(zero, false).unwrap();
        assert!(out.get("hugepageLimits").is_none());
        assert_eq!(out["memory"]["limit"], 1);
        let real =
            serde_json::json!({ "hugepageLimits": [{ "pageSize": "2MB", "limit": 2_097_152 }] });
        assert!(sanitize_guest_resources(real, false).is_err());
        let garbage = serde_json::json!({ "hugepageLimits": { "limit": 0 } });
        assert!(sanitize_guest_resources(garbage, false).is_err());
    }

    fn container_state() -> ContainerState {
        ContainerState {
            init: ProcessState {
                pid: 1,
                exit_code: Arc::new(Mutex::new(None)),
                bundle: String::new(),
                stdout: String::new(),
                stderr: String::new(),
                stdin: String::new(),
                args: Vec::new(),
                terminal: false,
                term: String::new(),
                created: false,
            },
            execs: HashMap::new(),
        }
    }

    #[test]
    fn shutdown_of_a_workload_id_keeps_the_pod() {
        let mut state = SandboxState::new();
        state.sandbox_id = Some("sb".into());
        state.containers.insert("sb".into(), container_state());
        state.containers.insert("init-1".into(), container_state());
        assert!(is_live_workload(&state, "init-1"));
        assert!(!is_live_workload(&state, "sb"), "sandbox id tears down");
        assert!(
            !is_live_workload(&state, "gone"),
            "deleted/foreign ids keep their path"
        );
        state.sandbox_id = None;
        assert!(!is_live_workload(&state, "init-1"));
    }

    #[test]
    fn event_sink_accepts_and_survives_a_stale_socket() {
        let dir = std::env::temp_dir().join(format!("k7d-sink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("s").join("abc.events");
        let path_str = path.to_str().unwrap();

        // A dead shim's socket file: bound, then the listener dropped.
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        assert!(std::os::unix::net::UnixStream::connect(&path).is_err());

        serve_event_sink(path_str).unwrap();
        std::os::unix::net::UnixStream::connect(&path).unwrap();
        // A sibling shim of the same pod finds it live and leaves it.
        serve_event_sink(path_str).unwrap();
        std::os::unix::net::UnixStream::connect(&path).unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn no_handler_and_no_config_path_is_native() {
        // RuntimeClass k7 on k3s: the CRI does not stamp the handler
        // and that runtime has no ConfigPath. The empty signal stays
        // native. Firecracker is ConfigPath or handler k7-fc, or a
        // create_vm that omits backend.
        assert_eq!(
            resolve_backend(&backend_ann(None, None), None).unwrap(),
            k7d_proto::Backend::Native
        );
    }

    #[test]
    fn k7_handler_is_explicit_native() {
        assert_eq!(
            resolve_backend(&backend_ann(Some("k7"), None), None).unwrap(),
            k7d_proto::Backend::Native
        );
    }

    #[test]
    fn k7_handler_still_allows_firecracker_annotation() {
        assert_eq!(
            resolve_backend(&backend_ann(Some("k7"), Some("firecracker")), None).unwrap(),
            k7d_proto::Backend::Firecracker
        );
    }

    #[test]
    fn k7_fc_plus_native_annotation_is_a_loud_contradiction() {
        let err = resolve_backend(&backend_ann(Some("k7-fc"), Some("native")), None).unwrap_err();
        assert!(
            err.contains("contradicts") && err.contains("native"),
            "{err}"
        );
    }

    #[test]
    fn config_path_firecracker_plus_native_annotation_contradicts() {
        let err = resolve_backend(
            &backend_ann(None, Some("native")),
            Some(k7d_proto::Backend::Firecracker),
        )
        .unwrap_err();
        assert!(err.contains("contradicts"), "{err}");
    }

    #[test]
    fn config_path_selects_firecracker_when_handler_absent() {
        assert_eq!(
            resolve_backend(
                &backend_ann(None, None),
                Some(k7d_proto::Backend::Firecracker)
            )
            .unwrap(),
            k7d_proto::Backend::Firecracker
        );
    }

    #[test]
    fn unknown_backend_annotation_is_loud() {
        let err = resolve_backend(&backend_ann(None, Some("qemu")), None).unwrap_err();
        assert!(err.contains("qemu") && err.contains("native"), "{err}");
    }

    #[test]
    fn protobuf_config_path_field_2_is_runtimeoptions_v1() {
        // runtimeoptions.v1.Options { config_path: "/etc/k7d/shim-k7-fc.toml" }
        // field 2, wire type 2, length-delimited (CHALLENGES #230).
        let path = "/etc/k7d/shim-k7-fc.toml";
        let mut buf = Vec::new();
        let tag = (2u32 << 3) | 2;
        buf.push(tag as u8);
        buf.push(path.len() as u8);
        buf.extend_from_slice(path.as_bytes());
        assert_eq!(
            protobuf_len_delimited_string(&buf, 2).as_deref(),
            Some(path)
        );
        assert_eq!(config_path_from_options_bytes(&buf).as_deref(), Some(path));
    }

    #[test]
    fn image_slots_defaults() {
        let dir = std::env::temp_dir().join(format!("k7d-slot-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = k7d_proto::control::VmConfig::default();
        let slots = declare_image_slots(&mut config, &slot_ann(None, None), &dir).unwrap();
        assert_eq!(slots.len(), DEFAULT_IMAGE_SLOTS as usize);
        assert_eq!(config.block_devices.len(), DEFAULT_IMAGE_SLOTS as usize);
        for (i, slot) in slots.iter().enumerate() {
            assert_eq!(slot.device_index, i);
            assert!(slot.key.is_none() && slot.guest_mount.is_none());
            let blk = &config.block_devices[i];
            assert!(blk.readonly && blk.guest_mount.is_none() && blk.fstype.is_none());
            let len = std::fs::metadata(&slot.backing).unwrap().len();
            assert_eq!(len, DEFAULT_IMAGE_SLOT_SIZE);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn docker_default_image_slots_fit_pic_budget() {
        let dir = std::env::temp_dir().join(format!("k7d-slot-docker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = k7d_proto::control::VmConfig {
            docker: Some(k7d_proto::control::DockerConfig {
                graph_size_bytes: k7d::disks::DEFAULT_DOCKER_DISK_SIZE,
            }),
            ..Default::default()
        };
        let slots = declare_image_slots(&mut config, &slot_ann(None, None), &dir).unwrap();
        assert_eq!(slots.len(), DEFAULT_IMAGE_SLOTS_DOCKER as usize);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn image_slots_annotations_and_validation() {
        let dir = std::env::temp_dir().join(format!("k7d-slot-test2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = k7d_proto::control::VmConfig::default();
        let slots =
            declare_image_slots(&mut config, &slot_ann(Some("2"), Some("1024")), &dir).unwrap();
        assert_eq!(slots.len(), 2);
        assert_eq!(std::fs::metadata(&slots[0].backing).unwrap().len(), 1024);

        // Not a multiple of 512 — loud, naming the annotation.
        let err = declare_image_slots(&mut config, &slot_ann(None, Some("1000")), &dir)
            .expect_err("size must be validated");
        assert!(err.contains(ANN_IMAGE_SLOT_SIZE), "{err}");

        // Unparseable count — loud.
        let err = declare_image_slots(&mut config, &slot_ann(Some("many"), None), &dir)
            .expect_err("count must be validated");
        assert!(err.contains(ANN_IMAGE_SLOTS), "{err}");

        // Pin budget exceeded — loud, naming the annotation.
        let err = declare_image_slots(&mut config, &slot_ann(Some("40"), None), &dir)
            .expect_err("pin budget must be enforced");
        assert!(err.contains(ANN_IMAGE_SLOTS), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn cscratch_ann(raw: Option<&str>) -> ShimAnnotations {
        ShimAnnotations {
            container_scratch_size: raw.map(str::to_string),
            ..Default::default()
        }
    }

    /// The per-container annotation parses to exactly what it
    /// says, and the legacy behaviour is what its absence means.
    #[test]
    fn container_scratch_annotation_parses() {
        assert!(
            container_scratch_from_annotations(&cscratch_ann(None))
                .unwrap()
                .is_empty(),
            "no annotation must reproduce: everyone shares the pod scratch"
        );
        let parsed =
            container_scratch_from_annotations(&cscratch_ann(Some(" builder=2Gi , logger=32Mi ")))
                .expect("valid list");
        assert_eq!(
            parsed,
            vec![
                k7d_proto::control::ContainerScratchConfig {
                    name: "builder".into(),
                    size_bytes: 2 * 1024 * 1024 * 1024,
                },
                k7d_proto::control::ContainerScratchConfig {
                    name: "logger".into(),
                    size_bytes: 32 * 1024 * 1024,
                },
            ]
        );
    }

    /// Every rejection names the annotation: a pod that asked for a
    /// limit must never reach Running sharing the pod scratch instead.
    #[test]
    fn container_scratch_annotation_rejections_are_loud() {
        for bad in [
            "builder",            // no size
            "builder=",           // empty size
            "=2Gi",               // no name
            "bui/lder=2Gi",       // not a filename component
            "..=2Gi",             // path escape
            "builder=2Zi",        // unknown suffix
            "builder=1Mi",        // below the ext4 floor
            "a=32Mi,a=64Mi",      // same container twice
            ",",                  // names nobody
            "builder=2Gi,logger", // one good entry does not excuse a bad one
        ] {
            let err = container_scratch_from_annotations(&cscratch_ann(Some(bad)))
                .expect_err("annotation value must be rejected");
            assert!(
                err.contains(ANN_CONTAINER_SCRATCH_SIZE),
                "error for {bad:?} must name the annotation, got: {err}"
            );
        }
    }

    fn data_disk_ann(raw: Option<&str>) -> ShimAnnotations {
        ShimAnnotations {
            data_disks: raw.map(str::to_string),
            ..Default::default()
        }
    }

    /// The data-disk annotation parses to exactly what it says, and its
    /// absence is today's all-ephemeral behaviour.
    #[test]
    fn data_disks_annotation_parses() {
        assert!(
            data_disks_from_annotations(&data_disk_ann(None))
                .unwrap()
                .is_empty(),
            "no annotation must reproduce today's behaviour: no persistent disks"
        );
        let parsed = data_disks_from_annotations(&data_disk_ann(Some(
            " longhorn:8Gi:/var/lib/longhorn , etcd:512Mi:/var/lib/etcd ",
        )))
        .expect("valid list");
        assert_eq!(
            parsed,
            vec![
                k7d_proto::control::DataDiskConfig {
                    id: "longhorn".into(),
                    size_bytes: 8 * 1024 * 1024 * 1024,
                    guest_mount: "/var/lib/longhorn".into(),
                },
                k7d_proto::control::DataDiskConfig {
                    id: "etcd".into(),
                    size_bytes: 512 * 1024 * 1024,
                    guest_mount: "/var/lib/etcd".into(),
                },
            ]
        );
    }

    /// Every rejection names the annotation: a pod that asked for a disk
    /// that outlives it must never reach Running without one.
    #[test]
    fn data_disks_annotation_rejections_are_loud() {
        for bad in [
            "longhorn:8Gi",                       // no mount
            "longhorn:8Gi:/var/lib:extra",        // too many fields
            ":8Gi:/var/lib/longhorn",             // no id
            "long/horn:8Gi:/var/lib/longhorn",    // not a filename component
            "..:8Gi:/var/lib/longhorn",           // path escape
            "longhorn:8Zi:/var/lib/longhorn",     // unknown suffix
            "longhorn:1Mi:/var/lib/longhorn",     // below the ext4 floor
            "longhorn:8Gi:var/lib/longhorn",      // relative mount
            "a:1Gi:/one,a:1Gi:/two",              // same id twice
            "a:1Gi:/same,b:1Gi:/same",            // two disks, one mount
            ",",                                  // names nothing
            "longhorn:8Gi:/var/lib/longhorn,bad", // one good entry excuses nothing
        ] {
            let err = data_disks_from_annotations(&data_disk_ann(Some(bad)))
                .expect_err("annotation value must be rejected");
            assert!(
                err.contains(ANN_DATA_DISKS),
                "error for {bad:?} must name the annotation, got: {err}"
            );
        }
    }

    /// Each persistent disk is one more virtio-blk device, so it spends
    /// an MMIO pin the image-slot budget check has to see.
    #[test]
    fn data_disks_count_against_the_pin_budget() {
        let dir = std::env::temp_dir().join(format!("k7d-datadisk-budget-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = k7d_proto::control::VmConfig {
            vsock: true,
            data_disks: (0..MMIO_DEVICE_BUDGET - 4)
                .map(|i| k7d_proto::control::DataDiskConfig {
                    id: format!("d{i}"),
                    size_bytes: k7d::disks::MIN_DATA_DISK_SIZE,
                    guest_mount: format!("/var/lib/d{i}"),
                })
                .collect(),
            ..Default::default()
        };
        let err = declare_image_slots(&mut config, &slot_ann(Some("4"), None), &dir)
            .expect_err("persistent disks must count against the budget");
        assert!(err.contains(ANN_IMAGE_SLOTS), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Each per-container image is one more virtio-blk device, so it
    /// spends an MMIO pin the image-slot budget check has to see.
    #[test]
    fn container_scratch_counts_against_the_pin_budget() {
        let dir = std::env::temp_dir().join(format!("k7d-cscratch-budget-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = k7d_proto::control::VmConfig {
            vsock: true,
            scratch_size_bytes: Some(k7d::disks::DEFAULT_SCRATCH_SIZE),
            container_scratch: (0..MMIO_DEVICE_BUDGET - 4)
                .map(|i| k7d_proto::control::ContainerScratchConfig {
                    name: format!("c{i}"),
                    size_bytes: k7d::disks::MIN_SCRATCH_SIZE,
                })
                .collect(),
            ..Default::default()
        };
        let err = declare_image_slots(&mut config, &slot_ann(Some("4"), None), &dir)
            .expect_err("per-container images must count against the budget");
        assert!(err.contains(ANN_IMAGE_SLOTS), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn image_slot_exhaustion_is_loud() {
        // No free slot: the error must name the annotation knob.
        let mut state = SandboxState::new();
        let err = assign_image_slot(&mut state, "somekey", Path::new("/nonexistent"), "erofs")
            .expect_err("no slots declared");
        assert!(err.contains(ANN_IMAGE_SLOTS), "{err}");
    }

    #[test]
    fn clone_or_copy_fills_same_inode() {
        let dir = std::env::temp_dir().join(format!("k7d-clone-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("src.img");
        let dst = dir.join("dst.img");
        std::fs::write(&src, vec![0xa5u8; 8192]).unwrap();
        std::fs::File::create(&dst).unwrap().set_len(16384).unwrap();
        // Hold an fd across the fill, like the blk backend does.
        use std::io::Read;
        let mut boot_fd = std::fs::File::open(&dst).unwrap();
        clone_or_copy_into(&src, &dst).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&dst)
            .unwrap()
            .set_len(16384)
            .unwrap();
        let mut buf = vec![0u8; 8192];
        boot_fd.read_exact(&mut buf).unwrap();
        assert_eq!(buf, vec![0xa5u8; 8192], "boot-time fd must see the fill");
        assert_eq!(std::fs::metadata(&dst).unwrap().len(), 16384);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn ann(memory: Option<u64>, quota: Option<i64>, period: Option<u64>) -> ShimAnnotations {
        ShimAnnotations {
            sandbox_memory_bytes: memory,
            sandbox_cpu_quota: quota,
            sandbox_cpu_period: period,
            ..Default::default()
        }
    }

    #[test]
    fn fix_oci_config_preserves_memory_and_cpu_resources() {
        // CRI linux.resources must reach guest runc.
        let spec = serde_json::json!({
            "root": { "path": "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snap" },
            "linux": {
                "resources": {
                    "memory": { "limit": 33554432, "reservation": 16777216 },
                    "cpu": { "shares": 1024, "quota": 50000, "period": 100000 },
                    "unified": {
                        "memory.swap.max": "0",
                        "memory.oom.group": "1"
                    },
                    "devices": [{ "allow": false, "access": "rwm" }]
                },
                "cgroupsPath": "/kubepods/pod123/ctr456",
                "mountLabel": "system_u:object_r:container_file_t:s0:c1,c2",
                "seccomp": { "defaultAction": "SCMP_ACT_ERRNO" },
                "maskedPaths": ["/proc/kcore"],
                "readonlyPaths": ["/proc/sysrq-trigger"],
                "namespaces": [
                    { "type": "pid", "path": "/proc/1/ns/pid" },
                    { "type": "mount" }
                ]
            },
            "process": {
                "apparmorProfile": "cri-containerd.apparmor.d",
                "selinuxLabel": "system_u:system_r:container_t:s0:c1,c2"
            },
            "mounts": []
        });
        let empty = k7d::volumes::MountRewriteMap::default();
        let fixed: serde_json::Value = serde_json::from_str(
            &fix_oci_config(spec, &empty, Some("/run/k7d/rootfs-0"), false).unwrap(),
        )
        .unwrap();
        assert_eq!(fixed["linux"]["resources"]["memory"]["limit"], 33_554_432);
        assert_eq!(
            fixed["linux"]["resources"]["memory"]["reservation"],
            16_777_216
        );
        assert_eq!(fixed["linux"]["resources"]["cpu"]["quota"], 50_000);
        assert_eq!(fixed["linux"]["resources"]["cpu"]["period"], 100_000);
        assert_eq!(fixed["linux"]["resources"]["cpu"]["shares"], 1024);
        // CRI deny-all reaches guest runc; do not replace with allow-all.
        assert_eq!(
            fixed["linux"]["resources"]["devices"],
            serde_json::json!([{ "allow": false, "access": "rwm" }])
        );
        // Swap + oom.group unified keys dropped for the guest; with
        // nothing left, the unified object itself is removed.
        assert!(fixed["linux"]["resources"].get("unified").is_none());
        assert!(fixed["linux"].get("cgroupsPath").is_none());
        assert_eq!(
            fixed["linux"]["seccomp"],
            serde_json::json!({ "defaultAction": "SCMP_ACT_ERRNO" })
        );
        assert_eq!(
            fixed["linux"]["maskedPaths"],
            serde_json::json!(["/proc/kcore"])
        );
        assert_eq!(
            fixed["linux"]["readonlyPaths"],
            serde_json::json!(["/proc/sysrq-trigger"])
        );
        assert!(fixed["process"].get("apparmorProfile").is_none());
        assert!(fixed["process"].get("selinuxLabel").is_none());
        assert!(fixed["linux"].get("mountLabel").is_none());
        let ns = fixed["linux"]["namespaces"].as_array().unwrap();
        assert_eq!(ns.len(), 2);
        assert!(ns[0].get("path").is_none(), "host namespace path stripped");
        assert_eq!(ns[0]["type"], "pid");
    }

    #[test]
    fn fix_oci_config_passes_privileged_devices_allow() {
        let spec = serde_json::json!({
            "root": { "path": "/x" },
            "process": { "capabilities": { "bounding": ["CAP_SYS_ADMIN"] } },
            "linux": {
                "resources": {
                    "devices": [{ "allow": true, "access": "rwm" }]
                }
            },
            "mounts": []
        });
        let empty = k7d::volumes::MountRewriteMap::default();
        let fixed: serde_json::Value =
            serde_json::from_str(&fix_oci_config(spec, &empty, None, false).unwrap()).unwrap();
        assert_eq!(
            fixed["linux"]["resources"]["devices"],
            serde_json::json!([
                { "allow": true, "type": "c", "major": 1, "minor": 11, "access": "rwm" },
                { "allow": true, "access": "rwm" }
            ])
        );
    }

    #[test]
    fn fix_oci_config_privileged_cri_deny_all_gets_kmsg_allow() {
        // privileged_without_host_devices: CRI emits deny-all even
        // for privileged. Guest kubelet needs /dev/kmsg (CHALLENGES #36).
        let spec = serde_json::json!({
            "root": { "path": "/x" },
            "process": { "capabilities": { "bounding": ["CAP_CHOWN", "CAP_SYS_ADMIN"] } },
            "linux": {
                "resources": {
                    "devices": [{ "allow": false, "access": "rwm" }]
                }
            },
            "mounts": []
        });
        let empty = k7d::volumes::MountRewriteMap::default();
        let fixed: serde_json::Value =
            serde_json::from_str(&fix_oci_config(spec, &empty, None, false).unwrap()).unwrap();
        assert_eq!(
            fixed["linux"]["resources"]["devices"],
            serde_json::json!([
                { "allow": true, "type": "c", "major": 1, "minor": 11, "access": "rwm" },
                { "allow": true, "access": "rwm" }
            ])
        );
    }

    #[test]
    fn fix_oci_config_strips_structured_memory_swap() {
        let spec = serde_json::json!({
            "root": { "path": "/x" },
            "linux": {
                "resources": {
                    "memory": { "limit": 268435456, "swap": 268435456 }
                }
            },
            "mounts": []
        });
        let empty = k7d::volumes::MountRewriteMap::default();
        let fixed: serde_json::Value =
            serde_json::from_str(&fix_oci_config(spec, &empty, None, false).unwrap()).unwrap();
        assert_eq!(fixed["linux"]["resources"]["memory"]["limit"], 268_435_456);
        assert!(fixed["linux"]["resources"]["memory"].get("swap").is_none());
    }

    #[test]
    fn fix_oci_config_translates_cgroup_mounts_and_strips_mqueue() {
        // Cgroup/cgroup2 mounts are translated to the OCI
        // `cgroup` type (guest runc mounts the cgroup2 hierarchy),
        // preserving destination and CRI-set options; mqueue is still
        // stripped.
        let spec = serde_json::json!({
            "root": { "path": "/x" },
            "linux": {
                "namespaces": [
                    { "type": "pid" },
                    { "type": "mount" },
                    { "type": "cgroup" },
                    { "type": "network" }
                ]
            },
            "mounts": [
                {
                    "destination": "/sys/fs/cgroup",
                    "type": "cgroup",
                    "source": "cgroup",
                    "options": ["nosuid", "noexec", "nodev", "relatime", "ro"]
                },
                {
                    "destination": "/custom/cgroup2",
                    "type": "cgroup2",
                    "source": "cgroup2",
                    "options": ["rw"]
                },
                {
                    "destination": "/dev/mqueue",
                    "type": "mqueue",
                    "source": "mqueue",
                    "options": ["nosuid"]
                }
            ]
        });
        let empty = k7d::volumes::MountRewriteMap::default();
        let fixed: serde_json::Value =
            serde_json::from_str(&fix_oci_config(spec, &empty, None, false).unwrap()).unwrap();
        let mounts = fixed["mounts"].as_array().unwrap();
        assert_eq!(
            mounts.len(),
            3,
            "cgroup mounts kept, mqueue stripped, /dev/shm added"
        );
        assert_eq!(mounts[2]["destination"], "/dev/shm");
        assert_eq!(mounts[2]["type"], "tmpfs");
        assert_eq!(mounts[0]["destination"], "/sys/fs/cgroup");
        assert_eq!(mounts[0]["type"], "cgroup");
        assert_eq!(
            mounts[0]["options"],
            serde_json::json!(["nosuid", "noexec", "nodev", "relatime", "ro"])
        );
        assert_eq!(mounts[1]["destination"], "/custom/cgroup2");
        assert_eq!(mounts[1]["type"], "cgroup", "cgroup2 normalized to cgroup");
        assert_eq!(mounts[1]["source"], "cgroup");
        // The cgroup namespace is kept so the mount shows a
        // private namespaced subtree; network is stripped as before.
        let ns_types: Vec<&str> = fixed["linux"]["namespaces"]
            .as_array()
            .unwrap()
            .iter()
            .map(|ns| ns["type"].as_str().unwrap())
            .collect();
        assert_eq!(ns_types, vec!["pid", "mount", "cgroup"]);
    }

    #[test]
    fn fix_oci_config_resources_absent_leaves_devices_absent() {
        let spec = serde_json::json!({
            "root": { "path": "/x" },
            "linux": {},
            "mounts": []
        });
        let empty = k7d::volumes::MountRewriteMap::default();
        let fixed: serde_json::Value =
            serde_json::from_str(&fix_oci_config(spec, &empty, None, false).unwrap()).unwrap();
        assert!(
            fixed["linux"].get("resources").is_none(),
            "absent CRI resources must stay absent, not grow an allow-all devices list"
        );
    }

    #[test]
    fn fix_oci_config_resources_without_devices_leaves_devices_absent() {
        let spec = serde_json::json!({
            "root": { "path": "/x" },
            "linux": {
                "resources": { "memory": { "limit": 4096 } }
            },
            "mounts": []
        });
        let empty = k7d::volumes::MountRewriteMap::default();
        let fixed: serde_json::Value =
            serde_json::from_str(&fix_oci_config(spec, &empty, None, false).unwrap()).unwrap();
        assert_eq!(fixed["linux"]["resources"]["memory"]["limit"], 4096);
        assert!(fixed["linux"]["resources"].get("devices").is_none());
    }

    #[test]
    fn runc_version_detects_libseccomp_line() {
        assert!(runc_version_has_libseccomp(
            "runc version 1.1.12\ncommit: abc\nspec: 1.0.2-dev\nlibseccomp: 2.5.4\n"
        ));
        assert!(!runc_version_has_libseccomp(
            "runc version 1.1.12\ncommit: abc\nspec: 1.0.2-dev\n"
        ));
        assert!(!runc_version_has_libseccomp("libseccomp:\n"));
    }

    #[test]
    fn tools_runc_links_libseccomp() {
        let runc = find_runc_binary().expect(
            "runc must exist on the remote node (guest/rootfs/runc.amd64 or /usr/bin/runc)",
        );
        assert_runc_links_libseccomp(&runc).unwrap();
    }

    #[test]
    fn sizing_besteffort_gets_defaults() {
        let s = vm_sizing_from_annotations(&ann(None, None, None));
        assert_eq!(
            s,
            VmSizing {
                memory_mb: 256,
                vcpus: 1,
                cpu_quota: None,
                cpu_period: None
            }
        );
        // containerd emits "0" for unset limits on some versions.
        let s = vm_sizing_from_annotations(&ann(Some(0), Some(0), Some(100_000)));
        assert_eq!(s.memory_mb, 256);
        assert_eq!(s.vcpus, 1);
        assert_eq!(s.cpu_quota, None);
    }

    #[test]
    fn sizing_memory_limit_adds_overhead() {
        // 256 Mi limit -> 256 + 64 MB VM.
        let s = vm_sizing_from_annotations(&ann(Some(256 * 1024 * 1024), None, None));
        assert_eq!(s.memory_mb, 320);
        // Tiny limit floors at 128 MB.
        let s = vm_sizing_from_annotations(&ann(Some(16 * 1024 * 1024), None, None));
        assert_eq!(s.memory_mb, 128);
    }

    #[test]
    fn sizing_cpu_limit_derives_vcpus_and_quota() {
        // cpu: 500m -> quota 50000/100000 -> 1 vCPU, capped.
        let s = vm_sizing_from_annotations(&ann(None, Some(50_000), Some(100_000)));
        assert_eq!(s.vcpus, 1);
        assert_eq!(s.cpu_quota, Some(50_000));
        assert_eq!(s.cpu_period, Some(100_000));
        // cpu: 2 -> 2 vCPUs (ceil).
        let s = vm_sizing_from_annotations(&ann(None, Some(200_000), Some(100_000)));
        assert_eq!(s.vcpus, 2);
        // cpu: 1.5 -> ceil -> 2 vCPUs.
        let s = vm_sizing_from_annotations(&ann(None, Some(150_000), Some(100_000)));
        assert_eq!(s.vcpus, 2);
        // Negative quota (containerd's "unlimited") -> uncapped.
        let s = vm_sizing_from_annotations(&ann(None, Some(-1), Some(100_000)));
        assert_eq!(s.vcpus, 1);
        assert_eq!(s.cpu_quota, None);
    }

    #[test]
    fn docker_true_parses_default_and_override_size() {
        let def = docker_from_annotations(&ShimAnnotations {
            docker: Some("true".into()),
            ..Default::default()
        })
        .unwrap()
        .expect("docker");
        assert_eq!(def.graph_size_bytes, k7d::disks::DEFAULT_DOCKER_DISK_SIZE);
        let over = docker_from_annotations(&ShimAnnotations {
            docker: Some("true".into()),
            docker_disk: Some("4Gi".into()),
            docker_https_proxy: None,
            ..Default::default()
        })
        .unwrap()
        .expect("docker");
        assert_eq!(over.graph_size_bytes, 4 * 1024 * 1024 * 1024);
        assert!(docker_from_annotations(&ShimAnnotations::default())
            .unwrap()
            .is_none());
    }

    #[test]
    fn docker_disk_without_docker_fails() {
        let err = docker_from_annotations(&ShimAnnotations {
            docker_disk: Some("4Gi".into()),
            docker_https_proxy: None,
            ..Default::default()
        })
        .expect_err("docker-disk alone");
        assert!(err.contains(ANN_DOCKER_DISK), "{err}");
        assert!(err.contains(ANN_DOCKER), "{err}");
    }

    #[test]
    fn docker_garbage_value_fails() {
        let err = docker_from_annotations(&ShimAnnotations {
            docker: Some("yes".into()),
            ..Default::default()
        })
        .expect_err("not true");
        assert!(err.contains(ANN_DOCKER), "{err}");
        let err = docker_from_annotations(&ShimAnnotations {
            docker: Some("true".into()),
            docker_disk: Some("nope".into()),
            docker_https_proxy: None,
            ..Default::default()
        })
        .expect_err("garbage size");
        assert!(err.contains(ANN_DOCKER_DISK), "{err}");
    }

    #[test]
    fn docker_graph_counts_against_the_pin_budget() {
        let dir = std::env::temp_dir().join(format!("k7d-docker-budget-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = k7d_proto::control::VmConfig {
            vsock: true,
            docker: Some(k7d_proto::control::DockerConfig {
                graph_size_bytes: k7d::disks::DEFAULT_DOCKER_DISK_SIZE,
            }),
            data_disks: (0..MMIO_DEVICE_BUDGET - 5)
                .map(|i| k7d_proto::control::DataDiskConfig {
                    id: format!("d{i}"),
                    size_bytes: k7d::disks::MIN_DATA_DISK_SIZE,
                    guest_mount: format!("/var/lib/d{i}"),
                })
                .collect(),
            ..Default::default()
        };
        let err = declare_image_slots(&mut config, &slot_ann(Some("4"), None), &dir)
            .expect_err("docker graph must count against the budget");
        assert!(err.contains(ANN_IMAGE_SLOTS), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn docker_oci_spec() -> serde_json::Value {
        serde_json::json!({
            "root": { "path": "/x" },
            "process": { "env": ["PATH=/usr/bin"] },
            "linux": { "namespaces": [{ "type": "pid" }, { "type": "mount" }] },
            "mounts": [
                {
                    "destination": "/proc",
                    "type": "proc",
                    "source": "proc"
                },
                {
                    "destination": "/run",
                    "type": "tmpfs",
                    "source": "tmpfs",
                    "options": ["nosuid", "strictatime", "mode=755", "size=65536k"]
                },
                {
                    "destination": "/dev",
                    "type": "tmpfs",
                    "source": "tmpfs"
                }
            ]
        })
    }

    #[test]
    fn fix_oci_config_docker_mounts_after_run_tmpfs() {
        let empty = k7d::volumes::MountRewriteMap::default();
        let fixed: serde_json::Value =
            serde_json::from_str(&fix_oci_config(docker_oci_spec(), &empty, None, true).unwrap())
                .unwrap();
        let mounts = fixed["mounts"].as_array().unwrap();
        let run_idx = mounts
            .iter()
            .position(|m| m["destination"] == "/run" && m["type"] == "tmpfs")
            .expect("/run tmpfs");
        assert_eq!(mounts[run_idx + 1]["destination"], GUEST_DOCKER_SOCK_DIR);
        assert_eq!(mounts[run_idx + 1]["source"], GUEST_DOCKER_SOCK_DIR);
        assert!(mounts[run_idx + 1]["options"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o == "rbind" || o == "bind"));
        assert_eq!(mounts[run_idx + 2]["destination"], GUEST_DOCKER_TOOLS_MOUNT);
        assert_eq!(mounts[run_idx + 2]["source"], GUEST_DOCKER_TOOLS_MOUNT);
        let tools_opts = mounts[run_idx + 2]["options"].as_array().unwrap();
        assert!(tools_opts.iter().any(|o| o == "ro"));
    }

    #[test]
    fn fix_oci_config_docker_sets_docker_host_unless_present() {
        let empty = k7d::volumes::MountRewriteMap::default();
        let fixed: serde_json::Value =
            serde_json::from_str(&fix_oci_config(docker_oci_spec(), &empty, None, true).unwrap())
                .unwrap();
        let env: Vec<&str> = fixed["process"]["env"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(
            env.iter()
                .any(|e| *e == "DOCKER_HOST=unix:///run/k7d/docker/docker.sock"),
            "{env:?}"
        );
        let mut spec = docker_oci_spec();
        spec["process"]["env"] = serde_json::json!(["DOCKER_HOST=unix:///tmp/custom.sock"]);
        let fixed: serde_json::Value =
            serde_json::from_str(&fix_oci_config(spec, &empty, None, true).unwrap()).unwrap();
        let env: Vec<&str> = fixed["process"]["env"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(
            env.iter().filter(|e| e.starts_with("DOCKER_HOST=")).count(),
            1,
            "{env:?}"
        );
        assert!(env.contains(&"DOCKER_HOST=unix:///tmp/custom.sock"));
    }

    #[test]
    fn fix_oci_config_docker_injects_run_tmpfs_when_cri_omits_it() {
        let empty = k7d::volumes::MountRewriteMap::default();
        let spec = serde_json::json!({
            "root": { "path": "/x" },
            "mounts": [{ "destination": "/proc", "type": "proc", "source": "proc" }]
        });
        let fixed: serde_json::Value =
            serde_json::from_str(&fix_oci_config(spec, &empty, None, true).unwrap()).unwrap();
        let mounts = fixed["mounts"].as_array().unwrap();
        assert_eq!(mounts[0]["destination"], "/proc");
        assert_eq!(mounts[1]["destination"], "/run");
        assert_eq!(mounts[1]["type"], "tmpfs");
        assert_eq!(mounts[2]["destination"], GUEST_DOCKER_SOCK_DIR);
        assert_eq!(mounts[3]["destination"], GUEST_DOCKER_TOOLS_MOUNT);
    }

    #[test]
    fn guest_dockerd_resolv_drops_cluster_dns() {
        let _guard = GuestEnv::unset();
        let dns = k7d::config::GuestNetConfig::from_env().unwrap().dns;
        let out = guest_dockerd_resolv(
            b"search default.svc.cluster.local svc.cluster.local\nnameserver 10.43.0.10\noptions ndots:5\n",
            &dns,
        );
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("search default.svc.cluster.local"));
        assert!(text.contains("options ndots:5"));
        assert!(text.contains("nameserver 1.1.1.1"));
        assert!(text.contains("nameserver 8.8.8.8"));
        assert!(!text.contains("10.43.0.10"));
    }

    #[test]
    fn guest_dockerd_resolv_replaces_nameservers() {
        let out = guest_dockerd_resolv(
            b"nameserver 10.43.0.10\noptions ndots:5\n",
            &["9.9.9.9".to_string()],
        );
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("nameserver 9.9.9.9"));
        assert!(text.contains("options ndots:5"));
        assert!(!text.contains("1.1.1.1"));
        assert!(!text.contains("8.8.8.8"));
        assert!(!text.contains("10.43.0.10"));
    }

    #[test]
    fn docker_registry_mirror_config_is_json() {
        let body = docker_registry_mirror_config("https://mirror.example/v2/");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["registry-mirrors"][0], "https://mirror.example/v2/");
    }

    #[test]
    fn fix_oci_config_docker_does_not_mark_privileged() {
        let empty = k7d::volumes::MountRewriteMap::default();
        let fixed: serde_json::Value =
            serde_json::from_str(&fix_oci_config(docker_oci_spec(), &empty, None, true).unwrap())
                .unwrap();
        assert!(fixed["process"].get("capabilities").is_none());
        assert_ne!(
            fixed["linux"]["resources"]["devices"],
            serde_json::json!([{ "allow": true, "access": "rwm" }])
        );
    }
}
