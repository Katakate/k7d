//! Tree types that cross the control socket.
//!
//! [`TreeBudget`], [`NodeState`] and [`PayloadKind`] are the wire shape of
//! the same records the pure model in the daemon's `tree_model` decides
//! on. `ram_soft_limit` stays on that pure copy so this increment does
//! not move the Aeneas translation. The daemon converts at the boundary.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Lifecycle state of a node.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeState {
    /// VM is resident in RAM (running or paused-but-alive).
    Live,
    /// VM state is on disk (`delta.pack` + `cpu.json`); RAM is freed.
    Suspended,
    /// All resources deleted; only metadata remains in `tree.json`.
    Evicted,
}

/// What lives at a snapshot-tree node: a single VM, or a whole cluster of
/// warm-forkable VMs sharing a per-cluster bridge.
///
/// Defaults to [`PayloadKind::Vm`] so `tree.json` files written by earlier
/// k7d still load — the absent `kind` field deserialises to `Vm` and the
/// rest of the on-disk layout is unchanged for VM payloads.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PayloadKind {
    /// Single-VM payload — today's `Vm`-backed tree (back-compat default).
    #[default]
    Vm,
    /// Cluster payload — `N` VMs sharing a per-cluster `ClusterNetwork`
    /// (`ClusterPayload`).
    Cluster,
}

/// Resource budget for a snapshot tree.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeBudget {
    /// Max concurrent live VMs.
    pub max_live_vms: usize,
    /// Max non-reclaimable RAM across live VMs, in bytes.
    pub max_live_ram_bytes: u64,
    /// Max disk usage for `base.mem` + `delta.pack` across all nodes, in bytes.
    pub max_disk_bytes: u64,
    /// Max *restore-chain* depth (non-checkpoint hops to the nearest
    /// `has_base_snapshot` ancestor) before consolidation. Recommended: 1.
    /// Not tree-graph / search depth — a graph of root→child→grandchild
    /// is legal while this stays 1. The quantity capped is
    /// `restore_chain_depth`; the orchestrators enforce it on `resume`.
    pub max_chain_depth: usize,
}

/// Filesystem-safe node id. A `String`, not the pure model's `u64`.
pub type NodeId = String;

/// Orchestrator-side metadata about a tree node, as persisted in
/// `tree.json` and returned over the control socket.
///
/// This is the `String`-keyed twin of the pure `tree_model::NodeInfo`:
/// the orchestrator maintains a `String → u64` id map and derives the pure
/// model from these records at every eviction decision point. The `kind`
/// and `vm_count` fields were added later — older `tree.json` files (no
/// `kind`/`vm_count`) load as a single-VM payload via `serde(default)`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeInfo {
    /// Filesystem-safe identifier.
    pub id: NodeId,
    pub parent: Option<NodeId>,
    pub children: Vec<NodeId>,
    pub state: NodeState,
    /// Number of dirty pages this node's delta captures (0 for root/checkpoints).
    /// For a cluster payload this is the Σ over members.
    pub dirty_page_count: u32,
    /// Whether this node **owns** a `memory.bin` (checkpoint). Distinct
    /// from `Vm::fork_source_base_path`: an in-tree child can `fork_warm`
    /// against an ancestor file without owning a keyframe.
    /// For a cluster payload, every member's `members/{i}/memory.bin`
    /// exists if and only if `has_base_snapshot` is true.
    pub has_base_snapshot: bool,
    pub label: String,
    /// Wall-clock creation time (`UNIX_EPOCH` offset, seconds).
    pub created_at_unix: u64,
    /// Wall-clock time of most recent activity (`UNIX_EPOCH` offset, seconds).
    pub last_active_at_unix: u64,
    /// Whether this node is excluded from auto-eviction.
    pub protected: bool,
    /// Payload kind (Vm or Cluster). Defaults to Vm so legacy
    /// `tree.json` files load unchanged.
    #[serde(default)]
    pub kind: PayloadKind,
    /// Number of *underlying* VMs this payload represents.
    /// 1 for a single-VM payload; N for a cluster of N members.
    /// Defaults to 1 so legacy `tree.json` files load unchanged.
    #[serde(default = "default_vm_count")]
    pub vm_count: u32,
    /// While this node is **Suspended**: the `.k7d-blk-fork-*`
    /// directories holding the reflinked RW disk images its member
    /// VM(s) were running on (one entry per member that had one).
    /// Suspend takes them out of the `Vm` before Drop — they ARE the
    /// node's disk state; resume reflinks fresh copies from them and
    /// then removes them; prune of a suspended node removes them
    /// (CHALLENGES.md #130); eviction does too (bug-candidates #52).
    /// Empty for live, Evicted, and legacy files.
    #[serde(default)]
    pub parked_disk_dirs: Vec<PathBuf>,
    /// While **Suspended**: the tree suspended it under its own RAM
    /// budget rather than because a caller asked. Its at-rest gap was
    /// never part of the episode, so the fork that brings it back
    /// resumes it `crate::fork::ClockMode::Frozen`; an explicit
    /// suspend comes back on the wall clock.
    #[serde(default)]
    pub auto_suspended: bool,
    /// Generation of this node's current `memory.bin`, minted afresh
    /// every time a keyframe is written here. A `delta.pack` records the
    /// generation it was diffed against. `resume` opens that generation's
    /// file, which may be an older one still on disk after a refresh
    /// (CHALLENGES #144). 0 means "unknown": legacy `tree.json` files
    /// and v1 packs.
    #[serde(default)]
    pub base_identity: u64,
    /// Older keyframe generations still on disk. The current generation
    /// is [`Self::base_identity`] / [`Self::base_disk_bytes`]. A refresh
    /// writes a new file and parks the previous generation here until
    /// nothing — a live `cow_base`, a live mapping path, or a suspended
    /// `delta.pack` — still names it.
    #[serde(default)]
    pub retained_keyframes: Vec<RetainedKeyframe>,
    /// Physical bytes this node's `memory.bin` cost the filesystem.
    ///
    /// An incremental keyframe is a reflink clone of its
    /// ancestor plus the dirty pages, so its *logical* length is the
    /// full guest-physical span while it physically adds only the dirt.
    /// `st_blocks` does not help — XFS counts a shared extent in every
    /// file that references it — so the daemon records the true cost at
    /// write time and the tree's usage sum reads that. `None` is a
    /// legacy `tree.json` with no record; those fall back to the file's
    /// logical length, which is what they cost.
    #[serde(default)]
    pub base_disk_bytes: Option<u64>,
}

fn default_vm_count() -> u32 {
    1
}

/// One retired keyframe generation and the bytes it added on disk.
///
/// `st_blocks` cannot answer this: a reflinked `memory.bin` shares
/// extents with its ancestor, and XFS counts those extents in every
/// file (CHALLENGES #152). The writer records the cost.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetainedKeyframe {
    /// Generation number, the same value a `delta.pack` header stores.
    pub identity: u64,
    /// Physical bytes this generation added. Not its logical length.
    pub disk_bytes: u64,
}

impl NodeInfo {
    /// Update `last_active_at_unix` to the orchestrator-supplied `now`.
    pub fn set_last_active(&mut self, now: u64) {
        self.last_active_at_unix = now;
    }
}
