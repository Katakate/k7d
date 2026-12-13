//! KSM counters a `tree_nodes` reply reports. Reading the files stays
//! in the daemon.

use serde::{Deserialize, Serialize};

/// Process-wide counters from `/proc/<pid>/ksm_stat`.
///
/// Every VM in the process shares these numbers. Per-VM merged pages
/// are [`KsmMember::ksm_merging_pages`].
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KsmProcStat {
    /// `ksm_rmap_items`.
    pub ksm_rmap_items: u64,
    /// `ksm_merging_pages` for the whole process, not one VM.
    pub ksm_merging_pages: u64,
    /// `ksm_process_profit` (bytes). Signed: a process can be negative
    /// while merges are in flight.
    pub ksm_process_profit: i64,
    /// `yes` / `no` from `ksm_merge_any`, empty when the kernel omits it.
    /// k7d never sets `PR_SET_MEMORY_MERGE`, so this stays `no`.
    #[serde(default)]
    pub ksm_merge_any: String,
}

/// KSM counters for one live member, as reported by `tree_nodes`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KsmMember {
    /// Pages of this member's guest VMA that are KSM pages (smaps
    /// `Ksm`/`KSM` kibibytes ÷ 4). Zero when the VMA was not marked
    /// mergeable, or `ksmd` has not merged it yet.
    pub ksm_merging_pages: u64,
    /// The owning process's `ksm_stat`. Same value on every member.
    pub ksm_stat: KsmProcStat,
}
