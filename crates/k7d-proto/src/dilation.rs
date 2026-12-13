//! Dilation-policy knobs carried on tree control ops.
//!
//! Resolving omitted fields onto the daemon's module constants stays in
//! the daemon: those constants are policy, not part of the wire.

use serde::{Deserialize, Serialize};

/// Which way a tree's dilation loop may move the factor.
///
/// Set on `tree_create` / `tree_create_cluster` / `tree_adopt_cluster`.
/// A fork copies the source node's mode unless the fork request sets
/// one. [`Self::Fixed`] is the default and starts no loop, so a tree
/// that omits the field keeps today's create-time factor.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DilationPolicyMode {
    /// Do not sample and do not call `SetDilation`.
    #[default]
    Fixed,
    /// `DilationPolicy`: drop when saturated, never raise.
    Down,
    /// `TrackingPolicy`: drop when saturated, raise when quiet.
    Track,
}

impl DilationPolicyMode {
    /// Wire / log name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fixed => "fixed",
            Self::Down => "down",
            Self::Track => "track",
        }
    }
}

/// Caller knobs for one tree's dilation loop.
///
/// Omitted fields are the module constants (`WINDOW`, `SATURATED`,
/// `QUIET`, one second, `LADDER`). `None` for the whole struct — the
/// request field was absent — is `PolicyConfig::default`. `fixed`
/// still validates this and still starts no thread.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct DilationPolicyConfig {
    /// Observations a decision rests on. `None` is `WINDOW`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<usize>,
    /// Drop at this fraction of vCPUs awake. `None` is `SATURATED`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saturated: Option<f64>,
    /// Raise at this fraction or below. `None` is `QUIET`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiet: Option<f64>,
    /// Milliseconds between samples. `None` is 1000. A fork that sets
    /// this is refused: the tree has one loop and one sleep.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cadence_ms: Option<u64>,
    /// Rungs, highest first. `None` is `LADDER`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ladder: Option<Vec<u32>>,
}
