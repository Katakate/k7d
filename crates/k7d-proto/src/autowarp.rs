//! Auto-warp mode and the counters an `auto_warp_status` reply carries.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// What the policy loop is doing for one cluster.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AutoWarpMode {
    /// No policy loop. `AutoWarp { mode: off }` stops a running one.
    Off,
    /// Probe at `PROBE_RUN_PER_PAUSE`; when the whole cluster is provably
    /// idle, jump to just before its earliest armed deadline.
    Jump,
    /// Warp by `MICRO_QUANTUM` every `MICRO_QUANTUM` regardless of
    /// idleness. Atomicity comes from the pause; the fidelity cost is
    /// timers firing late by at most the quantum.
    Micro,
}

impl AutoWarpMode {
    /// Name used on the wire and in log lines.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            AutoWarpMode::Off => "off",
            AutoWarpMode::Jump => "jump",
            AutoWarpMode::Micro => "micro",
        }
    }
}

/// Serialisable snapshot of the daemon's `AutoWarpCounters`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoWarpStats {
    /// Cycles attempted.
    pub cycles: u64,
    /// Cycles that moved the cluster's clocks.
    pub warps: u64,
    /// Guest time added, summed over every warp.
    pub guest_ns_added: u64,
    /// Host wall time the cluster spent paused, summed over every cycle
    /// — declines included, because a decline costs the same pause.
    pub wall_ns_paused: u64,
    /// Of that, the part spent stopping the members.
    #[serde(default)]
    pub pause_ns: u64,
    /// Of the pause, summed over members: freezing the virtio backends.
    #[serde(default)]
    pub freeze_ns: u64,
    /// Of the pause, summed over members: getting the vCPUs out of
    /// `KVM_RUN`.
    #[serde(default)]
    pub stop_vcpus_ns: u64,
    /// How many signals it took in total. One per vCPU per cycle means
    /// every first signal landed.
    #[serde(default)]
    pub stop_signal_rounds: u64,
    /// Of the pause, summed over members: waiting for the virtio worker
    /// threads to park.
    #[serde(default)]
    pub quiesce_ns: u64,
    /// The part spent on the predicate and the target.
    #[serde(default)]
    pub decide_ns: u64,
    /// The part spent moving the clocks.
    #[serde(default)]
    pub warp_ns: u64,
    /// The part spent starting the members again.
    #[serde(default)]
    pub resume_ns: u64,
    /// Members that failed to resume after a cycle. Non-zero is a bug,
    /// not a tuning signal: the loop logs each one at error level.
    #[serde(default)]
    pub resume_failures: u64,
    /// Measured APIC bus cycle in femtoseconds; absent until the loop
    /// has calibrated (see `Vm::calibrate_apic_bus_cycle_ns`).
    #[serde(default)]
    pub apic_bus_cycle_fs: Option<u64>,
    /// Declines by reason; reasons that never fired are absent.
    #[serde(default)]
    pub declines: BTreeMap<String, u64>,
}

impl AutoWarpStats {
    /// Guest time added per unit of host time spent paused — how much
    /// the pauses bought, in the only two clocks not being manipulated.
    ///
    /// This is *not* the cluster's speedup: guest time also passes
    /// while the cluster runs. Speedup is `(wall + added) / wall` over
    /// the whole run, which only the caller's own wall clock knows.
    /// Nanosecond counters cross an `f64` mantissa only after 52 days
    /// of accumulated pause, which no policy loop reaches.
    #[allow(clippy::cast_precision_loss)]
    #[must_use]
    pub fn guest_per_wall_paused(&self) -> f64 {
        if self.wall_ns_paused == 0 {
            return 0.0;
        }
        self.guest_ns_added as f64 / self.wall_ns_paused as f64
    }
}
