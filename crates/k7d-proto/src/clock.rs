//! How a restore rebases the guest clock. Wire names are `"wall"` and
//! `"frozen"`.

use serde::{Deserialize, Serialize};

/// How a restore rebases the guest kvmclock.
///
/// `wall` is today's behavior and the default: `KVM_SET_CLOCK` is the
/// captured reading plus the wall time the snapshot spent at rest,
/// scaled by the VM's dilation. `frozen` does not add that gap, so
/// guest time stands still. A frozen guest disagrees with the real
/// world: certificates that expired while it was paused still look
/// valid inside it, and a certificate it issued can look not-yet-valid
/// to a client on the host.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClockMode {
    /// Add the at-rest gap. The guest wakes at real now.
    #[default]
    Wall,
    /// Do not add the at-rest gap.
    Frozen,
}

impl ClockMode {
    /// `"wall"` / `"frozen"`, as on the wire.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wall => "wall",
            Self::Frozen => "frozen",
        }
    }
}
