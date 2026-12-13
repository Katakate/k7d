//! Which virtio bus a VM's devices sit on.
//!
//! Chosen once per VM. The two never mix inside one guest.

use serde::{Deserialize, Serialize};

/// Which bus a VM's virtio devices sit on. Chosen once per VM; the two
/// never mix inside one guest.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    /// virtio-mmio, version 2 — every k7d guest so far.
    #[default]
    Mmio,
    /// virtio-pci modern functions behind the legacy bus in this module.
    Pci,
}

impl std::fmt::Display for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Mmio => "mmio",
            Self::Pci => "pci",
        })
    }
}
