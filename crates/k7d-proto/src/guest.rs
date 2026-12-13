//! VMM identity and how a host client reaches the guest agent.
//!
//! Serde names for [`Backend`] are `"native"` and `"firecracker"`.
//! An omitted field deserialises as [`Backend::Native`].

use serde::{Deserialize, Serialize};

/// VMM engine a VM is created on.
///
/// Serde names are `"native"` and `"firecracker"`. Omitted fields
/// deserialise as [`Backend::Native`].
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
    /// In-process KVM VMM (`crates/k7d/src/vm.rs`).
    #[default]
    Native,
    /// Stock Firecracker under the stock jailer.
    Firecracker,
}

/// How a host-side client reaches the guest agent.
///
/// Native guests listen on vsock. Firecracker adds a vsock-UDS variant.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentEndpoint {
    /// `AF_VSOCK` connect to `cid` on the host.
    Vsock {
        /// Guest vsock CID.
        cid: u64,
    },
    /// Firecracker's vsock Unix-socket proxy: connect to `path`, send
    /// `CONNECT <agent port>\n`, expect `OK <port>\n`
    /// (the host client sends `CONNECT <port>` and expects `OK <port>`).
    FcUds {
        /// Host path of the microVM's `run/v.sock`.
        path: String,
    },
}
