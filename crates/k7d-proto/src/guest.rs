//! VMM identity and how a host client reaches the guest agent.
//!
//! Serde names for [`Backend`] are `"native"` and `"firecracker"`.
//! [`Default`] is [`Backend::Native`]: a persisted record that omits the
//! field (a 0.11.0 sandbox, an older list reply) stays native. A new
//! [`crate::control::VmConfig`] does not use that default.

use serde::{Deserialize, Serialize};

/// VMM engine a VM runs on.
///
/// Serde names are `"native"` and `"firecracker"`. [`Default`] is
/// [`Backend::Native`], which is what an omitted field means on a
/// persisted record. A new create uses `default_create_backend` in
/// `control` instead, and that is Firecracker.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
    /// In-process KVM VMM (`crates/k7d/src/vm.rs`). One trust domain per
    /// host: every VM of the host shares the daemon process.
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
