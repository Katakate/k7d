//! Control-socket and guest-agent wire types.
//!
//! Serde and the standard library only. The daemon, the shim and the
//! guest agent speak these types; the agent protocol is defined once.

pub mod agent;
pub mod autowarp;
pub mod bundle;
pub mod capabilities;
pub mod clock;
pub mod control;
pub mod dilation;
pub mod guest;
pub mod ksm;
pub mod netjail;
pub mod snapshot;
pub mod transport;
pub mod tree;
pub mod version;

pub use agent::AGENT_VSOCK_PORT;
pub use autowarp::{AutoWarpMode, AutoWarpStats};
pub use capabilities::{for_backend, unsupported, BackendCapabilities, Capabilities, Capability};
pub use clock::ClockMode;
pub use control::{
    default_tree_budget, socket_path_from_env, Client, Request, Response, VmConfig, DEFAULT_SOCKET,
};
pub use dilation::{DilationPolicyConfig, DilationPolicyMode};
pub use guest::{AgentEndpoint, Backend};
pub use ksm::{KsmMember, KsmProcStat};
pub use netjail::{CidrPort, EgressMode, EgressPolicy};
pub use transport::Transport;
pub use tree::{NodeInfo, NodeState, PayloadKind, RetainedKeyframe, TreeBudget};
pub use version::{
    accept_control_hello, accept_version, AGENT_PROTO_VERSION, CONTROL_PROTO_NAME,
    CONTROL_PROTO_VERSION,
};
