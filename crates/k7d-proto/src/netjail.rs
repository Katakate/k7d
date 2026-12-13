//! Egress policy carried on a tree-create op and on a snapshot record.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

/// Egress posture of one tree. `Open` is the default:
/// the `RuntimeClass` product and every legacy test run unchanged.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressMode {
    /// Today's behaviour — WAN + CNI egress allowed.
    #[default]
    Open,
    /// No WAN egress; CNI/pod-net (intra-node) still forwarded.
    Deny,
    /// Only [`EgressPolicy::allow`] CIDR:port pairs (and
    /// [`EgressPolicy::allow_dns`]) leave the tree.
    Whitelist,
}

/// One whitelist entry: an IPv4 CIDR and a destination port, matched
/// for both TCP and UDP (`RoCEv2` is UDP/4791 — name it explicitly if an
/// ML lab needs RDMA to leave the tree).
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CidrPort {
    /// Destination IPv4 CIDR, e.g. `"140.82.112.0/20"` or a single
    /// address `"10.200.0.1/32"`.
    pub cidr: String,
    /// Destination port (tcp and udp).
    pub port: u16,
}

impl CidrPort {
    /// Validate `cidr` parses as `<ipv4>/<prefix ≤ 32>`.
    fn validate(&self) -> Result<(), String> {
        let (addr, prefix) = self
            .cidr
            .split_once('/')
            .ok_or_else(|| format!("egress allow cidr {:?} must be <addr>/<prefix>", self.cidr))?;
        addr.parse::<Ipv4Addr>()
            .map_err(|e| format!("egress allow cidr {:?}: bad address: {e}", self.cidr))?;
        let p: u8 = prefix
            .parse()
            .map_err(|e| format!("egress allow cidr {:?}: bad prefix: {e}", self.cidr))?;
        if p > 32 {
            return Err(format!("egress allow cidr {:?}: prefix > 32", self.cidr));
        }
        Ok(())
    }
}

/// Per-tree egress policy, threaded from the tree control op
/// (`tree_create_cluster` / `tree_adopt_cluster`; forks inherit their
/// source's policy) into `TreeNetJail::install`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EgressPolicy {
    /// The posture. Default [`EgressMode::Open`].
    #[serde(default)]
    pub mode: EgressMode,
    /// Whitelist-only: destination CIDR:port pairs allowed out.
    #[serde(default)]
    pub allow: Vec<CidrPort>,
    /// Whitelist-only: resolver allowed on udp/tcp 53.
    #[serde(default)]
    pub allow_dns: Option<Ipv4Addr>,
}

impl EgressPolicy {
    /// Validate the policy. Loud on nonsense: `allow`/`allow_dns` on a
    /// non-whitelist mode is a config error, not something to ignore.
    pub fn validate(&self) -> Result<(), String> {
        if self.mode != EgressMode::Whitelist
            && (!self.allow.is_empty() || self.allow_dns.is_some())
        {
            return Err(format!(
                "egress policy: allow/allow_dns are only meaningful with mode=whitelist \
                 (mode is {:?})",
                self.mode
            ));
        }
        for entry in &self.allow {
            entry.validate()?;
        }
        Ok(())
    }
}
