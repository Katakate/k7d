//! Convert `k7d-proto` tree wire types to the pure model and back.
//!
//! The two copies exist so `tree_model.rs` stays free of serde for
//! Aeneas. Their JSON is the same; the tests below check that.

use k7d_proto::{NodeState as WireState, PayloadKind as WireKind, TreeBudget as WireBudget};

use crate::tree_model::{NodeState, PayloadKind, TreeBudget};

/// Pure-model budget from a control-socket budget.
#[must_use]
pub fn budget_to_model(budget: WireBudget) -> TreeBudget {
    TreeBudget {
        max_live_vms: budget.max_live_vms,
        max_live_ram_bytes: budget.max_live_ram_bytes,
        max_disk_bytes: budget.max_disk_bytes,
        max_chain_depth: budget.max_chain_depth,
    }
}

/// Control-socket budget from a pure-model budget.
#[must_use]
pub fn budget_to_wire(budget: TreeBudget) -> WireBudget {
    WireBudget {
        max_live_vms: budget.max_live_vms,
        max_live_ram_bytes: budget.max_live_ram_bytes,
        max_disk_bytes: budget.max_disk_bytes,
        max_chain_depth: budget.max_chain_depth,
    }
}

/// Model budget for a request field, using the wire default when absent.
#[must_use]
pub fn budget_or_default(budget: Option<WireBudget>) -> TreeBudget {
    budget_to_model(budget.unwrap_or_else(k7d_proto::default_tree_budget))
}

/// Pure-model node state from the orchestrator / wire state.
#[must_use]
pub fn state_to_model(state: WireState) -> NodeState {
    match state {
        WireState::Live => NodeState::Live,
        WireState::Suspended => NodeState::Suspended,
        WireState::Evicted => NodeState::Evicted,
    }
}

/// Pure-model payload kind from the orchestrator / wire kind.
#[must_use]
pub fn kind_to_model(kind: WireKind) -> PayloadKind {
    match kind {
        WireKind::Vm => PayloadKind::Vm,
        WireKind::Cluster => PayloadKind::Cluster,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        budget_to_wire, kind_to_model, state_to_model, NodeState, PayloadKind, TreeBudget,
    };

    fn json_eq<A, B>(model: &A, wire: &B)
    where
        A: serde::Serialize,
        B: serde::Serialize,
    {
        let left = serde_json::to_value(model).expect("model json");
        let right = serde_json::to_value(wire).expect("wire json");
        assert_eq!(left, right);
    }

    #[test]
    fn tree_budget_node_state_and_kind_share_json_with_the_wire() {
        let budget = TreeBudget {
            max_live_vms: 8,
            max_live_ram_bytes: 1024,
            max_disk_bytes: 2048,
            max_chain_depth: 4,
        };
        json_eq(&budget, &budget_to_wire(budget));
        json_eq(&NodeState::Live, &k7d_proto::NodeState::Live);
        json_eq(&NodeState::Suspended, &k7d_proto::NodeState::Suspended);
        json_eq(&NodeState::Evicted, &k7d_proto::NodeState::Evicted);
        json_eq(&PayloadKind::Vm, &k7d_proto::PayloadKind::Vm);
        json_eq(&PayloadKind::Cluster, &k7d_proto::PayloadKind::Cluster);
        assert!(matches!(
            state_to_model(k7d_proto::NodeState::Evicted),
            NodeState::Evicted
        ));
        assert!(matches!(
            kind_to_model(k7d_proto::PayloadKind::Cluster),
            PayloadKind::Cluster
        ));
    }
}
