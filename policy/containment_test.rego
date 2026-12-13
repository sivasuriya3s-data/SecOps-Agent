package secops.containment_test

import data.secops.containment

base := {
	"tenant": "t1",
	"tenant_config": {"blast_threshold": 5},
	"action": {"type": "isolate_host", "target": "web-1", "target_tier": 2, "reversible": true, "blast_radius": 2},
	"actor": {"id": "agent-containment", "kind": "agent"},
	"approvals": [],
}

with_action(a) := object.union(base, {"action": a})

good_approval := {"approver": "bob", "roles": ["approver"], "expires_at": 2000}

test_safe_action_allowed if {
	r := containment.decision with input as base
	r.result == "allow"
}

test_tier0_agent_action_denied if {
	r := containment.decision with input as with_action({"type": "isolate_host", "target": "dc-1", "target_tier": 0, "reversible": true, "blast_radius": 1})
	r.result == "deny"
}

test_tier0_human_without_approval_needs_approval if {
	i := object.union(with_action({"type": "isolate_host", "target": "dc-1", "target_tier": 0, "reversible": true, "blast_radius": 1}), {"actor": {"id": "alice", "kind": "human"}})
	r := containment.decision with input as i
	r.result == "needs_approval"
}

test_tier0_denied_for_agent_even_with_approval if {
	i := object.union(with_action({"type": "isolate_host", "target": "dc-1", "target_tier": 0, "reversible": true, "blast_radius": 1}), {"approvals": [good_approval], "now": 1000})
	r := containment.decision with input as i
	r.result == "deny"
}

test_tier0_human_with_approval_allowed if {
	i := object.union(with_action({"type": "isolate_host", "target": "dc-1", "target_tier": 0, "reversible": true, "blast_radius": 1}), {"actor": {"id": "alice", "kind": "human"}, "approvals": [good_approval], "now": 1000})
	r := containment.decision with input as i
	r.result == "allow"
}

test_gated_action_needs_approval if {
	r := containment.decision with input as with_action({"type": "reboot", "target": "web-1", "target_tier": 2, "reversible": false, "blast_radius": 1})
	r.result == "needs_approval"
}

test_gated_action_allowed_with_valid_approval if {
	i := object.union(with_action({"type": "reboot", "target": "web-1", "target_tier": 2, "reversible": false, "blast_radius": 1}), {"approvals": [good_approval], "now": 1000})
	r := containment.decision with input as i
	r.result == "allow"
}

test_expired_approval_rejected if {
	i := object.union(with_action({"type": "reboot", "target": "web-1", "target_tier": 2, "reversible": false, "blast_radius": 1}), {"approvals": [good_approval], "now": 3000})
	r := containment.decision with input as i
	r.result == "needs_approval"
}

test_self_approval_rejected if {
	a := object.union(good_approval, {"approver": "agent-containment"})
	i := object.union(with_action({"type": "reboot", "target": "web-1", "target_tier": 2, "reversible": false, "blast_radius": 1}), {"approvals": [a], "now": 1000})
	r := containment.decision with input as i
	r.result == "needs_approval"
}

test_wrong_role_approval_rejected if {
	a := object.union(good_approval, {"roles": ["analyst"]})
	i := object.union(with_action({"type": "reboot", "target": "web-1", "target_tier": 2, "reversible": false, "blast_radius": 1}), {"approvals": [a], "now": 1000})
	r := containment.decision with input as i
	r.result == "needs_approval"
}

test_blast_radius_over_threshold_needs_approval if {
	r := containment.decision with input as with_action({"type": "isolate_host", "target": "web-1", "target_tier": 2, "reversible": true, "blast_radius": 6})
	r.result == "needs_approval"
}

test_tenant_threshold_respected if {
	i := object.union(with_action({"type": "isolate_host", "target": "web-1", "target_tier": 2, "reversible": true, "blast_radius": 6}), {"tenant_config": {"blast_threshold": 10}})
	r := containment.decision with input as i
	r.result == "allow"
}

test_unknown_action_denied if {
	r := containment.decision with input as with_action({"type": "format_disk", "target": "web-1", "target_tier": 2, "reversible": false, "blast_radius": 1})
	r.result == "deny"
}

test_missing_input_denies_by_default if {
	r := containment.decision with input as {}
	r.result == "deny"
}

test_irreversible_safe_action_needs_approval if {
	r := containment.decision with input as with_action({"type": "quarantine_file", "target": "f", "target_tier": 2, "reversible": false, "blast_radius": 1})
	r.result == "needs_approval"
}
