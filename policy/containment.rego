package secops.containment

import rego.v1

safe_auto := {"isolate_host", "block_hash", "block_url", "block_domain", "revoke_session", "quarantine_file"}

human_gated := {"patch", "reboot", "broad_segmentation", "bulk_user_disable"}

default_threshold := 5

threshold := input.tenant_config.blast_threshold if input.tenant_config.blast_threshold
else := default_threshold

# An approval counts only if: approver role, not the requester, not expired.
valid_approvals contains a if {
	some a in input.approvals
	"approver" in a.roles
	a.approver != input.actor.id
	a.expires_at > input.now
}

approved if count(valid_approvals) > 0

known if input.action.type in (safe_auto | human_gated)

tier0 if input.action.target_tier == 0

automated if input.actor.kind == "agent"

# Order of evaluation: deny rules first, then approval requirements, else allow.
deny_reasons contains "unknown_action" if not known

deny_reasons contains "missing_input" if not input.action.type

deny_reasons contains "tier0_automation_forbidden" if {
	tier0
	automated
}

needs_approval_reasons contains "tier0" if {
	tier0
	not approved
}

needs_approval_reasons contains "human_gated_action" if {
	input.action.type in human_gated
	not approved
}

needs_approval_reasons contains "not_reversible" if {
	input.action.type in safe_auto
	input.action.reversible != true
	not approved
}

# New tenants start here: a person confirms every action until they turn automatic response on.
needs_approval_reasons contains "tenant_requires_approval" if {
	input.tenant_config.require_approval == true
	not approved
}

needs_approval_reasons contains "blast_radius_over_threshold" if {
	input.action.blast_radius > threshold
	not approved
}

default decision := {"result": "deny", "reasons": ["missing_input"]}

decision := {"result": "deny", "reasons": sort([r | some r in deny_reasons])} if count(deny_reasons) > 0

decision := {"result": "needs_approval", "reasons": sort([r | some r in needs_approval_reasons])} if {
	count(deny_reasons) == 0
	count(needs_approval_reasons) > 0
}

decision := {"result": "allow", "reasons": []} if {
	count(deny_reasons) == 0
	count(needs_approval_reasons) == 0
	input.action.type
}
