"""Agent orchestrator: role boundaries, separation of duties, policy-gated actions, audit."""

import json
import time
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import text
from sqlalchemy.orm import Session

from .. import audit
from ..graph.store import GraphStore
from .cases import timeline
from .policy import PolicyEngine

# What each agent may do. Nothing here can approve: approval is a human-only capability.
CAPABILITIES: dict[str, set[str]] = {
    "triage": {"read_case", "score", "close_false_positive"},
    "enrichment": {"read_case", "enrich"},
    "correlation": {"read_case", "correlate"},
    "investigator": {"read_case", "enrich", "propose_evidence_collection"},
    "threat_intel": {"read_case", "intel"},
    "containment": {"read_case", "propose_containment"},
    "hunt": {"read_case", "read_only_query"},
    "narrator": {"read_case", "write_narrative"},
}
APPROVAL_TTL = 3600
# Actions whose target is an indicator or account, not an asset: they have no criticality tier.
IOC_ACTIONS = {"block_hash", "block_url", "block_domain", "revoke_session", "bulk_user_disable"}


class RoleViolation(PermissionError):
    pass


def require(agent: str, capability: str) -> None:
    if capability not in CAPABILITIES.get(agent, set()):
        raise RoleViolation(f"{agent} may not {capability}")


class Orchestrator:
    def __init__(
        self, policy: PolicyEngine, graph: GraphStore, tenant_config: dict[str, Any] | None = None
    ) -> None:
        self.policy, self.graph, self.cfg = policy, graph, tenant_config or {}

    def _cfg(self, s: Session, tid: UUID) -> dict[str, Any]:
        """Only the settings policy understands; the tenant's own values win."""
        own = s.execute(text("SELECT config FROM tenants WHERE id=:i"), {"i": tid}).scalar() or {}
        keep = ("blast_threshold", "require_approval")
        return {**self.cfg, **{k: own[k] for k in keep if k in own}}

    def _input(
        self,
        tid: UUID,
        actor_id: str,
        kind: str,
        a: dict[str, Any],
        approvals: list[dict[str, Any]],
        cfg: dict[str, Any],
    ) -> dict[str, Any]:
        t = str(tid)
        br = self.graph.blast_radius(t, a["target"])
        tier = None if a["type"] in IOC_ACTIONS else self.graph.tier(t, a["target"])
        return {
            "tenant": t,
            "tenant_config": cfg,
            "now": int(time.time()),
            "actor": {"id": actor_id, "kind": kind},
            "action": {
                "type": a["type"],
                "target": a["target"],
                # unknown asset => treat as Tier 0 (safest assumption)
                "target_tier": None if a["type"] in IOC_ACTIONS else (0 if tier is None else tier),
                "reversible": a.get("reversible", True),
                "blast_radius": len(br["reachable"]),
            },
            "approvals": approvals,
        }

    def assess(
        self, s: Session, tid: UUID, agent: str, action: dict[str, Any], kind: str = "agent"
    ) -> dict[str, Any]:
        """The policy's decision for an action, recording nothing. It calls the policy engine and
        the asset graph, so callers do it before taking locks they want to hold only briefly."""
        return self.policy.decide(self._input(tid, agent, kind, action, [], self._cfg(s, tid)))

    def propose_action(
        self,
        s: Session,
        tid: UUID,
        agent: str,
        case_id: UUID | None,
        action: dict[str, Any],
        kind: str = "agent",
        decision: dict[str, Any] | None = None,
    ) -> tuple[UUID, dict[str, Any]]:
        """kind="human" is a person asking for an action; the API has already checked their role."""
        if kind == "agent":
            require(agent, "propose_containment")
        d = decision or self.assess(
            s, tid, agent, action, kind
        )  # decision: made earlier by assess()
        status = {"allow": "approved", "deny": "denied", "needs_approval": "pending_approval"}[
            d["result"]
        ]
        aid = uuid4()
        s.execute(
            text(
                "INSERT INTO actions (id,tenant_id,case_id,type,target,params,requester,"
                "status,decision) VALUES (:i,:t,:c,:ty,:tg,CAST(:p AS jsonb),:r,:st,"
                "CAST(:d AS jsonb))"
            ),
            {
                "i": aid,
                "t": tid,
                "c": case_id,
                "ty": action["type"],
                "tg": action["target"],
                "p": json.dumps(
                    {
                        **action.get("params", {}),
                        "reversible": action.get("reversible", True),
                        "requester_kind": kind,
                    }
                ),
                "r": agent,
                "st": status,
                "d": json.dumps(d),
            },
        )
        audit.record(s, tid, agent, "policy.decision", {"action": str(aid), **d})
        if case_id:
            timeline(s, tid, case_id, agent, "action_proposed", {"action": str(aid), **d})
        return aid, d

    def approve(
        self, s: Session, tid: UUID, action_id: UUID, approver: str, roles: list[str]
    ) -> dict[str, Any]:
        """Human approval. Re-evaluated by policy: wrong role / self-approval / expiry is rejected."""
        row = (
            s.execute(
                text(
                    "SELECT type,target,params,requester,status FROM actions WHERE id=:i FOR UPDATE"
                ),
                {"i": action_id},
            )
            .mappings()
            .one()
        )
        if row["status"] != "pending_approval":
            raise ValueError(f"action is {row['status']}")
        appr = {"approver": approver, "roles": roles, "expires_at": int(time.time()) + APPROVAL_TTL}
        s.execute(
            text(
                "INSERT INTO approvals (tenant_id,action_id,approver,roles,expires_at) "
                "VALUES (:t,:a,:ap,CAST(:r AS jsonb),:e)"
            ),
            {
                "t": tid,
                "a": action_id,
                "ap": approver,
                "r": json.dumps(roles),
                "e": appr["expires_at"],
            },
        )
        action = {"type": row["type"], "target": row["target"], **(row["params"] or {})}
        # The requester is the actor of record, so requester != approver is enforced by Rego.
        kind = (row["params"] or {}).get("requester_kind", "agent")
        d = self.policy.decide(
            self._input(tid, row["requester"], kind, action, [appr], self._cfg(s, tid))
        )
        new = "approved" if d["result"] == "allow" else "pending_approval"
        s.execute(
            text(
                "UPDATE actions SET status=:s, decision=CAST(:d AS jsonb), updated_at=now() "
                "WHERE id=:i"
            ),
            {"s": new, "d": json.dumps(d), "i": action_id},
        )
        audit.record(s, tid, approver, "approval.recorded", {"action": str(action_id), "result": d})
        return d
