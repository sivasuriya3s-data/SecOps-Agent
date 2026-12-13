"""The reactive incident flow, as small steps. Each step is one DB transaction and takes/returns
JSON-friendly data, so the same steps run directly (tests) or as Temporal activities."""

import json
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from sqlalchemy import Engine, text

from ..agents.others import enrich, investigate
from ..agents.runtime import AgentRuntime
from ..agents.triage import triage
from ..control import cases
from ..control.orchestrator import Orchestrator
from ..db import tenant_session
from ..evidence.vault import EvidenceVault
from ..forensics.collector import Collector, allowed_profile
from ..graph.store import GraphStore
from ..llm.gateway import LLMGateway
from . import actions as act


@dataclass
class Services:
    engine: Engine
    gw: LLMGateway
    orch: Orchestrator
    graph: GraphStore
    collector: Collector
    vault: EvidenceVault
    executor: act.Executor
    runtime: AgentRuntime


def step_triage(svc: Services, tid: UUID, alert: dict[str, Any]) -> dict[str, Any]:
    v = triage(svc.gw, tid, alert)
    with tenant_session(tid, svc.engine) as s:
        cid = cases.create_from_alert(s, tid, "triage", alert)
        s.execute(
            text("UPDATE cases SET verdict=CAST(:v AS jsonb), llm_cost_usd=:c WHERE id=:i"),
            {"v": v.model_dump_json(), "c": svc.gw.case_cost(tid, alert["id"]), "i": cid},
        )
        cases.transition(s, tid, cid, "triage", "triaged")
        closed = v.verdict == "false_positive"
        if closed:
            cases.transition(s, tid, cid, "triage", "false_positive")
            cases.transition(s, tid, cid, "triage", "closed")
    return {"case_id": str(cid), "verdict": v.model_dump(), "closed": closed}


def step_investigate(
    svc: Services, tid: UUID, case_id: str, alert: dict[str, Any]
) -> dict[str, Any]:
    with tenant_session(tid, svc.engine) as s:
        cases.transition(s, tid, UUID(case_id), "investigator", "investigating")
        e = svc.runtime.run(tid, case_id, "enrichment", lambda c: enrich(c, svc.graph, alert))
        h = svc.runtime.run(
            tid, case_id, "investigator", lambda c: investigate(c, svc.gw, s, alert)
        )
        cases.timeline(s, tid, UUID(case_id), "investigator", "hypothesis", h.model_dump())
        s.execute(
            text("UPDATE cases SET llm_cost_usd=:c WHERE id=:i"),
            {"c": svc.gw.case_cost(tid, alert["id"]), "i": UUID(case_id)},
        )
    return {"tier": e["tier"], "hypothesis": h.model_dump()}


def step_collect(
    svc: Services, tid: UUID, case_id: str, host: str, tier: int | None
) -> dict[str, Any]:
    profile = "deep" if tier is not None and tier <= 1 else "standard"
    allowed_profile(profile, tier)
    with tenant_session(tid, svc.engine) as s:
        for name, data in svc.collector.collect(host, profile).items():
            svc.vault.put(s, tid, case_id, profile, name, data, "forensics")
        m = svc.vault.manifest(s, tid, case_id)
        cases.timeline(
            s,
            tid,
            UUID(case_id),
            "forensics",
            "evidence_collected",
            {"profile": profile, "items": len(m["items"]), "manifest_sha256": m["manifest_sha256"]},
        )
    return {"profile": profile, "manifest_sha256": m["manifest_sha256"], "items": len(m["items"])}


def step_contain(
    svc: Services, tid: UUID, case_id: str, planned: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """One transaction per action, so what really ran is always on record (and can be undone)."""
    out = []
    for a in planned:
        with tenant_session(tid, svc.engine) as s:
            aid, d = svc.orch.propose_action(s, tid, "containment", UUID(case_id), a)
            status = {"allow": "approved", "deny": "denied", "needs_approval": "pending_approval"}[
                d["result"]
            ]
            if status == "approved":
                status = (
                    "executed" if svc.executor.execute(s, tid, aid, "containment") else "failed"
                )
        out.append(
            {"action_id": str(aid), "type": a["type"], "status": status, "reasons": d["reasons"]}
        )
        if status == "failed":
            raise RuntimeError(
                f"{a['type']} failed; executed so far: "
                f"{[x['type'] for x in out if x['status'] == 'executed']}"
            )
    return out


def step_approve_execute(
    svc: Services, tid: UUID, action_id: str, approver: str, roles: list[str]
) -> str:
    with tenant_session(tid, svc.engine) as s:
        d = svc.orch.approve(s, tid, UUID(action_id), approver, roles)
        if d["result"] != "allow":
            return "pending_approval"
        ok = svc.executor.execute(s, tid, UUID(action_id), approver)
        return "executed" if ok else "failed"


def step_rollback(svc: Services, tid: UUID, case_id: str) -> list[str]:
    done = []
    with tenant_session(tid, svc.engine) as s:
        ids = (
            s.execute(
                text(
                    "SELECT id FROM actions WHERE case_id=:c AND status='executed' "
                    "ORDER BY created_at DESC, id"
                ),
                {"c": UUID(case_id)},
            )
            .scalars()
            .all()
        )
        for i in ids:
            try:
                svc.executor.rollback(s, tid, i, "rollback")
                done.append(str(i))
            except act.NotReversible:
                continue
    return done


def step_close(svc: Services, tid: UUID, case_id: str) -> dict[str, Any]:
    with tenant_session(tid, svc.engine) as s:
        problems = svc.vault.verify(s, tid, case_id, "closer")
        executed = s.execute(
            text("SELECT count(*) FROM actions WHERE case_id=:c AND status='executed'"),
            {"c": UUID(case_id)},
        ).scalar()
        cid = UUID(case_id)
        if executed:
            cases.transition(s, tid, cid, "closer", "contained")
        cases.transition(s, tid, cid, "closer", "resolved")
        cases.transition(s, tid, cid, "closer", "closed")
    return {"evidence_problems": problems, "status": "closed"}


def run_incident(
    svc: Services, tid: UUID, alert: dict[str, Any], iocs: dict[str, list[str]]
) -> dict[str, Any]:
    """alert -> triage -> investigate -> collect -> policy gate -> contain -> close."""
    t = step_triage(svc, tid, alert)
    if t["closed"]:
        return t
    cid = t["case_id"]
    inv = step_investigate(svc, tid, cid, alert)
    ev = step_collect(svc, tid, cid, alert["host"], inv["tier"])
    planned = act.plan(t["verdict"]["verdict"], alert["host"], inv["tier"], iocs)
    contained = step_contain(svc, tid, cid, planned)
    pending = [a for a in contained if a["status"] == "pending_approval"]
    if pending:  # a human must approve; the flow stops here and resumes via step_approve_execute
        return {**t, "evidence": ev, "actions": contained, "status": "awaiting_approval"}
    closed = step_close(svc, tid, cid)
    return {**t, "evidence": ev, "actions": contained, **closed}


__all__ = ["Services", "json", "run_incident"]
