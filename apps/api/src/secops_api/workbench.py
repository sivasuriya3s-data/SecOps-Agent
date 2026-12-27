"""Workbench API: cases, approvals, metrics, query builder, tickets."""

from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel
from sqlalchemy import text

from . import audit, queries
from .auth import Principal, require_role
from .control import cases
from .db import tenant_session
from .errors import ApiError
from .telemetry import tag_tenant

router = APIRouter(prefix="/api/v1")
ANY = ("admin", "analyst", "approver", "auditor", "read-only")


def p_any(p: Annotated[Principal, Depends(require_role(*ANY))]) -> Principal:
    tag_tenant(str(p.tenant_id))
    return p


P = Annotated[Principal, Depends(p_any)]


@router.get("/cases")
def list_cases(p: P, status: str | None = None) -> list[dict[str, Any]]:
    with tenant_session(p.tenant_id) as s:
        return [
            {
                **c,
                "id": str(c["id"]),
                "llm_cost_usd": float(c["llm_cost_usd"]),
                "sla_due": c["sla_due"].isoformat(),
                "created_at": c["created_at"].isoformat(),
            }
            for c in cases.list_cases(s, status)
        ]


@router.get("/cases/{case_id}")
def get_case(case_id: UUID, p: P) -> dict[str, Any]:
    with tenant_session(p.tenant_id) as s:
        c = (
            s.execute(
                text(
                    "SELECT id,title,severity,status,confidence,score,host,verdict,sla_due,"
                    "llm_cost_usd FROM cases WHERE id=:i"
                ),
                {"i": case_id},
            )
            .mappings()
            .first()
        )
        if not c:
            raise ApiError(404, "not_found", "Case not found")
        tl = (
            s.execute(
                text("SELECT at,actor,kind,detail FROM case_timeline WHERE case_id=:i ORDER BY id"),
                {"i": case_id},
            )
            .mappings()
            .all()
        )
        acts = (
            s.execute(
                text(
                    "SELECT id,type,target,status,requester,decision FROM actions "
                    "WHERE case_id=:i ORDER BY created_at"
                ),
                {"i": case_id},
            )
            .mappings()
            .all()
        )
        ev = (
            s.execute(
                text(
                    "SELECT item_key,sha256,event,actor,at FROM evidence_custody WHERE "
                    "case_id=:i ORDER BY id"
                ),
                {"i": str(case_id)},
            )
            .mappings()
            .all()
        )
        return {
            "case": {
                **c,
                "id": str(c["id"]),
                "llm_cost_usd": float(c["llm_cost_usd"]),
                "sla_due": c["sla_due"].isoformat(),
            },
            "timeline": [{**t, "at": t["at"].isoformat()} for t in tl],
            "actions": [{**a, "id": str(a["id"])} for a in acts],
            "evidence": [{**e, "at": e["at"].isoformat()} for e in ev],
        }


@router.get("/approvals")
def inbox(
    p: Annotated[Principal, Depends(require_role("admin", "approver", "analyst"))],
) -> list[dict[str, Any]]:
    tag_tenant(str(p.tenant_id))
    with tenant_session(p.tenant_id) as s:
        rows = (
            s.execute(
                text(
                    "SELECT id,case_id,type,target,requester,decision FROM actions "
                    "WHERE status='pending_approval' ORDER BY created_at"
                )
            )
            .mappings()
            .all()
        )
        return [
            {**r, "id": str(r["id"]), "case_id": str(r["case_id"]) if r["case_id"] else None}
            for r in rows
        ]


@router.post("/approvals/{action_id}/approve")
def approve(
    action_id: UUID,
    request: Request,
    p: Annotated[Principal, Depends(require_role("admin", "approver"))],
) -> dict[str, str]:
    tag_tenant(str(p.tenant_id))
    st = request.app.state
    with tenant_session(p.tenant_id) as s:
        d = st.orch.approve(s, p.tenant_id, action_id, p.sub, sorted(p.roles))
        if d["result"] != "allow":
            return {"status": "pending_approval", "reasons": ",".join(d["reasons"])}
        ok = st.executor.execute(s, p.tenant_id, action_id, p.sub)
        return {"status": "executed" if ok else "failed"}


@router.post("/approvals/{action_id}/reject")
def reject(
    action_id: UUID,
    p: Annotated[Principal, Depends(require_role("admin", "approver"))],
) -> dict[str, str]:
    """A human says no. The action never runs; the decision is audited."""
    tag_tenant(str(p.tenant_id))
    with tenant_session(p.tenant_id) as s:
        row = s.execute(
            text(
                "UPDATE actions SET status='rejected', updated_at=now() WHERE id=:i AND "
                "status='pending_approval' RETURNING case_id"
            ),
            {"i": action_id},
        ).first()
        if row is None:
            raise ApiError(409, "not_pending", "Action is not awaiting approval")
        audit.record(s, p.tenant_id, p.sub, "action.rejected", {"action": str(action_id)})
        if row[0]:
            cases.timeline(
                s, p.tenant_id, row[0], p.sub, "action_rejected", {"action": str(action_id)}
            )
    return {"status": "rejected"}


@router.get("/cases/{case_id}/narrative")
def narrative(case_id: UUID, p: P) -> dict[str, Any]:
    """Executive-readable story. Rejects invented facts and falls back to a plain template."""
    from .agents.heuristic_backend import HeuristicBackend
    from .hunt.narrator import narrate
    from .llm.gateway import LLMGateway

    tag_tenant(str(p.tenant_id))
    with tenant_session(p.tenant_id) as s:
        c = (
            s.execute(
                text("SELECT title,severity,status,host,verdict,id FROM cases WHERE id=:i"),
                {"i": case_id},
            )
            .mappings()
            .first()
        )
        if c is None:
            raise ApiError(404, "not_found", "Case not found")
        acts = (
            s.execute(
                text("SELECT type,target,status FROM actions WHERE case_id=:i ORDER BY created_at"),
                {"i": case_id},
            )
            .mappings()
            .all()
        )
        ev = s.execute(
            text("SELECT count(*) FROM evidence_custody WHERE case_id=:i"), {"i": str(case_id)}
        ).scalar()
    facts = {
        "case_id": str(case_id),
        "title": c["title"],
        "severity": c["severity"],
        "status": c["status"],
        "host": c["host"],
        "verdict": (c["verdict"] or {}).get("verdict", "not triaged"),
        "evidence_items": int(ev or 0),
        "actions": [dict(a) for a in acts],
    }
    story, source = narrate(
        LLMGateway(HeuristicBackend(), default_budget_usd=1e9), p.tenant_id, facts
    )
    return {**story.model_dump(), "source": source}


@router.post("/approvals/{action_id}/rollback")
def rollback(
    action_id: UUID,
    request: Request,
    p: Annotated[Principal, Depends(require_role("admin", "approver"))],
) -> dict[str, str]:
    tag_tenant(str(p.tenant_id))
    try:
        with tenant_session(p.tenant_id) as s:
            request.app.state.executor.rollback(s, p.tenant_id, action_id, p.sub)
    except ValueError as e:  # not executed yet, or already rolled back
        raise ApiError(409, "not_rollbackable", str(e)) from e
    return {"status": "rolled_back"}


@router.get("/metrics")
def metrics(p: P) -> dict[str, Any]:
    with tenant_session(p.tenant_id) as s:
        row = (
            s.execute(
                text(
                    "SELECT count(*) total,"
                    " count(*) FILTER (WHERE status='closed') closed,"
                    " count(*) FILTER (WHERE status IN ('false_positive') OR (status='closed' AND "
                    "   verdict->>'verdict'='false_positive')) noise,"
                    " coalesce(avg(extract(epoch FROM updated_at-created_at)) FILTER (WHERE status='closed'),0) mttr,"
                    " coalesce(sum(llm_cost_usd),0) cost FROM cases"
                )
            )
            .mappings()
            .one()
        )
        a = (
            s.execute(
                text(
                    "SELECT count(*) FILTER (WHERE status IN ('executed','rolled_back') AND NOT EXISTS "
                    "(SELECT 1 FROM approvals ap WHERE ap.action_id=actions.id)) auto,"
                    " count(*) FILTER (WHERE status IN ('executed','rolled_back') AND EXISTS "
                    "(SELECT 1 FROM approvals ap WHERE ap.action_id=actions.id)) approved FROM actions"
                )
            )
            .mappings()
            .one()
        )
        by_status: dict[str, int] = dict(
            s.execute(text("SELECT status, count(*) FROM cases GROUP BY status")).all()
        )
        by_severity = {
            str(k): v
            for k, v in s.execute(text("SELECT severity, count(*) FROM cases GROUP BY severity"))
        }
        pending = s.execute(
            text("SELECT count(*) FROM actions WHERE status='pending_approval'")
        ).scalar()
        # Counts at each stage of the governed pipeline, for the overview flow.
        stg = (
            s.execute(
                text(
                    "SELECT (SELECT count(*) FROM cases WHERE verdict IS NOT NULL) triaged,"
                    " (SELECT count(*) FROM cases WHERE verdict->>'verdict' <> 'false_positive')"
                    "   investigated,"
                    " (SELECT count(*) FROM actions) policy_checked,"
                    " (SELECT count(*) FROM actions WHERE status IN ('executed','rolled_back'))"
                    "   contained,"
                    " (SELECT count(*) FROM audit_log) audited"
                )
            )
            .mappings()
            .one()
        )
    return {
        "volume": row["total"],
        "closed": row["closed"],
        "mttr_seconds": float(row["mttr"]),
        "noise_removed_pct": round(100 * row["noise"] / row["total"], 1) if row["total"] else 0,
        "actions_auto": a["auto"],
        "actions_approved": a["approved"],
        "llm_cost_usd": float(row["cost"]),
        "by_status": by_status,
        "by_severity": by_severity,
        "pending_approvals": int(pending or 0),
        "stages": {"ingested": row["total"], **dict(stg)},
    }


@router.get("/activity")
def activity(p: P, limit: int = 25) -> list[dict[str, Any]]:
    """Latest agent, policy and human steps across all cases, newest first."""
    with tenant_session(p.tenant_id) as s:
        rows = (
            s.execute(
                text(
                    "SELECT t.at, t.actor, t.kind, c.id AS case_id, c.title, c.severity "
                    "FROM case_timeline t JOIN cases c ON c.id = t.case_id "
                    "ORDER BY t.id DESC LIMIT :n"
                ),
                {"n": max(1, min(limit, 100))},
            )
            .mappings()
            .all()
        )
    return [{**r, "at": r["at"].isoformat(), "case_id": str(r["case_id"])} for r in rows]


@router.get("/integrations")
def integrations(request: Request, p: P) -> list[dict[str, str]]:
    """What each connector really is right now. 'mock' means a stand-in, never a live system."""
    import os

    from .connectors.fakes import FakeEdr

    st = request.app.state
    graph = type(st.orch.graph).__name__
    real_llm = bool(os.environ.get("ANTHROPIC_API_KEY"))
    return [
        {"name": "Policy engine", "vendor": "Open Policy Agent", "mode": "real"},
        {"name": "Case store", "vendor": "PostgreSQL (row-level security)", "mode": "real"},
        {
            "name": "Asset graph",
            "vendor": "Neo4j" if graph == "Neo4jGraph" else "In-memory CMDB",
            "mode": "real" if graph == "Neo4jGraph" else "mock",
        },
        {
            "name": "EDR / containment",
            "vendor": "In-memory EDR" if isinstance(st.executor.edr, FakeEdr) else "Wazuh",
            "mode": "mock" if isinstance(st.executor.edr, FakeEdr) else "real",
        },
        {
            "name": "Event bus",
            "vendor": "NATS JetStream",
            "mode": "real" if st.nats_url else "off",
        },
        {"name": "SIEM search", "vendor": "Sample SIEM", "mode": "mock"},
        {"name": "Ticketing", "vendor": "Sample ticketing", "mode": "mock"},
        {
            "name": "Language model",
            "vendor": "Claude via LiteLLM" if real_llm else "Rules-based stand-in",
            "mode": "real" if real_llm else "mock",
        },
    ]


class NL(BaseModel):
    text: str


class RunQ(BaseModel):
    query: str
    reviewed: bool = False


@router.post("/query/translate")
def translate(body: NL, p: P) -> dict[str, object]:
    return queries.translate(body.text)


class Ingest(BaseModel):
    raw: dict[str, Any]


@router.post("/ingest/{source}", status_code=202)
async def ingest(
    source: str,
    body: Ingest,
    request: Request,
    p: Annotated[Principal, Depends(require_role("admin", "analyst"))],
) -> dict[str, str]:
    """Raw event -> NATS JetStream (tenant-scoped subject). The worker parses and stores it."""
    from .ingest.bus import NatsBus

    tag_tenant(str(p.tenant_id))
    if not request.app.state.nats_url:
        raise ApiError(503, "bus_unavailable", "Event bus is not configured")
    await NatsBus(request.app.state.nats_url).publish(
        f"t.{p.tenant_id}.raw.{source}",
        {"tenant": str(p.tenant_id), "source": source, "raw": body.raw},
    )
    return {"status": "queued"}


@router.post("/query/run")
def run_query(
    body: RunQ, request: Request, p: Annotated[Principal, Depends(require_role("admin", "analyst"))]
) -> dict[str, Any]:
    tag_tenant(str(p.tenant_id))
    if not body.reviewed:
        raise ApiError(400, "review_required", "A human must review the query before it runs")
    with tenant_session(p.tenant_id) as s:
        audit.record(s, p.tenant_id, p.sub, "query.run", {"query": body.query})
    return {"results": request.app.state.siem.search(body.query)}


@router.post("/cases/{case_id}/ticket", status_code=201)
def make_ticket(
    case_id: UUID,
    request: Request,
    p: Annotated[Principal, Depends(require_role("admin", "analyst"))],
) -> dict[str, str]:
    tag_tenant(str(p.tenant_id))
    with tenant_session(p.tenant_id) as s:
        c = (
            s.execute(text("SELECT title,severity FROM cases WHERE id=:i"), {"i": case_id})
            .mappings()
            .first()
        )
        if not c:
            raise ApiError(404, "not_found", "Case not found")
        t: dict[str, str] = request.app.state.tickets.create(
            c["title"], f"Case {case_id}", c["severity"]
        )
        cases.timeline(s, p.tenant_id, case_id, p.sub, "ticket_created", t)
        audit.record(s, p.tenant_id, p.sub, "ticket.created", {"case": str(case_id), **t})
        return t


@router.get("/cases/{case_id}/graph")
def case_graph(case_id: UUID, request: Request, p: P) -> dict[str, Any]:
    """Blast radius of the case's host, for the attack-graph view."""
    with tenant_session(p.tenant_id) as s:
        host = s.execute(text("SELECT host FROM cases WHERE id=:i"), {"i": case_id}).scalar()
    if host is None:
        raise ApiError(404, "not_found", "Case not found")
    g = request.app.state.orch.graph
    t = str(p.tenant_id)
    br = g.blast_radius(t, host)
    nodes = [{"id": host, "tier": g.tier(t, host), "root": True}] + [
        {"id": n, "tier": g.tier(t, n), "root": False} for n in br["reachable"]
    ]
    edges = [{"from": n["id"], "to": b} for n in nodes for b in g.neighbours(t, n["id"])]
    return {"nodes": nodes, "edges": edges, "tier0_reachable": br["tier0_reachable"]}
