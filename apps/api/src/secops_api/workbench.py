"""Workbench API: cases, approvals, metrics, query builder, tickets."""

from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import text

from . import audit, queries
from .auth import Principal, require_human, require_role
from .connectors import registry
from .control import cases
from .db import tenant_session
from .errors import ApiError
from .response.actions import NoConnector, NotReversible
from .services import connector_or, executor_for
from .telemetry import tag_tenant

router = APIRouter(prefix="/api/v1")
ANY = ("admin", "analyst", "approver", "auditor", "read-only")


def p_any(p: Annotated[Principal, Depends(require_role(*ANY))]) -> Principal:
    tag_tenant(str(p.tenant_id))
    return p


P = Annotated[Principal, Depends(p_any)]
Analyst = Annotated[Principal, Depends(require_role("admin", "analyst"))]
Approver = Annotated[Principal, Depends(require_human("admin", "approver"))]


@router.get("/cases")
def list_cases(
    p: P,
    status: str | None = None,
    view: Literal["all", "open", "closed"] = "all",
    severity: Annotated[int | None, Query(ge=1, le=4)] = None,
    q: Annotated[str | None, Query(max_length=200)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 200,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[dict[str, Any]]:
    with tenant_session(p.tenant_id) as s:
        return [
            {
                **c,
                "id": str(c["id"]),
                "llm_cost_usd": float(c["llm_cost_usd"]),
                "sla_due": c["sla_due"].isoformat(),
                "created_at": c["created_at"].isoformat(),
            }
            for c in cases.list_cases(s, status, view, severity, q, limit, offset)
        ]


@router.get("/cases/{case_id}")
def get_case(case_id: UUID, p: P) -> dict[str, Any]:
    with tenant_session(p.tenant_id) as s:
        c = (
            s.execute(
                text(
                    "SELECT id,title,severity,status,confidence,score,host,verdict,sla_due,"
                    "llm_cost_usd,assignee,alert_count,created_at FROM cases WHERE id=:i"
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
                    "SELECT id,type,target,status,requester,decision,params->>'error' AS error,"
                    "params->>'by' AS requested_by FROM actions "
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
                    "SELECT id,case_id,type,target,requester,decision,params->>'by' AS "
                    "requested_by,params->>'reason' AS reason FROM actions "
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
    p: Approver,
) -> dict[str, str]:
    tag_tenant(str(p.tenant_id))
    if (
        "approver" not in p.roles
    ):  # the policy counts only approvers; refuse before recording anything
        raise ApiError(
            403, "approver_required", "Only someone with the Approver role can approve an action"
        )
    st = request.app.state
    with tenant_session(p.tenant_id) as s:
        row = s.execute(
            text("SELECT status,case_id FROM actions WHERE id=:i FOR UPDATE"), {"i": action_id}
        ).first()
        if row is None:
            raise ApiError(404, "not_found", "Action not found")
        if row[0] != "pending_approval":
            raise ApiError(409, "not_pending", "Action is not awaiting approval")
        d = st.orch.approve(s, p.tenant_id, action_id, p.sub, sorted(p.roles))
        if d["result"] != "allow":
            return {"status": "pending_approval", "reasons": ",".join(d["reasons"])}
        if row[1]:
            cases.timeline(
                s,
                p.tenant_id,
                row[1],
                p.sub,
                "action_approved",
                {"action": str(action_id), "by": p.name},
            )
        ok = executor_for(s, st.executor).execute(s, p.tenant_id, action_id, p.sub)
        if ok:
            return {"status": "executed"}
        why = s.execute(
            text("SELECT params->>'error' FROM actions WHERE id=:i"), {"i": action_id}
        ).scalar()
        return {"status": "failed", "reasons": str(why)}


@router.post("/approvals/{action_id}/reject")
def reject(
    action_id: UUID,
    p: Approver,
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
                s,
                p.tenant_id,
                row[0],
                p.sub,
                "action_rejected",
                {"action": str(action_id), "by": p.name},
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
    p: Approver,
) -> dict[str, str]:
    tag_tenant(str(p.tenant_id))
    try:
        with tenant_session(p.tenant_id) as s:
            if not s.execute(text("SELECT 1 FROM actions WHERE id=:i"), {"i": action_id}).first():
                raise ApiError(404, "not_found", "Action not found")
            ex = executor_for(s, request.app.state.executor)
            ex.rollback(s, p.tenant_id, action_id, p.sub)
    except (ValueError, NotReversible) as e:  # not executed yet, already undone, or a reboot
        raise ApiError(409, "not_rollbackable", str(e)) from e
    except ApiError:
        raise
    except Exception as e:  # noqa: BLE001 - the remote tool refused; the action stays executed
        why = str(e) if type(e) in (RuntimeError, NoConnector) else registry.explain(e)
        raise ApiError(502, "rollback_failed", f"Not rolled back: {why}") from e
    return {"status": "rolled_back"}


def _case_or_404(s: Any, case_id: UUID) -> Any:
    row = s.execute(
        text("SELECT status,host FROM cases WHERE id=:i FOR UPDATE"), {"i": case_id}
    ).first()
    if row is None:
        raise ApiError(404, "not_found", "Case not found")
    return row


class Comment(BaseModel):
    text: str = Field(min_length=1, max_length=4000)


@router.post("/cases/{case_id}/comments", status_code=201)
def comment(case_id: UUID, body: Comment, p: Analyst) -> dict[str, str]:
    with tenant_session(p.tenant_id) as s:
        _case_or_404(s, case_id)
        note = body.text.replace("\x00", "")
        cases.timeline(s, p.tenant_id, case_id, p.sub, "comment", {"text": note, "by": p.name})
        audit.record(s, p.tenant_id, p.sub, "case.commented", {"case": str(case_id)})
    return {"status": "added"}


@router.post("/cases/{case_id}/assign")
def assign(case_id: UUID, p: Analyst) -> dict[str, str]:
    """Take the case. The last person to take it owns it."""
    who = p.name or p.sub
    with tenant_session(p.tenant_id) as s:
        _case_or_404(s, case_id)
        s.execute(
            text("UPDATE cases SET assignee=:a, updated_at=now() WHERE id=:i"),
            {"a": who, "i": case_id},
        )
        cases.timeline(s, p.tenant_id, case_id, p.sub, "assigned", {"by": p.name})
        audit.record(s, p.tenant_id, p.sub, "case.assigned", {"case": str(case_id), "to": who})
    return {"assignee": who}


class Close(BaseModel):
    outcome: Literal["resolved", "false_positive"]
    note: str = Field(min_length=1, max_length=4000)


@router.post("/cases/{case_id}/close")
def close_case(case_id: UUID, body: Close, p: Analyst) -> dict[str, str]:
    with tenant_session(p.tenant_id) as s:
        _case_or_404(s, case_id)
        waiting = s.execute(
            text("SELECT count(*) FROM actions WHERE case_id=:i AND status='pending_approval'"),
            {"i": case_id},
        ).scalar()
        if waiting:
            raise ApiError(
                409, "actions_pending", "Approve or reject the waiting actions before closing"
            )
        detail = {
            "text": body.note.replace("\x00", ""),
            "outcome": body.outcome,
            "by": p.name,
        }
        cases.timeline(s, p.tenant_id, case_id, p.sub, "closed_by_analyst", detail)
        try:
            cases.close(s, p.tenant_id, case_id, p.sub, body.outcome)
        except cases.BadTransition as e:
            raise ApiError(409, "already_closed", str(e)) from e
    return {"status": "closed"}


class ActionIn(BaseModel):
    type: Literal[
        "isolate_host",
        "block_hash",
        "block_domain",
        "block_url",
        "revoke_session",
        "patch",
        "reboot",
    ]
    target: str = Field(min_length=1, max_length=500)
    reason: str = Field(min_length=1, max_length=1000)


@router.post("/cases/{case_id}/actions", status_code=201)
def request_action(case_id: UUID, body: ActionIn, request: Request, p: Analyst) -> dict[str, Any]:
    """An analyst asks for an action. Same policy gate as the agents: it runs, waits for an
    approver, or is refused."""
    st = request.app.state
    with tenant_session(p.tenant_id) as s:
        if _case_or_404(s, case_id)[0] == "closed":
            raise ApiError(409, "already_closed", "The case is closed")
        action = {
            "type": body.type,
            "target": body.target.strip(),
            "reversible": body.type != "reboot",
            "params": {"by": p.name, "reason": body.reason.replace("\x00", "")},
        }
        aid, d = st.orch.propose_action(s, p.tenant_id, p.sub, case_id, action, kind="human")
        status = {"deny": "denied", "needs_approval": "pending_approval"}.get(d["result"])
        if status is None:
            ok = executor_for(s, st.executor).execute(s, p.tenant_id, aid, p.sub)
            status = "executed" if ok else "failed"
    return {"id": str(aid), "status": status, "reasons": d["reasons"]}


@router.get("/metrics")
def metrics(p: P) -> dict[str, Any]:
    with tenant_session(p.tenant_id) as s:
        row = (
            s.execute(
                text(
                    "SELECT count(*) total, coalesce(sum(alert_count),0) alerts,"
                    " count(*) FILTER (WHERE status<>'closed' AND severity=4) critical,"
                    " count(*) FILTER (WHERE status='closed') closed,"
                    " count(*) FILTER (WHERE status IN ('false_positive') OR (status='closed' AND "
                    "   verdict->>'verdict'='false_positive')) noise,"
                    " coalesce((SELECT avg(extract(epoch FROM k.at-x.created_at)) FROM cases x JOIN "
                    "   (SELECT case_id, max(at) at FROM case_timeline WHERE kind='status' AND "
                    "    detail->>'to'='closed' GROUP BY 1) k ON k.case_id=x.id),0) mttr,"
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
        "open": row["total"] - row["closed"],
        "open_critical": row["critical"],
        "alerts": int(row["alerts"]),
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
                    "SELECT t.at, t.actor, t.kind, t.detail->>'by' AS by_name, "
                    "c.id AS case_id, c.title, c.severity "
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
    """What is behind each capability right now: real, mock (a demo stand-in), down, or off."""
    from .llm.gateway import ROUTES, model_configured

    # A customer's own model shows up with their connectors; this is the server's, if any.

    st = request.app.state
    graph = type(st.orch.graph).__name__ == "Neo4jGraph"
    model = model_configured()
    out = [
        {"name": "Policy engine", "vendor": "Open Policy Agent", "mode": "real"},
        {"name": "Case store", "vendor": "PostgreSQL (row-level security)", "mode": "real"},
        {
            "name": "Asset graph",
            "vendor": "Neo4j" if graph else "In-memory inventory",
            "mode": "real" if graph else "mock",
        },
        {
            "name": "Event bus",
            "vendor": "NATS JetStream",
            "mode": "real" if st.nats_url else "off",
        },
        {
            "name": "Language model",
            "vendor": f"{ROUTES['small']} and {ROUTES['large']}"
            if model
            else "Detection rules only",
            "mode": "real" if model else "off",
        },
    ]
    with tenant_session(p.tenant_id) as s:
        have = {
            r["kind"]: r
            for r in s.execute(text("SELECT kind,vendor,config,last_ok FROM connectors")).mappings()
        }
    if m := have.pop("model", None):
        out[-1] = {
            "name": "Language model",
            "vendor": f"{m['config'].get('small')} and {m['config'].get('large')}",
            "mode": "down" if m["last_ok"] is False else "real",
        }
    demo = {
        "edr": st.executor and st.executor.edr,
        "response": st.executor and st.executor.env,
        "siem": st.siem,
        "ticketing": st.tickets,
    }
    for kind, spec in registry.CATALOG.items():
        if kind == "model":
            continue
        if c := have.get(kind):
            vendor = spec["vendors"][c["vendor"]]["label"]
            mode = "down" if c["last_ok"] is False else "real"
        elif kind == "edr" and type(demo["edr"]).__name__ == "WazuhEdr":
            vendor, mode = "Wazuh", "real"
        elif demo.get(kind):
            vendor, mode = "Demo stand-in", "mock"
        else:
            vendor, mode = "Not connected", "off"
        name = "EDR / containment" if kind == "edr" else spec["label"]
        out.append({"name": name, "vendor": vendor, "mode": mode})
    return out


class NL(BaseModel):
    text: str = Field(max_length=2000)


class RunQ(BaseModel):
    query: str = Field(min_length=1, max_length=2000)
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
    tag_tenant(str(p.tenant_id))
    if not request.app.state.nats_url:
        raise ApiError(503, "bus_unavailable", "Event bus is not configured")
    await request.app.state.bus.publish(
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
        siem = connector_or(s, "siem", request.app.state.siem)
        audit.record(s, p.tenant_id, p.sub, "query.run", {"query": body.query})
    if siem is None:
        raise ApiError(409, "not_connected", "Connect a SIEM in Settings to run queries")
    try:
        return {"results": siem.search(body.query)}
    except Exception as e:  # noqa: BLE001 - report any remote failure as a clean 502
        raise ApiError(502, "siem_failed", f"SIEM search failed: {registry.explain(e)}") from e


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
        tickets = connector_or(s, "ticketing", request.app.state.tickets)
        if tickets is None:
            raise ApiError(409, "not_connected", "Connect a ticketing system in Settings first")
        try:
            t: dict[str, str] = tickets.create(c["title"], f"Case {case_id}", c["severity"])
        except Exception as e:  # noqa: BLE001 - report any remote failure as a clean 502
            raise ApiError(502, "ticket_failed", f"No ticket: {registry.explain(e)}") from e
        cases.timeline(s, p.tenant_id, case_id, p.sub, "ticket_created", {**t, "by": p.name})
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
