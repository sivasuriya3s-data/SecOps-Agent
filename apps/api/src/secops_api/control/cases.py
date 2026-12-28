import json
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import text
from sqlalchemy.orm import Session

from .. import audit
from .scoring import band, score

FLOW = {
    "new": {"triaged", "false_positive"},
    "triaged": {"investigating", "false_positive", "closed"},
    "investigating": {"contained", "resolved", "false_positive"},
    "contained": {"resolved", "investigating"},
    "resolved": {"closed", "investigating"},
    "false_positive": {"closed"},
    "closed": set(),
}
SLA = {
    4: timedelta(minutes=15),
    3: timedelta(hours=1),
    2: timedelta(hours=4),
    1: timedelta(hours=24),
}


class BadTransition(Exception):
    pass


def timeline(
    s: Session,
    tid: UUID,
    case_id: UUID,
    actor: str,
    kind: str,
    detail: dict[str, Any] | None = None,
) -> None:
    s.execute(
        text(
            "INSERT INTO case_timeline (tenant_id,case_id,actor,kind,detail) "
            "VALUES (:t,:c,:a,:k,CAST(:d AS jsonb))"
        ),
        {"t": tid, "c": case_id, "a": actor, "k": kind, "d": json.dumps(detail or {})},
    )


def create_from_alert(
    s: Session, tid: UUID, actor: str, alert: dict[str, Any], case_id: UUID | None = None
) -> UUID:
    """alert needs: title, severity(1-4), signal_quality(0-1), tool, host."""
    sc = score(alert["signal_quality"], alert["tool"])
    cid, sev = case_id or uuid4(), int(alert["severity"])
    s.execute(
        text(
            "INSERT INTO cases (id,tenant_id,title,severity,status,confidence,score,host,alert,sla_due)"
            " VALUES (:i,:t,:ti,:sev,'new',:b,:sc,:h,CAST(:al AS jsonb),:sla)"
        ),
        {
            "i": cid,
            "t": tid,
            "ti": alert["title"],
            "sev": sev,
            "b": band(sc),
            "sc": sc,
            "h": alert.get("host"),
            "al": json.dumps(alert),
            "sla": datetime.now(UTC) + SLA[sev],
        },
    )
    timeline(s, tid, cid, actor, "created", {"confidence": band(sc), "score": sc})
    audit.record(s, tid, actor, "case.created", {"case": str(cid), "confidence": band(sc)})
    return cid


def transition(s: Session, tid: UUID, case_id: UUID, actor: str, to: str) -> None:
    cur = s.execute(
        text("SELECT status FROM cases WHERE id=:i FOR UPDATE"), {"i": case_id}
    ).scalar()
    if cur is None:
        raise KeyError("case not found")
    if to not in FLOW[cur]:
        raise BadTransition(f"{cur} -> {to}")
    s.execute(
        text("UPDATE cases SET status=:s, updated_at=now() WHERE id=:i"), {"s": to, "i": case_id}
    )
    timeline(s, tid, case_id, actor, "status", {"from": cur, "to": to})
    audit.record(s, tid, actor, "case.transition", {"case": str(case_id), "from": cur, "to": to})


PATHS = {  # every status to its shortest legal way to "closed", per outcome
    "resolved": {
        "new": ["triaged", "investigating", "resolved", "closed"],
        "triaged": ["investigating", "resolved", "closed"],
        "investigating": ["resolved", "closed"],
        "contained": ["resolved", "closed"],
        "resolved": ["closed"],
    },
    "false_positive": {
        "new": ["false_positive", "closed"],
        "triaged": ["false_positive", "closed"],
        "investigating": ["false_positive", "closed"],
        "contained": ["investigating", "false_positive", "closed"],
        "resolved": ["investigating", "false_positive", "closed"],
    },
}


def close(s: Session, tid: UUID, case_id: UUID, actor: str, outcome: str) -> None:
    cur = s.execute(
        text("SELECT status FROM cases WHERE id=:i FOR UPDATE"), {"i": case_id}
    ).scalar()
    if cur is None:
        raise KeyError("case not found")
    if cur not in PATHS[outcome]:
        raise BadTransition(f"the case is already {cur}")
    for to in PATHS[outcome][cur]:
        transition(s, tid, case_id, actor, to)


def list_cases(
    s: Session,
    status: str | None = None,
    view: str = "all",
    severity: int | None = None,
    q: str | None = None,
    limit: int = 200,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Open work first, then most severe, then newest."""
    where = ["true"]
    if status:
        where.append("status=:s")
    if view != "all":
        where.append("status <> 'closed'" if view == "open" else "status = 'closed'")
    if severity:
        where.append("severity=:sev")
    if q:
        where.append(
            "concat_ws(' ', title, host, id::text, verdict->>'verdict', assignee) ILIKE :q"
        )
        q = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    rows = s.execute(
        text(
            "SELECT id,title,severity,status,confidence,score,host,sla_due,llm_cost_usd,"  # noqa: S608
            "created_at,assignee,alert_count,verdict->>'verdict' AS verdict FROM cases WHERE "
            + " AND ".join(where)  # fixed fragments only; every value is bound
            + " ORDER BY status='closed', severity DESC, created_at DESC LIMIT :l OFFSET :o"
        ),
        {"s": status, "sev": severity, "q": q, "l": limit, "o": offset},
    )
    return [dict(r) for r in rows.mappings()]
