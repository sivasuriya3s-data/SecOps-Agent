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


def create_from_alert(s: Session, tid: UUID, actor: str, alert: dict[str, Any]) -> UUID:
    """alert needs: title, severity(1-4), signal_quality(0-1), tool, host."""
    sc = score(alert["signal_quality"], alert["tool"])
    cid, sev = uuid4(), int(alert["severity"])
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


def list_cases(s: Session, status: str | None = None) -> list[dict[str, Any]]:
    q = (
        "SELECT id,title,severity,status,confidence,score,host,sla_due,llm_cost_usd,created_at,"
        "verdict->>'verdict' AS verdict FROM cases"
    )
    rows = (
        s.execute(
            text(
                q + (" WHERE status=:s" if status else "") + " ORDER BY severity DESC, created_at"
            ),
            {"s": status} if status else {},
        )
        .mappings()
        .all()
    )
    return [dict(r) for r in rows]
