"""Reporting: how the last N days went, compared with the N days before."""

import csv
import io
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import text

from .auth import Principal, require_role
from .db import tenant_session

router = APIRouter(prefix="/api/v1/reports")
Reader = Annotated[
    Principal, Depends(require_role("admin", "analyst", "approver", "auditor", "read-only"))
]
Days = Annotated[int, Query(ge=1, le=365)]
# When a case was really closed: later edits move updated_at but not this.
CLOSED = (
    "SELECT case_id, max(at) AS at FROM case_timeline "
    "WHERE kind='status' AND detail->>'to'='closed' GROUP BY case_id"
)


def _totals(s: Any, start: int, end: int) -> dict[str, Any]:
    """Cases opened between `start` and `end` days ago."""
    r = (
        s.execute(
            text(
                f"WITH closed AS ({CLOSED}) "  # noqa: S608 - constant
                "SELECT count(*) incidents, coalesce(sum(alert_count),0) alerts, "
                "count(k.at) closed, "
                "count(*) FILTER (WHERE verdict->>'verdict'='false_positive') false_positives, "
                "count(*) FILTER (WHERE verdict->>'verdict'='true_positive') true_positives, "
                "percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM k.at-c.created_at)) "
                "  FILTER (WHERE k.at IS NOT NULL) median_close_s, "
                "count(*) FILTER (WHERE k.at <= c.sla_due) on_time, "
                "count(*) FILTER (WHERE k.at IS NOT NULL OR c.sla_due < now()) due, "
                "coalesce(sum(llm_cost_usd),0) llm_usd "
                "FROM cases c LEFT JOIN closed k ON k.case_id=c.id "
                "WHERE c.created_at > now()-make_interval(days=>:a) "
                "AND c.created_at <= now()-make_interval(days=>:b)"
            ),
            {"a": start, "b": end},
        )
        .mappings()
        .one()
    )
    med = r["median_close_s"]
    return {
        **r,
        "alerts": int(r["alerts"]),
        "llm_usd": float(r["llm_usd"]),
        "median_close_s": float(med) if med is not None else None,
        "on_time_pct": round(100 * r["on_time"] / r["due"], 1) if r["due"] else None,
    }


@router.get("/summary")
def summary(p: Reader, days: Days = 30) -> dict[str, Any]:
    since = {"d": days}
    with tenant_session(p.tenant_id) as s:
        daily = s.execute(
            text(
                f"WITH closed AS ({CLOSED}), day AS (SELECT generate_series("  # noqa: S608
                "  (now() AT TIME ZONE 'UTC')::date - (:d - 1), (now() AT TIME ZONE 'UTC')::date, "
                "  interval '1 day')::date AS d) "
                "SELECT day.d, coalesce(o.alerts,0) alerts, coalesce(o.n,0) incidents, "
                "coalesce(k.n,0) closed FROM day "
                "LEFT JOIN (SELECT (created_at AT TIME ZONE 'UTC')::date d, sum(alert_count) alerts, "
                "  count(*) n FROM cases GROUP BY 1) o ON o.d=day.d "
                "LEFT JOIN (SELECT (at AT TIME ZONE 'UTC')::date d, count(*) n FROM closed "
                "  GROUP BY 1) k ON k.d=day.d ORDER BY day.d"
            ),
            since,
        ).all()
        recent = "created_at > now()-make_interval(days=>:d)"

        def pairs(sql: str) -> list[dict[str, Any]]:
            return [{"name": str(a), "n": int(b)} for a, b in s.execute(text(sql), since)]

        return {
            "days": days,
            "now": _totals(s, days, 0),
            "before": _totals(s, days * 2, days),
            "daily": [
                {"day": d.isoformat(), "alerts": int(a), "incidents": n, "closed": k}
                for d, a, n, k in daily
            ],
            "severity": pairs(
                f"SELECT severity, count(*) FROM cases WHERE {recent} GROUP BY 1 ORDER BY 1 DESC"  # noqa: S608
            ),
            "hosts": pairs(
                f"SELECT host, sum(alert_count) FROM cases WHERE host IS NOT NULL AND {recent} "  # noqa: S608
                "GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 8"
            ),
            "actions": pairs(
                f"SELECT status, count(*) FROM actions WHERE {recent} GROUP BY 1 ORDER BY 2 DESC"  # noqa: S608
            ),
        }


def _cell(v: Any) -> str:
    """Alert text is attacker-influenced; a leading = + - @ would run as a spreadsheet formula."""
    t = "" if v is None else str(v)
    return "'" + t if t[:1] in ("=", "+", "-", "@", "\t", "\r") else t


@router.get("/incidents.csv")
def incidents_csv(p: Reader, days: Days = 30) -> Response:
    with tenant_session(p.tenant_id) as s:
        rows = s.execute(
            text(
                f"WITH closed AS ({CLOSED}) "  # noqa: S608 - constant
                "SELECT c.id, c.created_at, k.at closed_at, c.title, c.severity, c.status, "
                "c.verdict->>'verdict' verdict, c.host, c.assignee, c.alert_count, c.sla_due, "
                "c.llm_cost_usd FROM cases c LEFT JOIN closed k ON k.case_id=c.id "
                "WHERE c.created_at > now()-make_interval(days=>:d) ORDER BY c.created_at DESC "
                "LIMIT 50000"
            ),
            {"d": days},
        )
        out = io.StringIO()
        w = csv.writer(out)
        w.writerow(rows.keys())
        w.writerows([_cell(v) for v in r] for r in rows)
    return Response(
        out.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="incidents-{days}d.csv"'},
    )
