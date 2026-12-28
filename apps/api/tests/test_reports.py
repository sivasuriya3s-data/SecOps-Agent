from typing import Any

from sqlalchemy import text
from test_api import client, h, token  # noqa: F401 - client is a fixture

from secops_api.control import cases
from secops_api.db import tenant_session


def add(tid: Any, title: str, host: str, days_ago: float, sev: int = 3) -> Any:
    a = {"title": title, "severity": sev, "signal_quality": 0.9, "tool": "edr", "host": host}
    with tenant_session(tid) as s:
        cid = cases.create_from_alert(s, tid, "t", a)
        s.execute(
            text(
                "UPDATE cases SET created_at=now()-make_interval(secs=>:x),"
                "sla_due=now()-make_interval(secs=>:x)+interval '1 hour' WHERE id=:i"
            ),
            {"x": days_ago * 86400, "i": cid},
        )
    return cid


def test_summary_counts_periods_closing_time_and_deadlines(client: Any) -> None:  # noqa: F811
    c, tid = client
    ro = h(token(tid, ["read-only"]))
    add(tid, "old", "web-1", 10)
    late = add(tid, "late", "web-1", 2)
    fast = add(tid, "fast", "db-1", 0.01, 4)
    with tenant_session(tid) as s:
        for i in (late, fast):
            cases.close(s, tid, i, "u1", "resolved")
        s.execute(text("UPDATE cases SET updated_at=now()+interval '9 days'"))  # later edits
    r = c.get("/api/v1/reports/summary?days=7", headers=ro).json()
    n = r["now"]
    assert (n["incidents"], n["closed"], r["before"]["incidents"]) == (2, 2, 1)
    assert n["on_time_pct"] == 50.0 and r["before"]["on_time_pct"] == 0.0  # never closed, past due
    assert 86000 < n["median_close_s"] < 88000
    assert len(r["daily"]) == 7 and sum(d["incidents"] for d in r["daily"]) == 2
    assert sum(d["closed"] for d in r["daily"]) == 2 and r["daily"][-1]["closed"] == 2
    assert r["severity"] == [{"name": "4", "n": 1}, {"name": "3", "n": 1}]
    assert {x["name"] for x in r["hosts"]} == {"web-1", "db-1"}


def test_empty_tenant_gets_a_report_not_an_error(client: Any) -> None:  # noqa: F811
    c, tid = client
    r = c.get("/api/v1/reports/summary", headers=h(token(tid, ["auditor"])))
    assert r.status_code == 200 and r.json()["now"]["median_close_s"] is None
    assert len(r.json()["daily"]) == 30


def test_csv_export_defuses_formulas(client: Any) -> None:  # noqa: F811
    c, tid = client
    add(tid, '=HYPERLINK("http://evil.example","x")', "web-1", 0)
    r = c.get("/api/v1/reports/incidents.csv", headers=h(token(tid, ["auditor"])))
    assert r.headers["content-type"].startswith("text/csv")
    assert "'=HYPERLINK" in r.text and ",=HYPERLINK" not in r.text and ',"=HYPERLINK' not in r.text
