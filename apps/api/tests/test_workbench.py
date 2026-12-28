from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from test_api import KEY, h, token

from secops_api import db, settings
from secops_api.connectors.fakes import FakeEdr, FakeSiem
from secops_api.connectors.ticketing import FakeTicketing, JiraConnector, ServiceNowConnector
from secops_api.control import cases
from secops_api.control.orchestrator import Orchestrator
from secops_api.control.policy import OpaHttp
from secops_api.db import tenant_session
from secops_api.graph.store import InMemoryGraph, import_cmdb
from secops_api.main import create_app
from secops_api.queries import translate
from secops_api.response.actions import Executor, FakeEnvironment

ALERT = {
    "title": "PowerShell encoded",
    "severity": 3,
    "signal_quality": 0.9,
    "tool": "edr",
    "host": "web-1",
}


@pytest.fixture
def wb(pg_urls: tuple[str, str], opa_url: str, monkeypatch: pytest.MonkeyPatch):  # type: ignore[no-untyped-def]
    owner, app_url = pg_urls
    monkeypatch.setenv("SECOPS_DATABASE_URL", app_url)
    settings.get_settings.cache_clear()
    db.engine.cache_clear()
    tid = uuid4()
    with create_engine(owner).begin() as c:
        c.execute(text("INSERT INTO tenants (id,name) VALUES (:i,:n)"), {"i": tid, "n": str(tid)})
    g = InMemoryGraph()
    import_cmdb(g, str(tid), "name,kind,tier,depends_on\nweb-1,host,2,\n")
    app = create_app()
    app.state.signing_key = lambda *_: KEY.public_key()
    app.state.orch = Orchestrator(OpaHttp(opa_url), g)
    env = FakeEnvironment()
    app.state.executor = Executor(FakeEdr({"web-1": {}}), env)
    app.state.siem = FakeSiem([{"host": "web-1", "msg": "x"}])
    app.state.tickets = FakeTicketing()
    with tenant_session(tid) as s:
        cid = cases.create_from_alert(s, tid, "triage", ALERT)
        aid, _ = app.state.orch.propose_action(
            s, tid, "containment", cid, {"type": "reboot", "target": "web-1", "reversible": False}
        )
    return TestClient(app, raise_server_exceptions=False), tid, cid, aid, env


def test_case_list_detail_and_roles(wb: Any) -> None:
    c, tid, cid, aid, _ = wb
    for role in ("read-only", "auditor", "analyst"):
        assert (
            c.get("/api/v1/cases", headers=h(token(tid, [role]))).json()[0]["title"]
            == ALERT["title"]
        )
    d = c.get(f"/api/v1/cases/{cid}", headers=h(token(tid, ["analyst"]))).json()
    assert d["case"]["confidence"] == "High" and d["timeline"][0]["kind"] == "created"
    assert d["actions"][0]["status"] == "pending_approval"
    assert c.get(f"/api/v1/cases/{uuid4()}", headers=h(token(tid, ["analyst"]))).status_code == 404
    # unknown tenant is refused outright
    assert c.get("/api/v1/cases", headers=h(token(uuid4(), ["analyst"]))).status_code == 403
    assert c.get("/api/v1/cases").status_code == 401


def test_approval_inbox_and_role_gate(wb: Any) -> None:
    c, tid, cid, aid, env = wb
    assert [
        a["type"] for a in c.get("/api/v1/approvals", headers=h(token(tid, ["analyst"]))).json()
    ] == ["reboot"]
    assert c.get("/api/v1/approvals", headers=h(token(tid, ["read-only"]))).status_code == 403
    url = f"/api/v1/approvals/{aid}/approve"
    assert c.post(url, headers=h(token(tid, ["analyst"]))).status_code == 403
    r = c.post(url, headers=h(token(tid, ["approver"])))
    assert r.json() == {"status": "executed"} and env.rebooted == ["web-1"]
    assert c.get("/api/v1/approvals", headers=h(token(tid, ["approver"]))).json() == []


def test_metrics_reflect_work(wb: Any) -> None:
    c, tid, cid, aid, _ = wb
    c.post(f"/api/v1/approvals/{aid}/approve", headers=h(token(tid, ["approver"])))
    m = c.get("/api/v1/metrics", headers=h(token(tid, ["read-only"]))).json()
    assert m["volume"] == 1 and m["actions_approved"] == 1 and m["actions_auto"] == 0
    assert m["by_status"] == {"new": 1}


def test_query_builder_requires_review(wb: Any) -> None:
    c, tid, *_ = wb
    t = c.post(
        "/api/v1/query/translate",
        json={"text": "show failed logins for alice"},
        headers=h(token(tid, ["read-only"])),
    ).json()
    assert t["requires_review"] and "alice" in t["query"]

    def run(body, role="analyst"):
        return c.post(
            "/api/v1/query/run",
            json=body,  # noqa: E731
            headers=h(token(tid, [role])),
        )

    assert run({"query": t["query"]}).status_code == 400  # not reviewed
    assert run({"query": 'host:"web-1"', "reviewed": True}).json()["results"]
    assert run({"query": 'host:"web-1"', "reviewed": True}, "read-only").status_code == 403


def test_translate_is_injection_safe_and_handles_unknown() -> None:
    assert (
        translate('failed login for x" OR 1=1')["query"]
        == 'event.class:authentication AND outcome:failure AND user:"x"'
    )
    assert translate("what is the weather")["query"] is None


def test_ticket_creation_is_logged(wb: Any) -> None:
    c, tid, cid, *_ = wb
    r = c.post(f"/api/v1/cases/{cid}/ticket", headers=h(token(tid, ["analyst"])))
    assert r.status_code == 201 and r.json()["id"] == "SEC-1"
    kinds = [
        t["kind"]
        for t in c.get(f"/api/v1/cases/{cid}", headers=h(token(tid, ["analyst"]))).json()[
            "timeline"
        ]
    ]
    assert "ticket_created" in kinds
    assert (
        c.post(f"/api/v1/cases/{cid}/ticket", headers=h(token(tid, ["read-only"]))).status_code
        == 403
    )


def test_jira_and_servicenow_connector_contracts() -> None:
    seen: list[httpx.Request] = []

    def jira(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(201, json={"key": "SEC-42"})

    def snow(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(201, json={"result": {"number": "INC001"}})

    j = JiraConnector(
        "http://jira",
        "u",
        "t",
        "SEC",
        httpx.Client(base_url="http://jira", transport=httpx.MockTransport(jira)),
    )
    s = ServiceNowConnector(
        "http://snow",
        "u",
        "p",
        httpx.Client(base_url="http://snow", transport=httpx.MockTransport(snow)),
    )
    assert j.create("t", "b", 3)["id"] == "SEC-42" and s.create("t", "b", 3)["id"] == "INC001"
    assert seen[0].url.path == "/rest/api/2/issue" and seen[1].url.path == "/api/now/table/incident"


def test_attack_graph_endpoint(wb: Any) -> None:
    c, tid, cid, *_ = wb
    r = c.get(f"/api/v1/cases/{cid}/graph", headers=h(token(tid, ["read-only"])))
    assert r.status_code == 200 and r.json()["nodes"][0] == {"id": "web-1", "tier": 2, "root": True}


def test_dashboard_fields_and_integrations_are_honest(wb: Any) -> None:
    c, tid, _, _, _ = wb
    hd = h(token(tid, ["auditor"]))
    m = c.get("/api/v1/metrics", headers=hd).json()
    assert sum(m["by_severity"].values()) == m["volume"] and m["pending_approvals"] >= 1
    row = c.get("/api/v1/cases", headers=hd).json()[0]
    assert "created_at" in row and "verdict" in row
    ints = {i["name"]: i["mode"] for i in c.get("/api/v1/integrations", headers=hd).json()}
    assert ints["Policy engine"] == "real" and ints["EDR / containment"] == "mock"
    a = c.get("/api/v1/audit", headers=hd).json()
    assert a and {"at", "detail", "prev_hash"} <= a[0].keys()
    assert c.get("/api/v1/integrations").status_code == 401
    st = m["stages"]
    assert st["ingested"] == m["volume"] and st["audited"] >= st["policy_checked"] >= 1
    feed = c.get("/api/v1/activity?limit=5", headers=hd).json()
    assert 0 < len(feed) <= 5 and {"actor", "kind", "title", "case_id"} <= feed[0].keys()
    other = c.get("/api/v1/activity", headers=h(token(uuid4(), ["auditor"])))
    assert other.status_code == 403  # unknown tenant gets nothing
