"""Failure paths of the reactive flow. Each one must end safe: nothing runs, the failure is recorded."""

from typing import Any
from uuid import uuid4

from sqlalchemy import text
from test_api import h, token
from test_workbench import ALERT, wb  # noqa: F401 - wb is a fixture

from secops_api.agents.heuristic_backend import HeuristicBackend
from secops_api.connectors.wazuh import WazuhEdr
from secops_api.control import cases
from secops_api.control.orchestrator import Orchestrator
from secops_api.control.policy import OpaHttp
from secops_api.db import tenant_session
from secops_api.graph.store import InMemoryGraph, import_cmdb
from secops_api.ingest.worker import triage_case
from secops_api.llm.gateway import LLMGateway
from secops_api.response.actions import Executor, FakeEnvironment


def test_approver_rejects_nothing_runs_and_it_is_audited(wb: Any) -> None:  # noqa: F811
    c, tid, cid, aid, env = wb
    assert (
        c.post(f"/api/v1/approvals/{aid}/reject", headers=h(token(tid, ["analyst"]))).status_code
        == 403
    )
    r = c.post(f"/api/v1/approvals/{aid}/reject", headers=h(token(tid, ["approver"])))
    assert r.status_code == 200 and r.json()["status"] == "rejected"
    assert (
        c.post(f"/api/v1/approvals/{aid}/approve", headers=h(token(tid, ["approver"]))).status_code
        >= 400
    )
    assert (
        c.post(f"/api/v1/approvals/{aid}/reject", headers=h(token(tid, ["approver"]))).status_code
        == 409
    )
    assert env.rebooted == []
    with tenant_session(tid) as s:
        acts = [r[0] for r in s.execute(text("SELECT action FROM audit_log ORDER BY seq"))]
    assert "action.rejected" in acts


def test_policy_engine_unreachable_fails_closed() -> None:
    tid = uuid4()
    g = InMemoryGraph()
    import_cmdb(g, str(tid), "name,kind,tier,depends_on\nweb-1,host,2,\n")
    d = Orchestrator(OpaHttp("http://127.0.0.1:9"), g).policy.decide(
        {"action": {"type": "isolate_host"}}
    )
    assert d == {"result": "deny", "reasons": ["policy_engine_unavailable"]}


def test_edr_down_marks_the_action_failed_and_records_it(wb: Any) -> None:  # noqa: F811
    c, tid, cid, _, _ = wb
    orch = c.app.state.orch
    ex = Executor(
        WazuhEdr("https://127.0.0.1:9", "u", "p"), FakeEnvironment()
    )  # nothing listens there
    with tenant_session(tid) as s:
        aid, d = orch.propose_action(
            s,
            tid,
            "containment",
            cid,
            {"type": "isolate_host", "target": "web-1", "reversible": True},
        )
        assert d["result"] == "allow"
        ok = ex.execute(s, tid, aid, "executor")
    assert ok is False
    with tenant_session(tid) as s:
        assert (
            s.execute(text("SELECT status FROM actions WHERE id=:i"), {"i": aid}).scalar()
            == "failed"
        )


class Down(HeuristicBackend):
    def complete(self, model: str, messages: list[dict[str, str]]):  # type: ignore[no-untyped-def]
        raise TimeoutError("provider timeout")


def test_model_outage_escalates_instead_of_closing(wb: Any) -> None:  # noqa: F811
    _, tid, _, _, _ = wb
    with tenant_session(tid) as s:
        cid = cases.create_from_alert(
            s, tid, "t", {**ALERT, "events": [{"id": "e1", "text": "notepad.exe"}]}
        )
        verdict = triage_case(
            s,
            tid,
            cid,
            {**ALERT, "events": [{"id": "e1", "text": "notepad.exe"}]},
            LLMGateway(Down()),
        )
        status = s.execute(text("SELECT status FROM cases WHERE id=:i"), {"i": cid}).scalar()
    assert verdict == "suspicious" and status == "investigating"


def test_benign_alert_is_closed_by_triage_without_proposing_anything(wb: Any) -> None:  # noqa: F811
    _, tid, _, _, _ = wb
    alert = {
        **ALERT,
        "signal_quality": 0.3,
        "events": [{"id": "e1", "text": "C:\\Veeam\\backup-agent.exe --job nightly"}],
    }
    with tenant_session(tid) as s:
        cid = cases.create_from_alert(s, tid, "t", alert)
        verdict = triage_case(s, tid, cid, alert, LLMGateway(HeuristicBackend()))
        status = s.execute(text("SELECT status FROM cases WHERE id=:i"), {"i": cid}).scalar()
    assert verdict == "false_positive" and status == "closed"


def test_narrative_endpoint_is_grounded(wb: Any) -> None:  # noqa: F811
    c, tid, cid, _, _ = wb
    r = c.get(f"/api/v1/cases/{cid}/narrative", headers=h(token(tid, ["analyst"])))
    assert (
        r.status_code == 200
        and r.json()["source"] in ("model", "template")
        and "web-1" in str(r.json())
    )
