"""The live path: alert in, case out, and the right thing done about it exactly once."""

import json
import threading
import time
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from test_workbench import wb  # noqa: F401 - fixture

from secops_api import admin
from secops_api.agents.heuristic_backend import HeuristicBackend
from secops_api.connectors.fakes import FakeEdr
from secops_api.db import tenant_session
from secops_api.ingest import worker as w
from secops_api.ingest.alerts import AlertIn, to_message
from secops_api.llm.gateway import Completion, LLMGateway
from secops_api.response.actions import Executor, FakeEnvironment

BAD = ["mimikatz.exe sekurlsa::logonpasswords"]


class Model:
    """Stands where a hosted model would be: fixed answer, real price, no rule-based logic."""

    def __init__(self, verdict: str, confidence: float = 0.95, cost: float = 0.02) -> None:
        self.v, self.c, self.cost, self.calls = verdict, confidence, cost, 0

    def complete(self, model: str, messages: list[dict[str, str]]) -> Completion:
        self.calls += 1
        body = {"verdict": self.v, "confidence": self.c, "reasons": ["because"], "evidence": []}
        return Completion(f"```json\n{json.dumps(body)}\n```", self.cost)  # fenced, as models do


def rules() -> LLMGateway:
    return LLMGateway(HeuristicBackend(), default_budget_usd=1e9)


def case_alert(tid: Any, **kw: Any) -> dict[str, Any]:
    a = {"title": "Suspicious process", "severity": 3, "host": "web-1", "events": BAD, **kw}
    return to_message(AlertIn(**a), str(tid))["case"]  # type: ignore[no-any-return]


def configure(pg: Any, tid: Any, **cfg: Any) -> None:
    with create_engine(pg[0]).begin() as c:
        c.execute(
            text("UPDATE tenants SET config=CAST(:c AS jsonb) WHERE id=:i"),
            {"c": json.dumps(cfg), "i": tid},
        )


def row(tid: Any, cid: Any, cols: str) -> Any:
    with tenant_session(tid) as s:
        return s.execute(text(f"SELECT {cols} FROM cases WHERE id=:i"), {"i": cid}).one()


def acts(tid: Any, cid: Any) -> dict[tuple[str, str], str]:
    with tenant_session(tid) as s:
        q = s.execute(text("SELECT type,target,status FROM actions WHERE case_id=:i"), {"i": cid})
        return {(t, g): st for t, g, st in q}


def test_queued_alert_matches_the_approved_parser(tenant: Any) -> None:
    tid, eng = tenant
    msg = to_message(AlertIn(title="a\x00b", severity="critical"), str(tid))
    assert msg["case"]["severity"] == 4 and msg["raw"]["msg"] == "ab"
    assert w.build_pipeline(eng).ingest(tid, "alert", msg["raw"], "authentication")


def test_policy_allowed_action_actually_runs_once(wb: Any) -> None:  # noqa: F811
    c, tid, *_ = wb
    a = case_alert(tid, external_id="A1")
    cid, opened = w.open_case(None, tid, a, c.app.state.orch, rules())
    assert opened and acts(tid, cid) == {("isolate_host", "web-1"): "approved"}
    edr = FakeEdr({"web-1": {}})
    ex = Executor(edr, FakeEnvironment())
    w.run_approved(None, tid, cid, ex)
    assert edr.is_isolated("web-1") and acts(tid, cid)[("isolate_host", "web-1")] == "executed"
    # The queue may deliver the same alert again: same case, no second action.
    edr.release_host("web-1")
    again, opened = w.open_case(None, tid, a, c.app.state.orch, rules())
    w.run_approved(None, tid, again, ex)
    assert again == cid and not opened and not edr.is_isolated("web-1") and len(acts(tid, cid)) == 1


def test_without_an_edr_the_action_fails_visibly(wb: Any) -> None:  # noqa: F811
    c, tid, *_ = wb
    cid, _ = w.open_case(None, tid, case_alert(tid), c.app.state.orch, rules())
    w.run_approved(None, tid, cid, None)
    assert acts(tid, cid) == {("isolate_host", "web-1"): "failed"}


def test_new_customer_waits_for_a_person(wb: Any, pg_urls: Any) -> None:  # noqa: F811
    c, tid, *_ = wb
    configure(pg_urls, tid, **admin.NEW_TENANT)
    a = case_alert(tid, host="web-2")
    c.app.state.orch.graph.add_asset(str(tid), "web-2", 2)
    cid, _ = w.open_case(None, tid, a, c.app.state.orch, rules())
    assert acts(tid, cid) == {("isolate_host", "web-2"): "pending_approval"}


@pytest.mark.parametrize("sev", [1, 2, 3, 4])
def test_an_alert_the_rules_do_not_know_is_never_auto_closed(wb: Any, sev: int) -> None:  # noqa: F811
    """No pattern matched is not evidence of innocence, and without a model that is all we know."""
    _, tid, *_ = wb
    a = case_alert(tid, severity=sev, host="h", events=["novel-implant.exe --beacon"])
    cid, _ = w.open_case(None, tid, a, None, rules())
    st, v = row(tid, cid, "status, verdict->>'verdict'")
    assert (st, v) == ("investigating", "suspicious")


@pytest.mark.parametrize(
    "sev,conf,status",
    [(2, 0.95, "closed"), (2, 0.7, "investigating"), (3, 0.99, "investigating")],
)
def test_a_model_may_close_only_confident_low_severity(
    wb: Any,  # noqa: F811
    sev: int,
    conf: float,
    status: str,
) -> None:
    _, tid, *_ = wb
    gw = LLMGateway(Model("false_positive", conf))
    a = case_alert(tid, severity=sev, host="h", events=["something odd"])
    cid, _ = w.open_case(None, tid, a, None, gw)
    assert row(tid, cid, "status")[0] == status


def test_allowlisted_words_do_not_close_a_critical_alert(wb: Any) -> None:  # noqa: F811
    _, tid, *_ = wb
    a = case_alert(tid, severity=4, host="h", events=["veeam backup-agent implant"])
    cid, _ = w.open_case(None, tid, a, None, rules())
    assert row(tid, cid, "status")[0] == "investigating"


def test_cost_is_real_money_only_and_the_budget_survives_a_restart(
    wb: Any,  # noqa: F811
    pg_urls: Any,
) -> None:
    _, tid, *_ = wb
    configure(pg_urls, tid, monthly_llm_budget_usd=0.03)
    cid, _ = w.open_case(None, tid, case_alert(tid, host="a"), None, rules())
    assert row(tid, cid, "llm_cost_usd")[0] == 0  # rules cost nothing, so none is reported
    m = Model("true_positive")
    cid, _ = w.open_case(None, tid, case_alert(tid, host="b"), None, LLMGateway(m))
    assert float(row(tid, cid, "llm_cost_usd")[0]) == pytest.approx(0.04) and m.calls == 2
    fresh = Model("true_positive")  # a new process: spend must be read back from the database
    cid, _ = w.open_case(None, tid, case_alert(tid, host="c"), None, LLMGateway(fresh))
    assert fresh.calls == 0 and row(tid, cid, "status")[0] == "investigating"


def test_alerts_on_one_host_become_one_case_and_only_escalate(wb: Any, pg_urls: Any) -> None:  # noqa: F811
    c, tid, *_ = wb
    configure(pg_urls, tid, correlation_minutes=30)
    g = c.app.state.orch.graph
    g.add_asset(str(tid), "ws-7", 3)
    kw = {"host": "ws-7", "severity": 2}
    odd = case_alert(tid, **kw, events=["odd login"], external_id="1")
    first, _ = w.open_case(None, tid, odd, None, rules())
    assert row(tid, first, "verdict->>'verdict'")[0] == "suspicious"
    worse = case_alert(tid, **{**kw, "severity": 4}, external_id="2")
    second, opened = w.open_case(None, tid, worse, c.app.state.orch, rules())
    assert second == first and not opened
    sev, n, v = row(tid, first, "severity, alert_count, verdict->>'verdict'")
    assert (sev, n, v) == (4, 2, "true_positive")
    # Redelivery of the merged alert changes nothing.
    assert w.open_case(None, tid, worse, c.app.state.orch, rules())[0] == first
    assert row(tid, first, "alert_count")[0] == 2 and len(acts(tid, first)) == 1
    # A calmer alert later never lowers the verdict.
    calm = case_alert(tid, **kw, events=["veeam job"], external_id="3")
    w.open_case(None, tid, calm, None, rules())
    assert row(tid, first, "severity, verdict->>'verdict'") == (4, "true_positive")
    # Another host is another case.
    other, opened = w.open_case(None, tid, case_alert(tid, host="ws-8"), None, rules())
    assert opened and other != first


def test_indicators_are_proposed_only_when_something_can_block_them(wb: Any) -> None:  # noqa: F811
    c, tid, *_ = wb
    iocs = {"domains": ["evil.example"], "hashes": ["a" * 64]}
    cid, _ = w.open_case(None, tid, case_alert(tid, iocs=iocs), c.app.state.orch, rules())
    assert set(acts(tid, cid)) == {("isolate_host", "web-1")}
    with tenant_session(tid) as s:
        s.execute(
            text(
                "INSERT INTO connectors (tenant_id,kind,vendor,updated_by) "
                "VALUES (:t,'response','webhook','t')"
            ),
            {"t": tid},
        )
    cid, _ = w.open_case(None, tid, case_alert(tid, iocs=iocs), c.app.state.orch, rules())
    assert len(acts(tid, cid)) == 3


def test_maintenance_and_purge_remove_only_what_is_due(tenant: Any, pg_urls: Any) -> None:
    keep, eng = tenant
    own = pg_urls[0]
    gone = admin.create_tenant(f"gone-{uuid4().hex[:6]}", {"retention_days": 30}, own)
    ins = text(
        "INSERT INTO events (tenant_id,class_name,time,body) VALUES (:t,'x',now()-interval '40 days','{}')"
    )
    with create_engine(own).begin() as c:
        c.execute(ins, {"t": gone})
        c.execute(ins, {"t": keep})  # default retention is a year
    assert admin.maintenance(own) >= 1
    with create_engine(own).connect() as c:
        left = c.execute(
            text("SELECT tenant_id FROM events WHERE tenant_id IN (:a,:b)"), {"a": gone, "b": keep}
        )
        assert [r[0] for r in left] == [keep]
    w.open_case(eng, gone, case_alert(gone), None, rules())
    admin.set_status(gone, "deleted", own)
    assert admin.purge_deleted(own) == []  # scheduled, not due
    with create_engine(own).begin() as c:
        c.execute(
            text("UPDATE tenants SET purge_after=now()-interval '1 day' WHERE id=:t"), {"t": gone}
        )
    assert admin.purge_deleted(own) == [str(gone)]
    with create_engine(own).connect() as c:
        left = c.execute(text("SELECT count(*) FROM audit_log WHERE tenant_id=:t"), {"t": gone})
        assert left.scalar() == 0
        assert c.execute(text("SELECT 1 FROM tenants WHERE id=:t"), {"t": keep}).scalar() == 1


class Gate:
    """A model that answers by content, and can be held halfway through an answer."""

    def __init__(self) -> None:
        self.entered, self.release = threading.Event(), threading.Event()

    def complete(self, model: str, messages: list[dict[str, str]]) -> Completion:
        bad = "mimikatz" in messages[1]["content"]
        if not bad:
            self.entered.set()
            self.release.wait(30)
        v = "true_positive" if bad else "false_positive"
        body = {"verdict": v, "confidence": 0.95, "reasons": ["by content"], "evidence": []}
        return Completion(json.dumps(body), 0.0)


def test_an_alert_that_arrives_mid_triage_is_never_hidden_in_a_closing_case(
    wb: Any,  # noqa: F811
    pg_urls: Any,
) -> None:
    """Two alerts on one host, the second a credential dump, while the first is still being judged
    harmless. The case that holds the dump must never end up closed as a false positive."""
    c, tid, *_ = wb
    configure(pg_urls, tid, correlation_minutes=30)
    gate = Gate()
    quiet = case_alert(tid, severity=2, host="race-1", events=["odd but harmless"], external_id="q")
    bad = case_alert(tid, severity=2, host="race-1", events=BAD, external_id="b")
    first = threading.Thread(target=w.open_case, args=(None, tid, quiet, None, LLMGateway(gate)))
    first.start()
    assert gate.entered.wait(30)  # the first alert is now with the model
    second = threading.Thread(target=w.open_case, args=(None, tid, bad, None, LLMGateway(Gate())))
    second.start()
    time.sleep(1.5)  # long enough for the second to finish, if nothing makes it wait
    gate.release.set()
    first.join(30)
    second.join(30)
    with tenant_session(tid) as s:
        rows = s.execute(
            text(
                "SELECT status, verdict->>'verdict', alert::text LIKE '%mimikatz%' "
                "FROM cases WHERE host='race-1'"
            )
        ).all()
    threat = [(st, v) for st, v, has in rows if has]
    assert threat and all(v == "true_positive" and st != "closed" for st, v in threat), rows


def test_more_alerts_on_a_confirmed_threat_do_not_pay_for_another_opinion(
    wb: Any,  # noqa: F811
    pg_urls: Any,
) -> None:
    c, tid, *_ = wb
    configure(pg_urls, tid, correlation_minutes=30)
    m = Model("true_positive")
    gw = LLMGateway(m)
    cid, _ = w.open_case(None, tid, case_alert(tid, host="burst-1", external_id="1"), None, gw)
    spent = m.calls
    for i in range(2, 6):
        same, opened = w.open_case(
            None, tid, case_alert(tid, host="burst-1", external_id=str(i)), None, gw
        )
        assert same == cid and not opened
    assert m.calls == spent  # the verdict stands, so no further model calls
    assert row(tid, cid, "alert_count")[0] == 5
