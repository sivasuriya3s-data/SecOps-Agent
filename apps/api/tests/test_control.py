from uuid import UUID

import pytest
from sqlalchemy import text

from secops_api.control import cases, detections
from secops_api.control.orchestrator import Orchestrator, RoleViolation
from secops_api.control.policy import OpaHttp
from secops_api.control.scoring import band, score
from secops_api.db import tenant_session
from secops_api.graph.store import InMemoryGraph, import_cmdb

ALERT = {
    "title": "Suspicious PowerShell",
    "severity": 3,
    "signal_quality": 0.9,
    "tool": "edr",
    "host": "web-1",
}
SIGMA = (
    "title: t\nlogsource:\n  product: windows\ndetection:\n  sel:\n    Image: x\n  condition: sel\n"
)


def test_scoring_bands() -> None:
    assert band(score(0.3, "sigma")) == "Low"
    assert band(score(0.8, "siem")) == "Medium"
    assert band(score(0.9, "edr")) == "High"
    assert band(score(1.0, "edr")) == "Critical"
    assert score(1, "mystery") == 0.3  # unknown tools are low trust
    with pytest.raises(ValueError):
        score(1.5, "edr")


def test_alert_becomes_scored_incident_with_timeline_and_audit(tenant) -> None:  # type: ignore[no-untyped-def]
    tid, eng = tenant
    with tenant_session(tid, eng) as s:
        cid = cases.create_from_alert(s, tid, "triage", ALERT)
        (c,) = cases.list_cases(s)
        assert c["status"] == "new" and c["confidence"] == "High" and c["severity"] == 3
        assert (
            s.execute(
                text("SELECT count(*) FROM case_timeline WHERE case_id=:c"), {"c": cid}
            ).scalar()
            == 1
        )
        assert (
            s.execute(text("SELECT count(*) FROM audit_log WHERE action='case.created'")).scalar()
            == 1
        )


def test_case_lifecycle_rejects_illegal_jumps(tenant) -> None:  # type: ignore[no-untyped-def]
    tid, eng = tenant
    with tenant_session(tid, eng) as s:
        cid = cases.create_from_alert(s, tid, "triage", ALERT)
        with pytest.raises(cases.BadTransition):
            cases.transition(s, tid, cid, "alice", "closed")
        for to in ("triaged", "investigating", "contained", "resolved", "closed"):
            cases.transition(s, tid, cid, "alice", to)
        with pytest.raises(cases.BadTransition):
            cases.transition(s, tid, cid, "alice", "investigating")


def test_detection_lifecycle_and_feedback(tenant) -> None:  # type: ignore[no-untyped-def]
    tid, eng = tenant
    with tenant_session(tid, eng) as s:
        with pytest.raises(ValueError):
            detections.propose(s, tid, "alice", "bad", "not sigma")
        d = detections.propose(s, tid, "alice", "ps", SIGMA)
        with pytest.raises(PermissionError):
            detections.approve(s, tid, d, "alice")  # author cannot approve
        detections.approve(s, tid, d, "bob")
        with pytest.raises(ValueError):
            detections.approve(s, tid, d, "carol")  # already approved
        flags = [detections.feedback(s, tid, d, "bob", True) for i in range(10)]
        assert flags[-1] and not flags[0]  # review flagged after enough FPs
        detections.retire(s, tid, d, "bob")
        assert s.execute(text("SELECT status FROM detections")).scalar() == "retired"


@pytest.fixture
def orch(tenant, opa_url):  # type: ignore[no-untyped-def]
    tid, eng = tenant
    g = InMemoryGraph()
    import_cmdb(
        g,
        str(tid),
        "name,kind,tier,depends_on\nweb-1,host,2,\ndc-1,host,0,\n"
        "hub,host,2,a;b;c;d;e;f\na,host,3,\nb,host,3,\nc,host,3,\nd,host,3,\ne,host,3,\n"
        "f,host,3,\n",
    )
    return tid, eng, Orchestrator(OpaHttp(opa_url), g)


def audit_actions(s):  # type: ignore[no-untyped-def]
    return [r[0] for r in s.execute(text("SELECT action FROM audit_log ORDER BY seq"))]


def test_action_allowed_denied_or_sent_for_approval(orch) -> None:  # type: ignore[no-untyped-def]
    tid, eng, o = orch
    with tenant_session(tid, eng) as s:
        _, d = o.propose_action(
            s, tid, "containment", None, {"type": "isolate_host", "target": "web-1"}
        )
        assert d["result"] == "allow"
        _, d = o.propose_action(
            s, tid, "containment", None, {"type": "isolate_host", "target": "dc-1"}
        )
        assert d["result"] == "deny" and "tier0_automation_forbidden" in d["reasons"]
        _, d = o.propose_action(
            s, tid, "containment", None, {"type": "isolate_host", "target": "hub"}
        )
        assert d["result"] == "needs_approval"  # blast radius 6 > 5
        _, d = o.propose_action(
            s, tid, "containment", None, {"type": "isolate_host", "target": "ghost"}
        )
        assert d["result"] == "deny"  # unknown asset treated as Tier 0
        assert audit_actions(s).count("policy.decision") == 4


def test_approval_flow_and_separation_of_duties(orch) -> None:  # type: ignore[no-untyped-def]
    tid, eng, o = orch
    with tenant_session(tid, eng) as s:
        aid, d = o.propose_action(
            s, tid, "containment", None, {"type": "reboot", "target": "web-1", "reversible": False}
        )
        assert d["result"] == "needs_approval"
        assert o.approve(s, tid, aid, "alice", ["analyst"])["result"] == "needs_approval"
        assert o.approve(s, tid, aid, "containment", ["approver"])["result"] == "needs_approval"
        assert o.approve(s, tid, aid, "bob", ["approver"])["result"] == "allow"
        assert (
            s.execute(text("SELECT status FROM actions WHERE id=:i"), {"i": aid}).scalar()
            == "approved"
        )
        with pytest.raises(ValueError):
            o.approve(s, tid, aid, "bob", ["approver"])  # already decided
        assert "approval.recorded" in audit_actions(s)


def test_role_boundaries(orch) -> None:  # type: ignore[no-untyped-def]
    tid, eng, o = orch
    with tenant_session(tid, eng) as s, pytest.raises(RoleViolation):
        o.propose_action(s, tid, "triage", None, {"type": "isolate_host", "target": "web-1"})


def test_policy_outage_denies(orch) -> None:  # type: ignore[no-untyped-def]
    tid, eng, o = orch
    o.policy = OpaHttp("http://localhost:1")
    with tenant_session(tid, eng) as s:
        _, d = o.propose_action(
            s, tid, "containment", None, {"type": "isolate_host", "target": "web-1"}
        )
        assert d == {"result": "deny", "reasons": ["policy_engine_unavailable"]}


def test_control_tables_are_tenant_isolated(tenant, pg_urls) -> None:  # type: ignore[no-untyped-def]
    from uuid import uuid4

    from sqlalchemy import create_engine

    tid, eng = tenant
    with tenant_session(tid, eng) as s:
        cases.create_from_alert(s, tid, "triage", ALERT)
    other: UUID = uuid4()
    with create_engine(pg_urls[0]).begin() as c:
        c.execute(
            text("INSERT INTO tenants (id,name) VALUES (:i,:n)"), {"i": other, "n": str(other)}
        )
    with tenant_session(other, eng) as s:
        assert cases.list_cases(s) == []
