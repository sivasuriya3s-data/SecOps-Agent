import json
from typing import Any
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import text

from secops_api.agents.heuristic_backend import HeuristicBackend
from secops_api.connectors.fakes import FakeSiem
from secops_api.control import cases, detections
from secops_api.db import tenant_session
from secops_api.hunt import learn
from secops_api.hunt.core import (
    HuntServices,
    ReadOnlySiem,
    on_intel,
    relevant,
    run_hunt,
    scheduled,
    seed_templates,
    valid_indicator,
)
from secops_api.hunt.intel import FakeOpenCTI, OpenCtiClient
from secops_api.hunt.narrator import SLOP, Story, narrate, problems, template
from secops_api.llm.gateway import LLMGateway

BAD_HASH = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
EVENTS = [
    {"host": "web-1", "file_sha256": BAD_HASH, "msg": "planted indicator"},
    {"host": "web-2", "file_sha256": "0" * 64, "msg": "unrelated"},
    {"host": "web-3", "dst_domain": "evil.example"},
]


@pytest.fixture
def hs(tenant: Any):  # type: ignore[no-untyped-def]
    tid, eng = tenant
    with tenant_session(tid, eng) as s:
        seed_templates(s, tid)
    return (
        tid,
        eng,
        HuntServices(
            eng, FakeSiem(EVENTS), LLMGateway(HeuristicBackend()), {"platforms": {"windows"}}
        ),
    )


def test_new_intel_triggers_hunt_that_finds_planted_indicator_and_opens_incident(hs) -> None:  # type: ignore[no-untyped-def]
    tid, eng, svc = hs
    feed, cursor = FakeOpenCTI(), None
    results, cursor = on_intel(svc, tid, feed, cursor)
    assert results == []  # nothing new yet
    feed.push({"type": "hash", "value": BAD_HASH, "confidence": 90, "targets": ["windows"]})
    results, cursor = on_intel(svc, tid, feed, cursor)
    (r,) = results
    assert r["status"] == "hit" and r["hits"] == 1 and len(r["case_ids"]) == 1
    with tenant_session(tid, eng) as s:
        (c,) = cases.list_cases(s)
        assert c["host"] == "web-1" and "Hunt hit" in c["title"] and c["status"] == "new"
        kinds = [a for (a,) in s.execute(text("SELECT action FROM audit_log"))]
        assert "hunt.finished" in kinds and "case.created" in kinds
        assert s.execute(text("SELECT status, hits FROM hunts")).one() == ("hit", 1)
    assert on_intel(svc, tid, feed, cursor)[0] == []  # cursor advanced: no repeat hunt


def test_clean_irrelevant_and_malformed_indicators_do_not_open_incidents(hs) -> None:  # type: ignore[no-untyped-def]
    tid, eng, svc = hs
    clean = run_hunt(
        svc, tid, {"type": "domain", "value": "nothing.example", "confidence": 90}, "schedule"
    )
    assert clean["status"] == "clean" and clean["case_ids"] == []
    irrelevant = run_hunt(
        svc, tid, {"type": "hash", "value": BAD_HASH, "targets": ["macos"]}, "intel"
    )
    assert irrelevant["status"] == "skipped_irrelevant"
    low = run_hunt(svc, tid, {"type": "hash", "value": BAD_HASH, "confidence": 20}, "intel")
    assert low["status"] == "skipped_irrelevant"
    evil = run_hunt(svc, tid, {"type": "domain", "value": 'x" OR 1=1', "confidence": 99}, "intel")
    assert evil["status"] == "rejected_indicator"  # cannot smuggle query syntax
    with tenant_session(tid, eng) as s:
        assert cases.list_cases(s) == []
        assert s.execute(text("SELECT count(*) FROM hunts")).scalar() == 4  # all recorded


def test_scheduled_hunt_and_validation_of_fuzzy_siem_results(tenant: Any) -> None:
    tid, eng = tenant

    class Fuzzy(FakeSiem):
        def search(self, query: str, limit: int = 100):  # type: ignore[no-untyped-def]
            return [{"host": "h9", "file_sha256": "different"}, *EVENTS[:1]]  # one real, one noise

    with tenant_session(tid, eng) as s:
        seed_templates(s, tid)
    svc = HuntServices(eng, Fuzzy(), LLMGateway(HeuristicBackend()), {"platforms": {"windows"}})
    (r,) = scheduled(svc, tid, [{"type": "hash", "value": BAD_HASH, "confidence": 80}])
    assert r["hits"] == 1 and r["status"] == "hit"  # noise row dropped by validation


def test_hunt_without_approved_template_does_nothing(tenant: Any) -> None:
    tid, eng = tenant
    svc = HuntServices(eng, FakeSiem(EVENTS), LLMGateway(HeuristicBackend()), {})
    r = run_hunt(svc, tid, {"type": "hash", "value": BAD_HASH, "confidence": 90}, "intel")
    assert r["status"] == "no_template"


def test_planner_cannot_pick_unapproved_templates(hs) -> None:  # type: ignore[no-untyped-def]
    tid, eng, svc = hs

    class Rogue(HeuristicBackend):
        def complete(self, model, messages):  # type: ignore[no-untyped-def]
            c = super().complete(model, messages)
            if "HUNT_PLAN" in messages[0]["content"]:
                c.text = json.dumps({"template_ids": ["made-up", "also-made-up"]})
            return c

    svc.gw = LLMGateway(Rogue())
    r = run_hunt(svc, tid, {"type": "hash", "value": BAD_HASH, "confidence": 90}, "intel")
    assert r["status"] == "hit"  # fell back to approved templates only


def test_hunts_are_read_only() -> None:
    ro = ReadOnlySiem(FakeSiem(EVENTS))
    assert not hasattr(ro, "isolate_host") and not hasattr(ro, "events")
    assert valid_indicator({"type": "ip", "value": "10.0.0.1"})
    assert not valid_indicator({"type": "ip", "value": "10.0.0.1; drop"})
    assert relevant({"confidence": 70}, {}) and not relevant({"confidence": 69}, {})


def test_rule_goes_candidate_to_approved_with_audit_trail_and_sod(tenant: Any) -> None:
    tid, eng = tenant
    cmds = [
        "rundll32 comsvcs.dll MiniDump 624 out.dmp",
        "rundll32 comsvcs.dll MiniDump 700 x.dmp full",
    ]
    with tenant_session(tid, eng) as s:
        assert learn.propose_rule(s, tid, cmds[:1]) is None  # one example is not enough
        assert learn.propose_rule(s, tid, ["notepad a.txt", "calc b.exe"]) is None
        rid = learn.propose_rule(s, tid, cmds)
        assert rid and s.execute(text("SELECT status,author FROM detections")).one() == (
            "candidate",
            "learning-loop",
        )
        with pytest.raises(PermissionError):
            detections.approve(s, tid, rid, "learning-loop")  # the model cannot approve itself
        detections.approve(s, tid, rid, "bob")
        assert s.execute(text("SELECT status,approved_by FROM detections")).one() == (
            "approved",
            "bob",
        )
        trail = [a for (a,) in s.execute(text("SELECT action FROM audit_log ORDER BY seq"))]
        assert trail == ["detection.proposed", "detection.approved"]


def test_feedback_and_hunt_template_lifecycle(tenant: Any) -> None:
    tid, eng = tenant
    with tenant_session(tid, eng) as s:
        cid = cases.create_from_alert(
            s, tid, "triage", {"title": "t", "severity": 2, "signal_quality": 0.9, "tool": "edr"}
        )
        with pytest.raises(ValueError):
            learn.record_outcome(s, tid, cid, "alice", "maybe")
        assert learn.record_outcome(s, tid, cid, "alice", "true_positive") is False
        t = learn.propose_hunt_template(s, tid, "ip sweep", "ip", 'dst_ip:"{value}"')
        feed_hits = text("SELECT count(*) FROM hunt_templates WHERE status='approved'")
        assert s.execute(feed_hits).scalar() == 0  # candidates never run
        with pytest.raises(PermissionError):
            learn.approve_hunt_template(s, tid, t, "learning-loop")
        learn.approve_hunt_template(s, tid, t, "bob")
        assert s.execute(feed_hits).scalar() == 1


FACTS = {
    "case_id": "c1",
    "title": "Credential dumping on web-1",
    "host": "web-1",
    "severity": 4,
    "status": "closed",
    "verdict": "true_positive",
    "evidence_items": 5,
    "actions": [
        {"type": "isolate_host", "target": "web-1", "status": "executed"},
        {"type": "patch", "target": "app-1", "status": "pending_approval"},
    ],
}


def test_narrator_writes_plain_grounded_story() -> None:
    s, src = narrate(LLMGateway(HeuristicBackend()), uuid4(), FACTS)
    assert src == "model" and "web-1" in s.text() and problems(s, FACTS) == []


def test_narrator_rejects_invented_hosts_and_slop() -> None:
    class Hallu(HeuristicBackend):
        def _narrate(self, f):  # type: ignore[no-untyped-def]
            out = super()._narrate(f)
            out["summary"] = "We must delve into the robust landscape; srv-99 was also hit — badly."
            return out

    s, src = narrate(LLMGateway(Hallu()), uuid4(), FACTS)
    assert src == "template" and "srv-99" not in s.text()
    bad = Story(headline="h", summary="srv-99 was hit", impact="i", actions_taken=[], next_steps=[])
    assert "unknown host srv-99" in problems(bad, FACTS)
    assert all(w not in template(FACTS).text().lower() for w in SLOP)
    assert "Approver decision needed: patch on app-1" in template(FACTS).next_steps


def test_opencti_client_contract() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        assert req.url.path == "/graphql" and req.headers["authorization"] == "Bearer tok"
        return httpx.Response(
            200,
            json={
                "data": {
                    "indicators": {
                        "edges": [
                            {
                                "node": {
                                    "id": "i1",
                                    "name": "bad",
                                    "pattern": "[file:hashes.'SHA-256' = 'x']",
                                    "confidence": 85,
                                    "created_at": "2026-12-01T00:00:00Z",
                                }
                            }
                        ]
                    }
                }
            },
        )

    c = OpenCtiClient(
        "http://cti",
        "tok",
        httpx.Client(
            base_url="http://cti",
            headers={"Authorization": "Bearer tok"},
            transport=httpx.MockTransport(handler),
        ),
    )
    items, cur = c.indicators_since(None)
    assert items[0]["id"] == "i1" and cur == "2026-12-01T00:00:00Z"
