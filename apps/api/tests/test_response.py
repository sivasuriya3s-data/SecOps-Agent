import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import text

from secops_api.agents.corpus_seed import load
from secops_api.agents.heuristic_backend import HeuristicBackend
from secops_api.agents.runtime import AgentRuntime
from secops_api.connectors.fakes import FakeEdr
from secops_api.control.orchestrator import Orchestrator
from secops_api.control.policy import OpaHttp
from secops_api.db import tenant_session
from secops_api.evidence.vault import (
    EvidenceVault,
    FakeObjectStore,
    S3ObjectStore,
    TenantViolation,
    WormViolation,
)
from secops_api.forensics.collector import FakeVelociraptor, ProfileNotAllowed, allowed_profile
from secops_api.graph.store import InMemoryGraph, import_cmdb
from secops_api.llm.gateway import LLMGateway
from secops_api.response import actions as act
from secops_api.response import reactive as r

CMDB = "name,kind,tier,depends_on\nweb-1,host,2,\napp-1,host,1,\ndc-1,host,0,\n"


def alert(host: str, cmd: str = "mimikatz.exe sekurlsa::logonpasswords") -> dict[str, Any]:
    return {
        "id": f"al-{uuid.uuid4().hex[:6]}",
        "title": "credential dumping lsass",
        "host": host,
        "user": "u1",
        "severity": 3,
        "signal_quality": 0.9,
        "tool": "edr",
        "events": [{"id": "e1", "text": cmd}],
    }


IOCS = {"hashes": ["abc123"], "domains": ["evil.example"], "users": ["u1"]}


@pytest.fixture
def svc(tenant: Any, opa_url: str):  # type: ignore[no-untyped-def]
    tid, eng = tenant
    g = InMemoryGraph()
    import_cmdb(g, str(tid), CMDB)
    env = act.FakeEnvironment()
    edr = FakeEdr({h: {} for h in ("web-1", "app-1", "dc-1")})
    with tenant_session(tid, eng) as s:
        load(s, tid)
    s = r.Services(
        eng,
        LLMGateway(HeuristicBackend()),
        Orchestrator(OpaHttp(opa_url), g),
        g,
        FakeVelociraptor(),
        EvidenceVault(FakeObjectStore()),
        act.Executor(edr, env),
        AgentRuntime(),
    )
    return tid, s, env, edr


def statuses(svc_, tid) -> dict[str, str]:  # type: ignore[no-untyped-def]
    with tenant_session(tid, svc_.engine) as s:
        return {t: st for t, st in s.execute(text("SELECT type, status FROM actions"))}


def test_end_to_end_reactive_incident_with_rollback_and_verified_evidence(svc) -> None:  # type: ignore[no-untyped-def]
    tid, s, env, edr = svc
    out = r.run_incident(s, tid, alert("web-1"), IOCS)
    # alert -> triage -> investigate -> evidence -> policy gate -> contain -> close
    assert out["verdict"]["verdict"] == "true_positive" and out["status"] == "closed"
    assert out["evidence"]["profile"] == "standard"  # tier 2 host: no deep collection
    assert out["evidence_problems"] == []  # SHA-256 manifest + chain verified
    assert edr.is_isolated("web-1") and ("block_hash", "abc123") in env.blocked
    assert {a["status"] for a in out["actions"]} == {"executed"}
    with tenant_session(tid, s.engine) as sess:
        c = sess.execute(text("SELECT status, llm_cost_usd, verdict FROM cases")).one()
        assert c[0] == "closed" and float(c[1]) > 0 and c[2]["evidence"]
        kinds = [k for (k,) in sess.execute(text("SELECT kind FROM case_timeline ORDER BY id"))]
        assert "evidence_collected" in kinds and "hypothesis" in kinds
        acts = [a for (a,) in sess.execute(text("SELECT action FROM audit_log"))]
        assert "action.executed" in acts and "policy.decision" in acts
    # rollback: everything that ran is undone and recorded
    undone = r.step_rollback(s, tid, out["case_id"])
    assert len(undone) == 4
    assert not edr.is_isolated("web-1") and not env.blocked and not env.revoked
    assert set(statuses(s, tid).values()) == {"rolled_back"}


def test_tamper_with_stored_evidence_is_detected(svc) -> None:  # type: ignore[no-untyped-def]
    tid, s, _, _ = svc
    out = r.run_incident(s, tid, alert("web-1"), IOCS)
    store = s.vault.store
    key = next(iter(store.objs))
    store.objs[key] = (b"tampered", store.objs[key][1])
    with tenant_session(tid, s.engine) as sess:
        assert any("hash mismatch" in p for p in s.vault.verify(sess, tid, out["case_id"], "audit"))


def test_tier0_host_is_never_isolated_automatically_and_gets_deep_collection(svc) -> None:  # type: ignore[no-untyped-def]
    tid, s, env, edr = svc
    out = r.run_incident(s, tid, alert("dc-1"), IOCS)
    assert out["evidence"]["profile"] == "deep"
    assert not edr.is_isolated("dc-1")
    iso = next(a for a in out["actions"] if a["type"] == "isolate_host")
    assert iso["status"] == "denied" and "tier0_automation_forbidden" in iso["reasons"]


def test_gated_action_waits_for_human_then_runs(svc) -> None:  # type: ignore[no-untyped-def]
    tid, s, env, _ = svc
    out = r.run_incident(s, tid, alert("app-1"), IOCS)  # tier 1 + true positive -> patch
    assert out["status"] == "awaiting_approval" and not env.patched
    patch = next(a for a in out["actions"] if a["type"] == "patch")
    assert (
        r.step_approve_execute(s, tid, patch["action_id"], "containment", ["approver"])
        == "pending_approval"
    )  # self-approval rejected by policy
    assert (
        r.step_approve_execute(s, tid, patch["action_id"], "bob", ["analyst"]) == "pending_approval"
    )  # wrong role
    assert r.step_approve_execute(s, tid, patch["action_id"], "bob", ["approver"]) == "executed"
    assert "app-1" in env.patched
    assert r.step_close(s, tid, out["case_id"])["status"] == "closed"


def test_executor_refuses_unapproved_and_irreversible_rollback(svc) -> None:  # type: ignore[no-untyped-def]
    tid, s, env, _ = svc
    with tenant_session(tid, s.engine) as sess:
        aid, d = s.orch.propose_action(
            sess,
            tid,
            "containment",
            None,
            {"type": "reboot", "target": "web-1", "reversible": False},
        )
        assert d["result"] == "needs_approval"
        with pytest.raises(act.NotApproved):
            s.executor.execute(sess, tid, aid, "x")
        s.orch.approve(sess, tid, aid, "bob", ["approver"])
        s.executor.execute(sess, tid, aid, "bob")
        assert env.rebooted == ["web-1"]
        with pytest.raises(act.NotReversible):
            s.executor.rollback(sess, tid, aid, "bob")


def test_failure_mid_containment_is_recorded_and_rolled_back(svc) -> None:  # type: ignore[no-untyped-def]
    tid, s, env, edr = svc
    env.fail_on = {"block_domain"}
    a = alert("web-1")
    t = r.step_triage(s, tid, a)
    r.step_investigate(s, tid, t["case_id"], a)
    with pytest.raises(RuntimeError, match="block_domain failed"):
        r.step_contain(s, tid, t["case_id"], act.plan("true_positive", "web-1", 2, IOCS))
    assert edr.is_isolated("web-1") and ("block_hash", "abc123") in env.blocked
    st = statuses(s, tid)
    assert st["isolate_host"] == "executed" and st["block_domain"] == "failed"
    assert len(r.step_rollback(s, tid, t["case_id"])) == 2  # only what ran is undone
    assert not edr.is_isolated("web-1") and not env.blocked


def test_collection_profiles_and_deep_gate() -> None:
    allowed_profile("deep", 0)
    allowed_profile("deep", 1)
    allowed_profile("light", 3)
    with pytest.raises(ProfileNotAllowed):
        allowed_profile("deep", 3)
    with pytest.raises(ProfileNotAllowed):
        allowed_profile("deep", None)
    allowed_profile("deep", 3, approved=True)
    with pytest.raises(ProfileNotAllowed):
        allowed_profile("full", 0)
    assert set(FakeVelociraptor().collect("h", "light")) < set(
        FakeVelociraptor().collect("h", "deep")
    )


def test_vault_worm_tenant_namespace_and_custody(tenant: Any) -> None:
    tid, eng = tenant
    v = EvidenceVault(FakeObjectStore())
    with tenant_session(tid, eng) as s:
        it = v.put(s, tid, "c1", "light", "processes", b"data", "forensics")
        assert it["key"].startswith(f"{tid}/c1/light/")
        with pytest.raises(WormViolation):
            v.store.put(it["key"], b"other", datetime.now(UTC))  # no overwrite
        with pytest.raises(WormViolation):
            v.store.delete(it["key"])  # locked until retention
        with pytest.raises(TenantViolation):
            v.get(uuid.uuid4(), it["key"])  # other tenant refused
        assert v.verify(s, tid, "c1", "auditor") == []
        s.execute(text("SELECT 1"))
    with tenant_session(tid, eng) as s, pytest.raises(Exception):  # noqa: B017 - append-only
        s.execute(text("UPDATE evidence_custody SET actor='x'"))


def test_real_object_lock_on_minio(minio_url: str, tenant: Any) -> None:
    tid, eng = tenant
    store = S3ObjectStore(minio_url, "minioadmin", "minioadmin", f"ev-{uuid.uuid4().hex[:8]}")
    v = EvidenceVault(store)
    with tenant_session(tid, eng) as s:
        it = v.put(s, tid, "c1", "light", "a", b"payload", "forensics")
        assert v.get(tid, it["key"]) == b"payload"
        with pytest.raises(WormViolation):
            store.put(it["key"], b"x", datetime.now(UTC) + timedelta(days=1))
        with pytest.raises(WormViolation):
            store.delete(it["key"])
        assert v.verify(s, tid, "c1", "auditor") == []


@pytest.mark.asyncio
async def test_temporal_workflow_runs_incident_and_rolls_back_on_failure(
    svc, temporal_addr
) -> None:  # type: ignore[no-untyped-def]
    from temporalio.client import Client
    from temporalio.worker import Worker

    from secops_api.response import workflow as wf

    tid, s, env, edr = svc
    wf.SVC = s
    client = await Client.connect(temporal_addr)
    q = f"q-{uuid.uuid4().hex[:6]}"
    async with Worker(
        client,
        task_queue=q,
        workflows=[wf.IncidentWorkflow],
        activities=wf.ACTIVITIES,
        activity_executor=ThreadPoolExecutor(4),
    ):
        # 1) tier-1 host: patch needs approval -> workflow waits for the signal
        h = await client.start_workflow(
            wf.IncidentWorkflow.run,
            {"tenant": str(tid), "alert": alert("app-1"), "iocs": IOCS},
            id=f"wf-{uuid.uuid4().hex[:6]}",
            task_queue=q,
        )
        import asyncio

        await asyncio.sleep(3)
        assert not env.patched
        await h.signal(wf.IncidentWorkflow.approve, args=["bob", ["approver"]])
        res = await h.result()
        assert res["status"] == "closed" and "app-1" in env.patched
        # 2) failure mid-way -> saga rolls everything back
        env.fail_on = {"block_domain"}
        h2 = await client.start_workflow(
            wf.IncidentWorkflow.run,
            {"tenant": str(tid), "alert": alert("web-1"), "iocs": IOCS},
            id=f"wf-{uuid.uuid4().hex[:6]}",
            task_queue=q,
        )
        with pytest.raises(Exception):  # noqa: B017
            await h2.result()
        assert not edr.is_isolated("web-1")
