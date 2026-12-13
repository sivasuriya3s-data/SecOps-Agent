import pytest
from sqlalchemy import text

from secops_api.db import tenant_session
from secops_api.ingest.bus import InMemoryBus, subject
from secops_api.ingest.parsers import ParserGenerator, ParserRegistry, ParserSpec, fingerprint
from secops_api.ingest.pipeline import Pipeline

V1 = {"ts": 1700000000, "host": "web-1", "user": "alice", "src_ip": "10.0.0.5", "msg": "login ok"}
V2 = {
    "event_time": "2026-01-01T00:00:00Z",
    "computer": "web-1",
    "account": "alice",
    "source_ip": "10.0.0.5",
    "description": "login ok",
}  # vendor renamed every field


def make(engine):  # type: ignore[no-untyped-def]
    reg = ParserRegistry()
    reg.add(
        ParserSpec(
            source="siem",
            class_name="authentication",
            fingerprint=fingerprint(V1),
            status="approved",
            approved_by="alice-admin",
            fields={
                "time": "ts",
                "host": "host",
                "user": "user",
                "src_ip": "src_ip",
                "message": "msg",
            },
        )
    )
    return reg, Pipeline(reg, InMemoryBus(), ParserGenerator(), engine)


def test_logs_flow_siem_to_ocsf_to_store(tenant):  # type: ignore[no-untyped-def]
    tid, eng = tenant
    _, p = make(eng)
    assert p.ingest(tid, "siem", V1, "authentication")
    with tenant_session(tid, eng) as s:
        row = s.execute(text("SELECT class_name, host, usr FROM events")).one()
    assert tuple(row) == ("authentication", "web-1", "alice")


def test_changed_format_is_caught_proposed_and_needs_human_approval(tenant):  # type: ignore[no-untyped-def]
    tid, eng = tenant
    reg, p = make(eng)
    assert p.ingest(tid, "siem", V2, "authentication") is False
    assert len(p.bus.dlq) == 1  # parked, not lost
    (proposal,) = reg.pending()
    assert proposal.proposed_by == "llm-parser-gen" and proposal.status == "proposed"
    assert p.replay_dlq() == 0  # unapproved parser is not used
    with pytest.raises(PermissionError):
        reg.approve("siem", proposal.fingerprint, "llm-parser-gen")
    reg.approve("siem", proposal.fingerprint, "analyst-bob")
    assert p.replay_dlq() == 1  # now the parked event lands
    with tenant_session(tid, eng) as s:
        assert s.execute(text("SELECT count(*) FROM events")).scalar() == 1


def test_events_are_tenant_isolated(tenant, pg_urls):  # type: ignore[no-untyped-def]
    from uuid import uuid4

    from sqlalchemy import create_engine

    tid, eng = tenant
    _, p = make(eng)
    p.ingest(tid, "siem", V1, "authentication")
    other = uuid4()
    with create_engine(pg_urls[0]).begin() as c:
        c.execute(
            text("INSERT INTO tenants (id,name) VALUES (:i,:n)"), {"i": other, "n": str(other)}
        )
    with tenant_session(other, eng) as s:
        assert s.execute(text("SELECT count(*) FROM events")).scalar() == 0


def test_bus_retries_then_dead_letters_and_replays(tenant):  # type: ignore[no-untyped-def]
    tid, _ = tenant
    bus, calls = InMemoryBus(), []

    def flaky(m):  # type: ignore[no-untyped-def]
        calls.append(m)
        if len(calls) <= 3:
            raise RuntimeError("boom")

    subj = subject(tid, "raw", "siem")
    bus.subscribe(subj, flaky)
    bus.publish(subj, {"x": 1})
    assert len(bus.dlq) == 1 and len(calls) == 3
    assert bus.replay_dlq() == 1 and not bus.dlq
    with pytest.raises(ValueError):
        bus.publish("global.topic", {})  # un-scoped subjects rejected
