import os
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import text

from secops_api.db import tenant_session
from secops_api.ingest.bus import NatsBus
from secops_api.ingest.worker import build_pipeline, handler

pytestmark = pytest.mark.skipif(not os.environ.get("NATS_URL"), reason="needs NATS_URL")
GOOD = {"ts": 1700000000, "host": "web-1", "user": "alice", "src_ip": "10.0.0.5", "msg": "ok"}


async def test_raw_event_flows_nats_to_postgres_and_bad_one_is_parked_then_replayed(
    tenant: Any,
) -> None:
    tid, eng = tenant
    bus = NatsBus(os.environ["NATS_URL"])
    p = build_pipeline(eng)
    subj = f"t.{tid}.raw.siem"
    await bus.publish(subj, {"tenant": str(tid), "source": "siem", "raw": GOOD})
    await bus.publish(subj, {"tenant": str(tid), "source": "siem", "raw": {"weird": 1}})
    d = f"w{uuid4().hex[:6]}"
    handled = 0
    for _ in range(4):  # 1st pass handles good, bad is retried up to 3 deliveries
        handled += await bus.consume(f"t.{tid}.raw.>", d, handler(p))
    assert handled == 1
    with tenant_session(tid, eng) as s:
        assert s.execute(text("SELECT count(*) FROM events")).scalar() == 1
    assert await bus.dlq_depth() >= 1  # the bad event was parked, not lost
    assert await bus.replay_dlq(f"r{uuid4().hex[:6]}") >= 1  # and is replayable


async def test_wazuh_alert_opens_exactly_one_case_even_if_delivered_twice(tenant: Any) -> None:
    from secops_api.connectors.wazuh import flatten, to_case_alert

    tid, eng = tenant
    flat = flatten(
        {
            "timestamp": "2026-12-13T10:00:00.000+0000",
            "id": f"w-{uuid4().hex[:8]}",
            "rule": {"id": "554", "level": 5, "description": "File added to the system."},
            "agent": {"name": "lab-host"},
            "syscheck": {"path": "/opt/lab/x.sh"},
        }
    )
    bus, p = NatsBus(os.environ["NATS_URL"]), build_pipeline(eng)
    msg = {"tenant": str(tid), "source": "wazuh", "raw": flat, "case": to_case_alert(flat)}
    d = f"w{uuid4().hex[:6]}"
    for _ in range(2):
        await bus.publish(f"t.{tid}.raw.wazuh", msg)
    for _ in range(3):
        await bus.consume(f"t.{tid}.raw.>", d, handler(p))
    with tenant_session(tid, eng) as s:
        n = s.execute(text("SELECT count(*) FROM cases WHERE host='lab-host'")).scalar()
    assert n == 1
