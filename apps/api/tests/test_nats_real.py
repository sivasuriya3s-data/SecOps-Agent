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
