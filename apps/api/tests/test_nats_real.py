import asyncio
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


async def test_parked_message_is_listed_without_contents_and_leaves_when_replayed() -> None:
    bus, tag = NatsBus(os.environ["NATS_URL"]), uuid4().hex[:8]
    subj = f"t.{uuid4()}.raw.{tag}"

    def broken(_: dict[str, Any]) -> None:
        raise ValueError(f"bad {tag}")

    await bus.publish(subj, {"secret": "customer data"})
    for _ in range(4):
        await bus.consume(subj, f"d{tag}", broken)
        await asyncio.sleep(0.3)
    mine = [d for d in await bus.dlq_list(1000) if d["subject"] == subj]
    assert len(mine) == 1 and tag in mine[0]["error"] and "customer data" not in str(mine)
    await bus.replay_dlq()
    assert not [d for d in await bus.dlq_list(1000) if d["subject"] == subj]
    seen: list[Any] = []
    await bus.consume(subj, f"d{tag}", seen.append)  # it really is back in the queue
    assert seen == [{"secret": "customer data"}]
    await bus.close()


async def test_parallel_alerts_on_one_host_still_make_one_case(tenant: Any, pg_urls: Any) -> None:
    from sqlalchemy import create_engine

    from secops_api.ingest.alerts import AlertIn, to_message

    tid, eng = tenant
    with create_engine(pg_urls[0]).begin() as c:
        c.execute(
            text(
                "UPDATE tenants SET config=jsonb_build_object('correlation_minutes',30) WHERE id=:i"
            ),
            {"i": tid},
        )
    bus = NatsBus(os.environ["NATS_URL"])
    msgs = [
        to_message(
            AlertIn(title=f"a{i}", severity=3, host=f"h{i % 4}", external_id=str(i)), str(tid)
        )
        for i in range(40)
    ]
    await bus.publish_many([(f"t.{tid}.raw.alert", m) for m in msgs + msgs[:10]])  # some twice
    n = 0
    while n < 50:
        n += await bus.consume(
            f"t.{tid}.raw.>", f"p{tid.hex[:6]}", handler(build_pipeline(eng)), 50, 8
        )
    with tenant_session(tid, eng) as s:
        got = s.execute(text("SELECT count(*), sum(alert_count) FROM cases")).one()
    assert tuple(got) == (4, 40)
    await bus.close()
