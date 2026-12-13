import asyncio
import json
import os

import pytest

from secops_api.ingest.bus import NatsBus


@pytest.mark.skipif(not os.environ.get("NATS_URL"), reason="needs NATS_URL")
async def test_event_survives_a_real_jetstream_round_trip() -> None:
    import nats

    url = os.environ["NATS_URL"]
    subj = "t.tenant-a.events"
    await NatsBus(url).publish(subj, {"id": "e1", "tenant": "tenant-a"})
    nc = await nats.connect(url)
    sub = await nc.jetstream().pull_subscribe(subj, durable="p9-test")
    msgs = await sub.fetch(1, timeout=5)
    assert json.loads(msgs[0].data)["id"] == "e1"
    await msgs[0].ack()
    await nc.close()
    await asyncio.sleep(0)
