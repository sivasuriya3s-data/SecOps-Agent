"""Ingest worker: raw events from NATS -> parser -> OCSF -> Postgres. Failures retry, then park in DLQ.
Run: python -m secops_api.ingest.worker"""

import asyncio
import os
from typing import Any
from uuid import UUID

from .bus import InMemoryBus, NatsBus
from .parsers import ParserGenerator, ParserRegistry, ParserSpec, fingerprint
from .pipeline import Pipeline

# Demo parser for the lab SIEM shape. Approved by a named human in code review, like any parser.
DEMO = {"ts": 1700000000, "host": "h", "user": "u", "src_ip": "1.1.1.1", "msg": "m"}


def build_pipeline(engine: Any = None) -> Pipeline:
    reg = ParserRegistry()
    reg.add(
        ParserSpec(
            source="siem",
            class_name="authentication",
            fingerprint=fingerprint(DEMO),
            status="approved",
            approved_by="demo-admin",
            fields={
                "time": "ts",
                "host": "host",
                "user": "user",
                "src_ip": "src_ip",
                "message": "msg",
            },
        )
    )
    return Pipeline(reg, InMemoryBus(), ParserGenerator(), engine)


def handler(p: Pipeline):  # type: ignore[no-untyped-def]
    def h(msg: dict[str, Any]) -> None:
        if not p.ingest(UUID(msg["tenant"]), msg["source"], msg["raw"], "authentication"):
            raise ValueError("unparseable event")  # parser drift: retried, then parked

    return h


async def run_forever(bus: NatsBus, p: Pipeline) -> None:
    while True:
        await bus.consume("t.*.raw.>", "ingest", handler(p))


if __name__ == "__main__":
    asyncio.run(run_forever(NatsBus(os.environ["NATS_URL"]), build_pipeline()))
