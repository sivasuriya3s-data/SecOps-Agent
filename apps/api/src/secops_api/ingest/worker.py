"""Ingest worker: raw events from NATS -> parser -> OCSF -> Postgres. Failures retry, then park in DLQ.
Run: python -m secops_api.ingest.worker"""

import asyncio
import os
from typing import Any
from uuid import UUID

from sqlalchemy import text

from ..control import cases
from ..db import tenant_session
from .bus import InMemoryBus, NatsBus
from .parsers import ParserGenerator, ParserRegistry, ParserSpec, fingerprint
from .pipeline import Pipeline

# Demo parser for the lab SIEM shape. Approved by a named human in code review, like any parser.
DEMO = {"ts": 1700000000, "host": "h", "user": "u", "src_ip": "1.1.1.1", "msg": "m"}


WAZUH_SHAPE = dict.fromkeys(
    ["ts", "host", "user", "src_ip", "msg", "rule_id", "level", "wazuh_id", "path", "mitre"], ""
)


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
    reg.add(
        ParserSpec(
            source="wazuh",
            class_name="authentication",
            fingerprint=fingerprint(WAZUH_SHAPE),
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


def open_case(engine: Any, tid: UUID, alert: dict[str, Any], orch: Any = None) -> None:
    """One case per upstream alert id, so a redelivered message does not duplicate it."""
    with tenant_session(tid, engine) as s:
        dup = s.execute(
            text("SELECT 1 FROM cases WHERE alert->>'wazuh_id' = :w"), {"w": alert["wazuh_id"]}
        ).first()
        if dup:
            return
        cid = cases.create_from_alert(s, tid, "wazuh-shipper", alert)
        if orch is not None:
            # The agent only proposes. OPA decides, and a human approves in the workbench.
            orch.propose_action(
                s,
                tid,
                "containment",
                cid,
                {"type": "isolate_host", "target": alert["host"], "reversible": True},
            )


def make_orchestrator() -> Any:
    """Policy + graph for proposing containment; None when OPA is not configured."""
    if not os.environ.get("OPA_URL"):
        return None
    from ..control.orchestrator import Orchestrator
    from ..control.policy import OpaHttp
    from ..graph.store import Neo4jGraph

    g = Neo4jGraph(os.environ["NEO4J_URL"], "neo4j", os.environ["NEO4J_PASSWORD"])
    # Demo tenant policy: isolating a host that can reach more than 2 assets needs a human.
    cfg = {"blast_threshold": int(os.environ.get("BLAST_THRESHOLD", "2"))}
    return Orchestrator(OpaHttp(os.environ["OPA_URL"]), g, cfg)


def handler(p: Pipeline, orch: Any = None):  # type: ignore[no-untyped-def]
    def h(msg: dict[str, Any]) -> None:
        tid = UUID(msg["tenant"])
        if not p.ingest(tid, msg["source"], msg["raw"], "authentication"):
            raise ValueError("unparseable event")  # parser drift: retried, then parked
        if case := msg.get("case"):
            open_case(p.engine, tid, case, orch)

    return h


async def run_forever(bus: NatsBus, p: Pipeline) -> None:
    orch = make_orchestrator()
    while True:
        await bus.consume("t.*.raw.>", "ingest", handler(p, orch))


if __name__ == "__main__":
    asyncio.run(run_forever(NatsBus(os.environ["NATS_URL"]), build_pipeline()))
