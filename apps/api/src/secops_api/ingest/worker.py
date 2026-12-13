"""Ingest worker: raw events from NATS -> parser -> OCSF -> Postgres. Failures retry, then park in DLQ.
Run: python -m secops_api.ingest.worker"""

import asyncio
import os
from typing import Any
from uuid import UUID

from sqlalchemy import text

from ..agents.heuristic_backend import HeuristicBackend
from ..agents.triage import triage
from ..control import cases
from ..db import tenant_session
from ..llm.gateway import LLMGateway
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


def make_gateway() -> LLMGateway:
    """Real model when ANTHROPIC_API_KEY is set; otherwise the heuristic stand-in. The backend name
    is written to the case timeline so nobody mistakes stand-in output for a model's."""
    if os.environ.get("ANTHROPIC_API_KEY"):
        from ..llm.gateway import LiteLLMBackend

        return LLMGateway(LiteLLMBackend(), default_budget_usd=5.0)
    return LLMGateway(HeuristicBackend(), default_budget_usd=1e9)


def triage_case(s: Any, tid: UUID, cid: UUID, alert: dict[str, Any], gw: LLMGateway) -> str:
    """Triage a new case. A model failure never closes a case: it escalates as 'suspicious'."""
    backend = type(gw.backend).__name__
    try:
        v = triage(gw, tid, alert)
        verdict, detail = v.verdict, {"stage": v.stage, "reasons": v.reasons, "backend": backend}
        s.execute(
            text("UPDATE cases SET verdict=CAST(:v AS jsonb), llm_cost_usd=:c WHERE id=:i"),
            {"v": v.model_dump_json(), "c": gw.case_cost(tid, str(cid)), "i": cid},
        )
    except Exception as e:  # noqa: BLE001 - any model/provider failure is a safe escalation
        verdict, detail = "suspicious", {"error": repr(e)[:200], "backend": backend}
    cases.timeline(s, tid, cid, "triage", "triaged", {"verdict": verdict, **detail})
    cases.transition(s, tid, cid, "triage", "triaged")
    if verdict == "false_positive":
        cases.transition(s, tid, cid, "triage", "false_positive")
        cases.transition(s, tid, cid, "triage", "closed")
    else:
        cases.transition(s, tid, cid, "triage", "investigating")
    return verdict


def open_case(
    engine: Any, tid: UUID, alert: dict[str, Any], orch: Any = None, gw: Any = None
) -> None:
    """One case per upstream alert id, so a redelivered message does not duplicate it."""
    with tenant_session(tid, engine) as s:
        dup = s.execute(
            text("SELECT 1 FROM cases WHERE alert->>'wazuh_id' = :w"), {"w": alert["wazuh_id"]}
        ).first()
        if dup:
            return
        cid = cases.create_from_alert(s, tid, "wazuh-shipper", alert)
        verdict = triage_case(s, tid, cid, alert, gw or make_gateway())
        cfg = s.execute(text("SELECT config FROM tenants WHERE id=:i"), {"i": tid}).scalar() or {}
        if verdict != "false_positive" and orch is not None and cfg.get("auto_propose", True):
            # Per-tenant flag `auto_propose` (default on). The agent only proposes. OPA decides, and a human approves in the workbench.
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
