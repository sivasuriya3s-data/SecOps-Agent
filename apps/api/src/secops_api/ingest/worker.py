"""Ingest worker: raw events from NATS -> parser -> OCSF -> Postgres. Failures retry, then park in DLQ.
Run: python -m secops_api.ingest.worker"""

import asyncio
import json
import logging
import os
from datetime import UTC, datetime
from pathlib import Path
from threading import Lock
from typing import Any, cast
from uuid import UUID, uuid4

from sqlalchemy import text

from .. import audit
from ..agents.heuristic_backend import HeuristicBackend
from ..agents.schemas import Verdict
from ..agents.triage import triage
from ..connectors import registry
from ..control import cases
from ..db import tenant_session
from ..errors import ApiError
from ..llm.gateway import LLMGateway, model_configured
from ..response.actions import Executor, plan
from ..services import demo_executor, executor_for
from .bus import InMemoryBus, NatsBus
from .parsers import ParserGenerator, ParserRegistry, ParserSpec, fingerprint
from .pipeline import Pipeline

log = logging.getLogger("secops.worker")
RANK = {"false_positive": 0, "suspicious": 1, "true_positive": 2}
OPEN = "('new','triaged','investigating','contained')"
# Demo parser for the lab SIEM shape. Approved by a named human in code review, like any parser.
DEMO = {"ts": 1700000000, "host": "h", "user": "u", "src_ip": "1.1.1.1", "msg": "m"}


WAZUH_SHAPE = dict.fromkeys(
    ["ts", "host", "user", "src_ip", "msg", "rule_id", "level", "wazuh_id", "path", "mitre"], ""
)


ALERT_SHAPE = dict.fromkeys(  # what ingest/alerts.py queues, whatever tool sent it
    ["ts", "host", "user", "src_ip", "msg", "severity", "external_id", "origin"], ""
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
    reg.add(
        ParserSpec(
            source="alert",
            class_name="detection_finding",
            fingerprint=fingerprint(ALERT_SHAPE),
            status="approved",
            approved_by="product",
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
    """Real model when one is configured; otherwise detection rules only. The backend name is
    written to the case timeline so nobody mistakes rule output for a model's."""
    if model_configured():
        from ..llm.gateway import LiteLLMBackend

        return LLMGateway(LiteLLMBackend(), default_budget_usd=50.0)
    return LLMGateway(HeuristicBackend(), default_budget_usd=1e9)


class Gateways:
    """Each customer's own model when they connected one, else the server's. Kept until the
    connector changes, because a gateway also holds this month's spend."""

    def __init__(self) -> None:
        self.default = make_gateway()
        self.own: dict[UUID, tuple[Any, LLMGateway]] = {}
        self.lock = Lock()

    def get(self, engine: Any, tid: UUID) -> LLMGateway:
        with tenant_session(tid, engine) as s:
            at = s.execute(text("SELECT updated_at FROM connectors WHERE kind='model'")).scalar()
            if at is None:
                return self.default
            with self.lock:
                hit = self.own.get(tid)
            if hit and hit[0] == at:
                return hit[1]
            try:
                gw = LLMGateway(cast(Any, registry.load(s, "model")), default_budget_usd=50.0)
            except ApiError as e:
                log.warning("model of tenant %s unusable: %s", tid, e.detail)
                return self.default
        with self.lock:
            self.own[tid] = (at, gw)
        return gw


def judge(gw: LLMGateway, tid: UUID, cid: UUID, alert: dict[str, Any]) -> tuple[Verdict, float]:
    """Triage outside any transaction (a model call can take a minute). Never raises, and never
    lets weak evidence close a case: any doubt comes back as 'suspicious' for a person."""
    a = {**alert, "id": str(cid), "events": alert.get("events") or []}
    if not a["events"]:
        a["events"] = [{"id": "e1", "text": str(alert.get("title", ""))}]
    real = not isinstance(gw.backend, HeuristicBackend)
    before = gw.case_cost(tid, str(cid))
    try:
        v = triage(gw, tid, a)
        if v.verdict == "false_positive" and not _may_close(v, int(alert["severity"]), real):
            v.verdict = "suspicious"
            v.reasons.append("not enough evidence to close without a person")
    except Exception as e:  # noqa: BLE001 - any model/provider failure is a safe escalation
        log.warning("triage failed for case %s: %s", cid, type(e).__name__)
        v = Verdict(
            verdict="suspicious",
            confidence=0.5,
            reasons=[f"triage could not finish ({type(e).__name__}); a person must review"],
            evidence=[a["events"][0]["id"]],
            stage="rules",
        )
    # The rules backend quotes model prices for budget tests; nothing was actually spent.
    return v, gw.case_cost(tid, str(cid)) - before if real else 0.0


def _may_close(v: Verdict, severity: int, real_model: bool) -> bool:
    if v.stage == "rules":  # allowlisted tooling with no malicious indicator
        return severity <= 3
    return real_model and severity <= 2 and v.confidence >= 0.9


def _store(s: Any, tid: UUID, cid: UUID, v: Verdict, cost: float, backend: str) -> None:
    s.execute(
        text(
            "UPDATE cases SET verdict=CAST(:v AS jsonb), llm_cost_usd=llm_cost_usd+:c, "
            "updated_at=now() WHERE id=:i"
        ),
        {"v": json.dumps({**v.model_dump(), "backend": backend}), "c": cost, "i": cid},
    )
    detail = {"verdict": v.verdict, "stage": v.stage, "reasons": v.reasons, "backend": backend}
    cases.timeline(s, tid, cid, "triage", "triaged", detail)


def _apply(s: Any, tid: UUID, cid: UUID, v: Verdict, cost: float, backend: str) -> str:
    _store(s, tid, cid, v, cost, backend)
    cases.transition(s, tid, cid, "triage", "triaged")
    if v.verdict == "false_positive":
        cases.transition(s, tid, cid, "triage", "false_positive")
        cases.transition(s, tid, cid, "triage", "closed")
    else:
        cases.transition(s, tid, cid, "triage", "investigating")
    return v.verdict


def triage_case(s: Any, tid: UUID, cid: UUID, alert: dict[str, Any], gw: LLMGateway) -> str:
    v, cost = judge(gw, tid, cid, alert)
    return _apply(s, tid, cid, v, cost, type(gw.backend).__name__)


def _merge_target(s: Any, alert: dict[str, Any], minutes: int) -> Any:
    """An open case on the same host inside the window: the new alert is more evidence for it,
    not another ticket in the queue."""
    if not minutes or not alert.get("host"):
        return None
    return s.execute(
        text(
            f"SELECT id FROM cases WHERE host=:h AND status IN {OPEN} "  # noqa: S608 - constant
            "AND created_at > now() - make_interval(mins => :m) "
            "ORDER BY created_at DESC LIMIT 1 FOR UPDATE"
        ),
        {"h": alert["host"], "m": minutes},
    ).scalar()


def _merge(s: Any, tid: UUID, cid: UUID, alert: dict[str, Any], ext: str) -> None:
    row = s.execute(text("SELECT alert,severity FROM cases WHERE id=:i"), {"i": cid}).one()
    base, n = row[0], len(row[0].get("merged_ids", [])) + 1
    extra = [{**e, "id": f"m{n}-{e['id']}"} for e in alert.get("events", [])]
    base["events"] = (base.get("events", []) + extra)[-50:]
    base["merged_ids"] = [*base.get("merged_ids", []), ext][-500:]
    for k, vals in (alert.get("iocs") or {}).items():
        base.setdefault("iocs", {})[k] = sorted({*base.get("iocs", {}).get(k, []), *vals})[:50]
    sev = max(row[1], int(alert["severity"]))
    s.execute(
        text(
            "UPDATE cases SET alert=CAST(:a AS jsonb), severity=:s, alert_count=alert_count+1, "
            "sla_due=least(sla_due,:d), updated_at=now() WHERE id=:i"
        ),
        {"a": json.dumps(base), "s": sev, "d": datetime.now(UTC) + cases.SLA[sev], "i": cid},
    )
    detail = {"title": alert["title"], "severity": alert["severity"], "alert": ext}
    cases.timeline(s, tid, cid, "correlation", "alert_merged", detail)


def open_case(
    engine: Any, tid: UUID, alert: dict[str, Any], orch: Any = None, gw: Any = None
) -> tuple[UUID, bool]:
    """alert -> case (new, or merged into an open one) -> triage -> proposed actions.
    Safe to run twice for one alert: redelivery finds the case and finishes what is missing.
    Returns (case, whether this call opened it).

    All of it happens in one transaction that holds the host's lock, so alerts about one host are
    decided one after another. A later alert is judged together with the evidence already gathered,
    and a verdict reached on less evidence can never overwrite one reached on more.

    Order matters for speed: the model call and the policy and graph lookups come first, and only
    then the writes. The first audit entry takes a lock shared by the whole customer until commit,
    so nothing slow may run after it.
    shortcut: a slow model call holds that host's lock and one database connection while it runs;
    shard the queue by host if one noisy host ever delays the others."""
    gw = gw or make_gateway()
    ext = str(alert.get("external_id") or alert.get("wazuh_id"))
    with tenant_session(tid, engine) as s:
        key = f"{tid}:{alert.get('host') or ext}"  # a resent alert names the same host, so it waits too
        s.execute(text("SELECT pg_advisory_xact_lock(hashtext(:k))"), {"k": key})
        cfg = s.execute(text("SELECT config FROM tenants WHERE id=:i"), {"i": tid}).scalar() or {}
        dup = s.execute(
            text(
                "SELECT id,status FROM cases WHERE coalesce(alert->>'external_id', "
                "alert->>'wazuh_id') = :e OR (host IS NOT DISTINCT FROM :h AND "
                "jsonb_exists(coalesce(alert->'merged_ids','[]'), :e))"
            ),
            {"e": ext, "h": alert.get("host")},
        ).first()
        if dup and dup[1] != "new":
            return dup[0], False
        merged = None if dup else _merge_target(s, alert, int(cfg.get("correlation_minutes", 0)))
        if dup:
            cid = dup[0]
        elif merged:
            cid = merged
            _merge(s, tid, cid, alert, ext)  # a timeline row only: no audit lock yet
        else:
            cid = uuid4()  # the row is written below, after the slow work
        existing = bool(dup or merged)
        if existing:
            full = s.execute(text("SELECT alert,severity FROM cases WHERE id=:i"), {"i": cid}).one()
            alert = {**full[0], "severity": full[1]}
        # The monthly budget survives restarts because it is read back from what was recorded.
        if not isinstance(gw.backend, HeuristicBackend):  # rules cost nothing, so nothing to total
            gw.spent[str(tid)] = float(
                s.execute(
                    text(
                        "SELECT coalesce(sum(llm_cost_usd),0) FROM cases "
                        "WHERE updated_at >= date_trunc('month', now())"
                    )
                ).scalar()
                or 0
            )
        if "monthly_llm_budget_usd" in cfg:
            gw.budgets[str(tid)] = float(cfg["monthly_llm_budget_usd"])

        old = (
            s.execute(
                text("SELECT verdict->>'verdict' FROM cases WHERE id=:i"), {"i": cid}
            ).scalar()
            if merged
            else None
        )
        # ---- slow work: the model, the policy engine, the asset graph ----
        v, cost = (None, 0.0) if old == "true_positive" else judge(gw, tid, cid, alert)
        # a confirmed threat stays confirmed (another opinion would cost and change nothing), and
        # more evidence never lowers a verdict
        verdict: str = (
            "true_positive"  # v is None only for a confirmed threat
            if v is None
            else max((v.verdict, old or v.verdict), key=lambda x: RANK[x])
        )
        assessed: list[tuple[dict[str, Any], dict[str, Any]]] = []
        if verdict != "false_positive" and orch is not None and cfg.get("auto_propose", True):
            assessed = _assess(s, tid, cid, verdict, alert, orch, existing)
        # ---- quick writes; the audit entries go in as one batch at the end ----
        with audit.deferred(s, tid):
            if not existing:
                actor = str(alert.get("source", "wazuh-shipper"))
                cases.create_from_alert(s, tid, actor, alert, case_id=cid)
            if v is not None:
                backend = type(gw.backend).__name__
                if not merged:
                    _apply(s, tid, cid, v, cost, backend)
                elif RANK[v.verdict] >= RANK.get(old or "", -1):
                    _store(s, tid, cid, v, cost, backend)
            for action, decision in assessed:  # flag `auto_propose`; the agent only proposes
                orch.propose_action(s, tid, "containment", cid, action, decision=decision)
    return cid, not merged


def _assess(
    s: Any, tid: UUID, cid: UUID, verdict: str, alert: dict[str, Any], orch: Any, existing: bool
) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """What to propose, each with the policy's decision. Records nothing."""
    have = (
        {
            (t, g)
            for t, g in s.execute(
                text("SELECT type,target FROM actions WHERE case_id=:i"), {"i": cid}
            )
        }
        if existing
        else set()
    )
    can_block = s.execute(text("SELECT 1 FROM connectors WHERE kind='response'")).first()
    out = []
    for a in plan(verdict, alert.get("host") or "", None, alert.get("iocs") or {}):
        if not a["target"] or (a["type"], a["target"]) in have:
            continue
        if a["type"] != "isolate_host" and not can_block:
            continue  # nothing is connected that could block or revoke
        act = {"reversible": True, **a}
        out.append((act, orch.assess(s, tid, "containment", act)))
    return out


def run_approved(engine: Any, tid: UUID, cid: UUID, fallback: Executor | None) -> None:
    """Carries out what policy allowed without a person. Each action commits on its own, so one
    failure neither hides nor repeats another."""
    with tenant_session(tid, engine) as s:
        ids = s.scalars(
            text(
                "SELECT id FROM actions WHERE case_id=:i AND status='approved' ORDER BY created_at"
            ),
            {"i": cid},
        ).all()
    for aid in ids:
        with tenant_session(tid, engine) as s:
            try:
                ex = executor_for(s, fallback)
            except ApiError as e:  # a stored connector that can no longer be used
                log.warning("connector unusable for tenant %s: %s", tid, e.detail)
                ex = Executor(None, None)
            still = s.execute(
                text("SELECT status FROM actions WHERE id=:i FOR UPDATE"), {"i": aid}
            ).scalar()
            if still == "approved":
                ex.execute(s, tid, aid, "executor")


def notify(engine: Any, tid: UUID, cid: UUID) -> None:
    """Tell people about serious cases and waiting approvals. Never blocks the pipeline."""
    try:
        with tenant_session(tid, engine) as s:
            n = registry.load(s, "notify")
            if n is None:
                return
            title, sev, status = s.execute(
                text("SELECT title,severity,status FROM cases WHERE id=:i"), {"i": cid}
            ).one()
            waiting = s.execute(
                text("SELECT count(*) FROM actions WHERE case_id=:i AND status='pending_approval'"),
                {"i": cid},
            ).scalar()
        if status == "closed" or (sev < 3 and not waiting):
            return
        level = ["", "Low", "Medium", "High", "Critical"][sev]
        more = f"\n{waiting} action(s) need approval." if waiting else ""
        link = os.environ.get("SECOPS_PUBLIC_URL", "").rstrip("/")
        n.send(f"[{level}] {title}{more}" + (f"\n{link}/incidents/{cid}" if link else ""))
    except Exception as e:  # noqa: BLE001 - a broken webhook must not stop triage
        log.warning("notification failed for tenant %s: %s", tid, type(e).__name__)


def make_orchestrator() -> Any:
    """Policy + graph for proposing containment; None when OPA is not configured."""
    if not os.environ.get("OPA_URL"):
        return None
    from ..control.orchestrator import Orchestrator
    from ..control.policy import OpaHttp
    from ..graph.store import Neo4jGraph

    g = Neo4jGraph(os.environ["NEO4J_URL"], "neo4j", os.environ["NEO4J_PASSWORD"])
    # Used until the tenant sets its own: hosts that reach more than 2 assets need a person.
    cfg = {"blast_threshold": int(os.environ.get("BLAST_THRESHOLD", "2"))}
    return Orchestrator(OpaHttp(os.environ["OPA_URL"]), g, cfg)


def handler(p: Pipeline, orch: Any = None):  # type: ignore[no-untyped-def]
    gws, fallback = Gateways(), demo_executor()

    def h(msg: dict[str, Any]) -> None:
        tid = UUID(msg["tenant"])
        # The raw event is kept once per delivery; the case is what must not be duplicated.
        if not p.ingest(tid, msg["source"], msg["raw"], "authentication"):
            raise ValueError("unparseable event")  # parser drift: retried, then parked
        if case := msg.get("case"):
            cid, opened = open_case(p.engine, tid, case, orch, gws.get(p.engine, tid))
            run_approved(p.engine, tid, cid, fallback)
            if opened:
                notify(p.engine, tid, cid)

    return h


async def run_forever(bus: NatsBus, p: Pipeline) -> None:
    h = handler(p, make_orchestrator())
    parallel = int(os.environ.get("WORKER_PARALLEL", "8"))
    beat = Path("/tmp/worker-alive")  # noqa: S108 - read by the container health check
    while True:
        await bus.consume("t.*.raw.>", "ingest", h, batch=parallel * 4, parallel=parallel)
        beat.touch()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    asyncio.run(run_forever(NatsBus(os.environ["NATS_URL"]), build_pipeline()))
