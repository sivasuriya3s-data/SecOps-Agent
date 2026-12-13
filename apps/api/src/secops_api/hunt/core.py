"""Hunt workflow: trigger -> relevance -> templates -> read-only execution -> validation ->
promote hits to incidents, or store a clean result."""

import json
import re
from dataclasses import dataclass
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session

from .. import audit
from ..agents import prompts
from ..connectors.base import SiemConnector
from ..control import cases
from ..db import tenant_session
from ..llm.gateway import LLMGateway

# ioc type -> SIEM field it must appear in
FIELDS = {"hash": "file_sha256", "domain": "dst_domain", "ip": "dst_ip"}
VALUE_RX = {
    "hash": r"^[a-fA-F0-9]{32,64}$",
    "domain": r"^[a-z0-9.\-]+\.[a-z]{2,}$",
    "ip": r"^\d{1,3}(\.\d{1,3}){3}$",
}
MIN_CONFIDENCE = 70


class ReadOnlySiem:
    """Hunts get only `search`. There is no method that could change anything."""

    def __init__(self, siem: SiemConnector) -> None:
        self._search = siem.search

    def search(self, query: str, limit: int = 100) -> list[dict[str, Any]]:
        return self._search(query, limit)


@dataclass
class HuntServices:
    engine: Engine
    siem: SiemConnector
    gw: LLMGateway
    tenant_profile: dict[str, set[str]]  # e.g. {"platforms": {"windows"}}


class Plan(BaseModel):
    template_ids: list[str]


def valid_indicator(ind: dict[str, Any]) -> bool:
    t, v = ind.get("type"), str(ind.get("value", ""))
    return t in VALUE_RX and re.match(VALUE_RX[t], v) is not None  # also blocks query injection


def relevant(ind: dict[str, Any], profile: dict[str, set[str]]) -> bool:
    targets = set(ind.get("targets", []))
    if targets:
        return bool(targets & profile.get("platforms", set()))
    return int(ind.get("confidence", 0)) >= MIN_CONFIDENCE


def seed_templates(s: Session, tid: UUID) -> None:
    for t, f in FIELDS.items():
        s.execute(
            text(
                "INSERT INTO hunt_templates (id,tenant_id,name,ioc_type,sigma,query,status,"
                "author,approved_by) VALUES (:i,:t,:n,:ty,:sg,:q,'approved','platform',"
                "'platform-review')"
            ),
            {
                "i": uuid4(),
                "t": tid,
                "n": f"{t} sweep",
                "ty": t,
                "q": f'{f}:"{{value}}"',
                "sg": f"title: {t} sweep\nlogsource:\n  category: any\ndetection:\n  sel:\n"
                f"    {f}: '{{value}}'\n  condition: sel\n",
            },
        )


def run_hunt(svc: HuntServices, tid: UUID, ind: dict[str, Any], trigger: str) -> dict[str, Any]:
    hid = uuid4()
    queries: list[Any] = []
    case_ids: list[Any] = []
    hits: list[Any] = []
    status, note = "clean", ""

    def finish() -> dict[str, Any]:
        with tenant_session(tid, svc.engine) as s:
            s.execute(
                text(
                    "INSERT INTO hunts (id,tenant_id,trigger,indicator,status,queries,hits,"
                    "case_ids,note) VALUES (:i,:t,:tr,CAST(:ind AS jsonb),:st,"
                    "CAST(:q AS jsonb),:h,CAST(:c AS jsonb),:n)"
                ),
                {
                    "i": hid,
                    "t": tid,
                    "tr": trigger,
                    "ind": json.dumps(ind),
                    "st": status,
                    "q": json.dumps(queries),
                    "h": len(hits),
                    "c": json.dumps(case_ids),
                    "n": note,
                },
            )
            audit.record(s, tid, "hunt", "hunt.finished", {"hunt": str(hid), "status": status})
        return {
            "hunt_id": str(hid),
            "status": status,
            "hits": len(hits),
            "case_ids": case_ids,
            "note": note,
        }

    if not valid_indicator(ind):
        status, note = "rejected_indicator", "malformed indicator"
        return finish()
    if not relevant(ind, svc.tenant_profile):
        status, note = (
            "skipped_irrelevant",
            "does not match this tenant's platforms or confidence bar",
        )
        return finish()
    with tenant_session(tid, svc.engine) as s:
        tmpl = s.execute(
            text("SELECT id,query FROM hunt_templates WHERE status='approved' AND ioc_type=:t"),
            {"t": ind["type"]},
        ).all()
    approved = {str(i): q for i, q in tmpl}
    if not approved:
        status, note = "no_template", "no approved template for this indicator type"
        return finish()
    # LLM planner may only choose among approved templates; anything else is dropped.
    plan = svc.gw.complete_json(
        tid,
        f"hunt-{hid}",
        "small",
        prompts.HUNT_PLAN,
        {"indicator": ind, "templates": list(approved)},
        Plan,
    )
    chosen = [t for t in plan.template_ids if t in approved] or list(approved)
    ro, field = ReadOnlySiem(svc.siem), FIELDS[ind["type"]]
    for t in chosen:
        q = approved[t].replace("{value}", ind["value"])
        queries.append(q)
        # validate: the SIEM may return fuzzy matches; keep exact field matches only
        hits += [h for h in ro.search(q) if str(h.get(field, "")).lower() == ind["value"].lower()]
    if not hits:
        note = "no matching events"
        return finish()
    status = "hit"
    by_host: dict[str, list[dict[str, Any]]] = {}
    for h in hits:
        by_host.setdefault(h.get("host", "unknown"), []).append(h)
    with tenant_session(tid, svc.engine) as s:
        for host, evs in by_host.items():
            cid = cases.create_from_alert(
                s,
                tid,
                "hunt",
                {
                    "title": f"Hunt hit: {ind['type']} {ind['value']} on {host}",
                    "severity": 3 if int(ind.get("confidence", 0)) >= 85 else 2,
                    "signal_quality": min(int(ind.get("confidence", 50)) / 100, 1.0),
                    "tool": "siem",
                    "host": host,
                    "source": "hunt",
                    "events": len(evs),
                },
            )
            case_ids.append(str(cid))
    return finish()


def on_intel(
    svc: HuntServices, tid: UUID, feed: Any, cursor: str | None
) -> tuple[list[dict[str, Any]], str]:
    items, new_cursor = feed.indicators_since(cursor)
    return [run_hunt(svc, tid, i, "intel") for i in items], new_cursor


def scheduled(
    svc: HuntServices, tid: UUID, indicators: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    return [run_hunt(svc, tid, i, "schedule") for i in indicators]
