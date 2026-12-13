"""Enrichment, Correlation, Investigator agents."""

from typing import Any

from sqlalchemy.orm import Session

from ..graph.store import GraphStore
from ..llm.gateway import LLMGateway
from . import prompts, rag
from .runtime import Context
from .schemas import Hypothesis


def enrich(ctx: Context, graph: GraphStore, alert: dict[str, Any]) -> dict[str, Any]:
    """Adds asset criticality and blast radius. Deterministic, no model."""
    t, host = str(ctx.tenant), alert["host"]
    out = {"tier": graph.tier(t, host), "blast": graph.blast_radius(t, host)}
    ctx.memory["enrichment"] = out
    return out


def correlate(cases: list[dict[str, Any]], window_s: int = 3600) -> list[list[str]]:
    """Group cases sharing a host or user within the window (union-find)."""
    parent = {c["id"]: c["id"] for c in cases}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for i, a in enumerate(cases):
        for b in cases[i + 1 :]:
            same = a.get("host") == b.get("host") or (
                a.get("user") and a.get("user") == b.get("user")
            )
            if abs(a["time"] - b["time"]) <= window_s and same:
                parent[find(a["id"])] = find(b["id"])
    groups: dict[str, list[str]] = {}
    for c in cases:
        groups.setdefault(find(c["id"]), []).append(c["id"])
    return [g for g in groups.values() if len(g) > 1]


def investigate(ctx: Context, gw: LLMGateway, s: Session, alert: dict[str, Any]) -> Hypothesis:
    query = alert.get("title", "") + " " + " ".join(e["text"] for e in alert.get("events", []))
    docs = rag.search(s, query, corpus="attack", k=3)
    allowed = {d["doc_id"] for d in docs}
    h = gw.complete_json(
        ctx.tenant, ctx.case, "small", prompts.INVESTIGATE, {**alert, "retrieved": docs}, Hypothesis
    )
    known = {e["id"] for e in alert.get("events", [])}
    if bad := [e for e in h.evidence if e not in known]:
        raise ValueError(f"ungrounded evidence ids {bad}")  # cited something not in the alert
    h.mitre = [m for m in h.mitre if m in allowed]  # no hallucinated techniques
    ctx.memory["hypothesis"] = h
    return h
