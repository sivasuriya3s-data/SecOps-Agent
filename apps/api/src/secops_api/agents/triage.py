"""Tiered triage as a LangGraph: guard -> rules -> small model -> (large only if likely real)."""

import threading
import weakref
from typing import Any, TypedDict
from uuid import UUID

from langgraph.graph import END, StateGraph

from ..llm.gateway import LLMGateway
from . import prompts
from .guard import injection_suspected
from .rules import score
from .schemas import Verdict

CONFIRM_THRESHOLD = 0.6


class S(TypedDict, total=False):
    alert: dict[str, Any]
    tenant: UUID
    flagged: bool
    rule_ids: list[str]
    rule_score: float
    benign: list[str]
    verdict: Verdict


def build(gw: LLMGateway) -> Any:
    def guard(st: S) -> S:
        a = st["alert"]
        # every attacker-controllable string, not just events: title, user and host come from logs too
        text = " ".join(
            [e["text"] for e in a.get("events", [])]
            + [str(a.get(k, "")) for k in ("title", "user", "host")]
        )
        return {"flagged": injection_suspected(text)}

    def rules(st: S) -> S:
        sc, ids, benign = score(st["alert"])
        out: S = {"rule_score": sc, "rule_ids": ids, "benign": benign}
        if sc == 0 and benign and not st["flagged"]:
            out["verdict"] = Verdict(
                verdict="false_positive",
                confidence=0.9,
                stage="rules",
                reasons=[f"allowlisted tooling only: {', '.join(benign)}"],
                evidence=[e["id"] for e in st["alert"]["events"][:1]],
            )
        return out

    def small(st: S) -> S:
        a = st["alert"]
        v = gw.complete_json(st["tenant"], a["id"], "small", prompts.TRIAGE, a, Verdict)
        v.stage = "small"
        return {"verdict": v}

    def large(st: S) -> S:
        a = st["alert"]
        v = gw.complete_json(st["tenant"], a["id"], "large", prompts.TRIAGE_CONFIRM, a, Verdict)
        v.stage = "large"
        prev = st["verdict"]
        if v.verdict == "false_positive":
            # Safe by default: a model alone cannot close a case another stage found suspicious.
            v.verdict = "suspicious"
            v.reasons.append(
                f"reviewer downgraded {prev.verdict} but only rules or a human may close"
            )
        return {"verdict": v}

    def finalize(st: S) -> S:
        v, a = st["verdict"], st["alert"]
        known = {e["id"] for e in a.get("events", [])}
        v.evidence = [e for e in v.evidence if e in known]  # drop hallucinated evidence ids
        if st["flagged"] and v.verdict == "false_positive":
            # Model output can never override the guard: no auto-close on suspected injection.
            v.verdict, v.confidence = "suspicious", min(v.confidence, 0.5)
            v.reasons.append("possible prompt injection in alert text; auto-close disabled")
        if not v.evidence:
            v.evidence = st.get("rule_ids") or [a["events"][0]["id"]]
        return {"verdict": v}

    def after_small(st: S) -> str:
        v = st["verdict"]
        return (
            "large"
            if v.verdict != "false_positive" and v.confidence >= CONFIRM_THRESHOLD
            else "finalize"
        )

    g = StateGraph(S)
    for name, fn in [
        ("guard", guard),
        ("rules", rules),
        ("small", small),
        ("large", large),
        ("finalize", finalize),
    ]:
        g.add_node(name, fn)  # type: ignore[call-overload]
    g.set_entry_point("guard")
    g.add_edge("guard", "rules")
    g.add_conditional_edges("rules", lambda s: "finalize" if "verdict" in s else "small")
    g.add_conditional_edges("small", after_small)
    g.add_edge("large", "finalize")
    g.add_edge("finalize", END)
    return g.compile()


_GRAPHS: weakref.WeakKeyDictionary[LLMGateway, Any] = weakref.WeakKeyDictionary()
_LOCK = threading.Lock()


def _graph(gw: LLMGateway) -> Any:
    """Building the graph costs more than running it, so it is built once per gateway."""
    if (g := _GRAPHS.get(gw)) is None:
        with _LOCK:
            g = _GRAPHS.get(gw) or _GRAPHS.setdefault(gw, build(gw))
    return g


def triage(gw: LLMGateway, tenant: UUID, alert: dict[str, Any]) -> Verdict:
    out = _graph(gw).invoke({"alert": alert, "tenant": tenant})
    return out["verdict"]  # type: ignore[no-any-return]
