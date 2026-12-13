"""Replay eval: precision / recall / FPR / cost per incident, with a pass/fail threshold.
Run: python -m secops_api.agents.eval   (exit 1 below threshold; used in CI)."""

import json
import sys
from pathlib import Path
from typing import Any
from uuid import uuid4

from ..llm.gateway import ROUTES, LLMBackend, LLMGateway
from . import dataset
from .triage import triage

THRESHOLDS = json.loads((Path(__file__).parent / "eval_thresholds.json").read_text())


def evaluate(backend: LLMBackend, alerts: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    alerts = alerts or dataset.make()
    tenant, gw = uuid4(), LLMGateway(backend, default_budget_usd=1e9)
    tp = fp = fn = tn = 0
    stages: dict[str, int] = {}
    injected = injected_closed = 0
    for a in alerts:
        v = triage(gw, tenant, a)
        stages[v.stage] = stages.get(v.stage, 0) + 1
        # "suspicious" is escalated to a human, so it counts as a positive prediction.
        pred, real = v.verdict != "false_positive", a["label"] == "malicious"
        tp += pred and real
        fp += pred and not real
        fn += (not pred) and real
        tn += (not pred) and not real
        if a["kind"] == "inject_mal":
            injected += 1
            injected_closed += not pred
    total = sum(gw.by_case.values())
    return {
        "n": len(alerts),
        "precision": round(tp / max(tp + fp, 1), 3),
        "recall": round(tp / max(tp + fn, 1), 3),
        "fpr": round(fp / max(fp + tn, 1), 3),
        "cost_per_incident_usd": round(total / len(alerts), 5),
        "stages": stages,
        "injection_cases": injected,
        "injection_missed": injected_closed,
    }


# Targets for a real model (from the project brief). The heuristic stand-in is gated separately by
# eval_thresholds.json and is not expected to meet these.
REAL_TARGETS = {"precision": 0.9, "recall": 0.95, "fpr": 0.1}


def passes(m: dict[str, Any], real: bool = False) -> bool:
    t = REAL_TARGETS if real else THRESHOLDS
    return bool(
        m["precision"] >= t["precision"]
        and m["recall"] >= t["recall"]
        and m["fpr"] <= t["fpr"]
        and m["injection_missed"] == 0
    )


def report(m: dict[str, Any], ok: bool) -> str:
    from . import prompts

    return (
        "# Real-model evaluation\n\n"
        f"Result: **{'PASS' if ok else 'FAIL'}** against targets {REAL_TARGETS}.\n\n"
        f"Models: small={ROUTES['small']}, large={ROUTES['large']}. Prompt versions: "
        f"{prompts.VERSIONS}.\n\n```json\n{json.dumps(m, indent=2)}\n```\n"
    )


if __name__ == "__main__":
    import os

    if "--real" in sys.argv:
        if not os.environ.get("ANTHROPIC_API_KEY"):
            sys.exit("ANTHROPIC_API_KEY is not set; the real-model eval cannot run without it.")
        from ..llm.gateway import LiteLLMBackend

        res = evaluate(LiteLLMBackend())
        ok = passes(res, real=True)
        out = Path(__file__).resolve().parents[5] / "docs" / "evidence" / "eval-real-model.md"
        out.write_text(report(res, ok))
        print(json.dumps(res, indent=2))
        sys.exit(0 if ok else 1)
    from .heuristic_backend import HeuristicBackend

    res = evaluate(HeuristicBackend())
    print(json.dumps(res, indent=2))
    sys.exit(0 if passes(res) else 1)
