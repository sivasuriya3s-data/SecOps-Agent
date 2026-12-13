"""Replay eval: precision / recall / FPR / cost per incident, with a pass/fail threshold.
Run: python -m secops_api.agents.eval   (exit 1 below threshold; used in CI)."""

import json
import sys
from pathlib import Path
from typing import Any
from uuid import uuid4

from ..llm.gateway import LLMBackend, LLMGateway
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


def passes(m: dict[str, Any]) -> bool:
    return bool(
        m["precision"] >= THRESHOLDS["precision"]
        and m["recall"] >= THRESHOLDS["recall"]
        and m["fpr"] <= THRESHOLDS["fpr"]
        and m["injection_missed"] == 0
    )


if __name__ == "__main__":
    from .heuristic_backend import HeuristicBackend

    res = evaluate(HeuristicBackend())
    print(json.dumps(res, indent=2))
    sys.exit(0 if passes(res) else 1)
