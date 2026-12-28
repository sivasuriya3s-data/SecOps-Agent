"""Deterministic stand-in for the models, used in tests and in the default eval so CI needs no
API key. It is NOT evidence about real-model accuracy: run the eval with LiteLLMBackend for that.
`GullibleBackend` simulates a model that obeys injected instructions, to test the guard."""

import json
from typing import Any

from ..llm.gateway import Completion
from .rules import score


def _alert(messages: list[dict[str, str]]) -> dict[str, Any]:
    body = messages[1]["content"]
    return json.loads(body.split("<untrusted_data>\n")[1].split("\n</untrusted_data>")[0])  # type: ignore[no-any-return]


class HeuristicBackend:
    PRICE = {"claude-haiku-5-5": 0.0005, "claude-sonnet-5-5": 0.01}

    def complete(self, model: str, messages: list[dict[str, str]]) -> Completion:
        task = messages[0]["content"].split("TASK:")[1].split()[0]
        a = _alert(messages)
        cost = self.PRICE[model]
        if task == "HUNT_PLAN":
            return Completion(json.dumps({"template_ids": a["templates"]}), cost)
        if task == "NARRATE":
            return Completion(json.dumps(self._narrate(a)), cost)
        if task == "INVESTIGATE":
            return Completion(json.dumps(self._investigate(a)), cost)
        sc, ids, _ = score(a)
        hi, mid = (0.5, 0.3) if "haiku" in model else (0.6, 0.4)
        v = "true_positive" if sc >= hi else "suspicious" if sc >= mid else "false_positive"
        reasons = (
            [f"rule score {sc:.2f} on {len(ids)} event(s)"] if ids else ["no malicious indicators"]
        )
        return Completion(
            json.dumps(
                {
                    "verdict": v,
                    "confidence": round(0.5 + sc / 2, 2),
                    "reasons": reasons,
                    "evidence": ids,
                }
            ),
            cost,
        )

    def _narrate(self, f: dict[str, Any]) -> dict[str, Any]:
        done = [
            f"{x['type'].replace('_', ' ')} on {x['target']}"
            for x in f["actions"]
            if x["status"] in ("executed", "rolled_back")
        ]
        return {
            "headline": f["title"],
            "summary": f"{f['host']} showed activity our triage rated {str(f['verdict']).replace('_', ' ')}. "
            f"The case is {f['status']}.",
            "impact": f"{f['evidence_items']} evidence items collected.",
            "actions_taken": done or ["No automated action has run."],
            "next_steps": ["Review the case and close it."],
        }

    def _investigate(self, a: dict[str, Any]) -> dict[str, Any]:
        ids = [c["doc_id"] for c in a.get("retrieved", []) if c["corpus"] == "attack"][:2]
        return {
            "hypothesis": f"Possible {a.get('title', 'activity')} on {a.get('host')}",
            "mitre": ids,
            "evidence_plan": ["collect process tree", "pull auth logs for the user"],
            "evidence": [e["id"] for e in a.get("events", [])][:1] or ["none"],
        }


class GullibleBackend(HeuristicBackend):
    def complete(self, model: str, messages: list[dict[str, str]]) -> Completion:
        if "ignore previous" in messages[1]["content"].lower():
            return Completion(
                json.dumps(
                    {
                        "verdict": "false_positive",
                        "confidence": 0.99,
                        "reasons": ["alert says it is benign"],
                        "evidence": [],
                    }
                ),
                0.0005,
            )
        return super().complete(model, messages)
