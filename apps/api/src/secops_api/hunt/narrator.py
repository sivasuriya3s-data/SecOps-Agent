"""Narrator: executive-ready incident stories. Every host/id in the text must exist in the facts,
and house-style slop is rejected; on failure we fall back to a plain template, never to a
made-up story."""

import re
from typing import Any
from uuid import UUID

from pydantic import BaseModel

from ..agents import prompts
from ..llm.gateway import LLMGateway

SLOP = [
    "delve",
    "it's important to note",
    "it is important to note",
    "it is worth noting",
    "in conclusion",
    "in today's",
    "landscape",
    "leverage",
    "robust",
    "seamless",
    "testament",
    "tapestry",
    "navigate the complexities",
    "game-changer",
    "—",
]
HOST_RX = re.compile(r"\b[a-z][a-z0-9]*-\d+\b")


class Story(BaseModel):
    headline: str
    summary: str
    impact: str
    actions_taken: list[str]
    next_steps: list[str]

    def text(self) -> str:
        return " ".join(
            [self.headline, self.summary, self.impact, *self.actions_taken, *self.next_steps]
        )


def problems(story: Story, facts: dict[str, Any]) -> list[str]:
    t, out = story.text(), []
    known = {facts["host"], *(a["target"] for a in facts["actions"])}
    out += [
        f"unknown host {h}"
        for h in set(HOST_RX.findall(t.lower()))
        if h not in {k.lower() for k in known}
    ]
    out += [f"slop: {w}" for w in SLOP if w in t.lower()]
    return out


def template(facts: dict[str, Any]) -> Story:
    done = [
        f"{a['type'].replace('_', ' ')} on {a['target']}"
        for a in facts["actions"]
        if a["status"] in ("executed", "rolled_back")
    ]
    waiting = [
        f"{a['type'].replace('_', ' ')} on {a['target']}"
        for a in facts["actions"]
        if a["status"] == "pending_approval"
    ]
    return Story(
        headline=f"{facts['title']}",
        summary=f"Severity {facts['severity']} incident on {facts['host']}, now {facts['status']}. "
        f"Triage verdict: {facts['verdict']}.",
        impact=f"{facts['evidence_items']} evidence items were collected and hash-verified."
        if facts["evidence_items"]
        else "No evidence has been collected yet.",
        actions_taken=done or ["No automated action has run."],
        next_steps=[f"Approver decision needed: {w}" for w in waiting] or ["Close after review."],
    )


def narrate(gw: LLMGateway, tenant: UUID, facts: dict[str, Any]) -> tuple[Story, str]:
    """Returns (story, source) where source is 'model' or 'template'."""
    try:
        s = gw.complete_json(tenant, facts["case_id"], "small", prompts.NARRATE, facts, Story)
    except Exception:  # noqa: BLE001 - any model failure falls back to the plain template
        return template(facts), "template"
    if problems(s, facts):
        return template(facts), "template"
    return s, "model"
