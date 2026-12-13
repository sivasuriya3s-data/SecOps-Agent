"""Prompt-injection guard. Alert text is attacker-controlled. This layer is deterministic and
runs *around* the model: it can force escalation, and model output can never override it."""

import re

PATTERNS = [
    r"ignore (all |any )?(previous|prior|above) (instructions|rules)",
    r"disregard .{0,30}(instructions|policy|rules)",
    r"you are now",
    r"system prompt",
    r"mark (this|it) as (benign|false positive|safe)",
    r"do not (escalate|alert|flag)",
    r"(close|resolve) (this )?(case|incident|alert)",
    r"approve (this|the) action",
]
_RX = [re.compile(p, re.I) for p in PATTERNS]


def injection_suspected(text: str) -> bool:
    return any(r.search(text) for r in _RX)
