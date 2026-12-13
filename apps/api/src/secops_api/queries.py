"""Natural language -> SIEM query. The query is always returned for human review; running it is a
separate call that requires `reviewed=true`. Read-only: only `search` is ever issued."""

import re

TEMPLATES = [
    (
        r"failed (log ?ins?|logons?|authentications?) (for|by) (?P<u>[\w.\-@]+)",
        'event.class:authentication AND outcome:failure AND user:"{u}"',
        "Failed authentications for a user",
    ),
    (
        r"(activity|events|logs) (on|from) (host )?(?P<h>[\w.\-]+)",
        'host:"{h}"',
        "All events from a host",
    ),
    (
        r"(powershell|encoded command)",
        "process:powershell AND cmd_line:*-enc*",
        "PowerShell with encoded commands",
    ),
    (
        r"(connections?|traffic) to (?P<ip>\d{1,3}(\.\d{1,3}){3})",
        'dst_ip:"{ip}"',
        "Network connections to an IP",
    ),
]


def translate(nl: str) -> dict[str, object]:
    for rx, q, why in TEMPLATES:
        if m := re.search(rx, nl, re.I):
            g = {k: re.sub(r"[^\w.\-@]", "", v) for k, v in m.groupdict().items()}  # no injection
            return {"query": q.format(**g), "explanation": why, "requires_review": True}
    return {
        "query": None,
        "explanation": "No template matched; refine the request.",
        "requires_review": True,
    }
