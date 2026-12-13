"""Stage-1 triage: cheap deterministic rules. No model call, no cost."""

import re
from typing import Any

MALICIOUS = {
    r"mimikatz": 0.9,
    r"sekurlsa": 0.9,
    r"vssadmin\s+delete\s+shadows": 0.9,
    r"comsvcs.*minidump": 0.9,
    r"recoveryenabled\s+no": 0.8,
    r"certutil.*-urlcache": 0.6,
    r"net\s+user\s+\S+(\s+\S+)?\s+/add": 0.6,
    r"\.locked\b": 0.6,
    r"downloadstring": 0.5,
    r"frombase64string": 0.5,
    r"-enc(odedcommand)?\s": 0.5,
    r"lsass": 0.5,
    r"psexec": 0.4,
    r"nltest\s+/dclist": 0.3,
    r"whoami\s+/(all|priv)": 0.3,
    r"invoke-expression": 0.3,
}
BENIGN = {
    r"veeam": 0.5,
    r"windows update": 0.5,
    r"sccm": 0.4,
    r"backup-agent": 0.5,
    r"patch-window": 0.4,
}


def score(alert: dict[str, Any]) -> tuple[float, list[str], list[str]]:
    """Returns (malicious score 0-1, ids of events that matched, benign markers found)."""
    total, ids, benign = 0.0, [], []
    for ev in alert.get("events", []):
        t = ev["text"].lower()
        hit = False
        for rx, w in MALICIOUS.items():
            if re.search(rx, t):
                total += w
                hit = True
        if hit:
            ids.append(ev["id"])
        benign += [b for b in BENIGN if re.search(b, t)]
    return min(total, 1.0), ids, sorted(set(benign))
