"""Wazuh as the real SIEM/EDR. Alerts come from the manager's alerts.json (a log shipper reads it);
containment goes through the Wazuh API active-response endpoint."""

import json
from collections.abc import Iterator
from datetime import datetime
from typing import Any

import httpx

from .base import EdrConnector

LEVEL_TO_SEVERITY = [(12, 4), (9, 3), (6, 2), (0, 1)]  # Wazuh rule level -> case severity 1-4


def flatten(a: dict[str, Any]) -> dict[str, Any]:
    """One Wazuh alert -> the flat shape the SIEM parser maps to OCSF."""
    ts = datetime.fromisoformat(a["timestamp"].replace("+0000", "+00:00"))
    data = a.get("data") or {}
    return {
        "ts": int(ts.timestamp()),
        "host": a.get("agent", {}).get("name", "unknown"),
        "user": data.get("dstuser") or data.get("srcuser") or "",
        "src_ip": data.get("srcip", ""),
        "msg": a["rule"]["description"],
        "rule_id": a["rule"]["id"],
        "level": a["rule"]["level"],
        "wazuh_id": a["id"],
        "path": (a.get("syscheck") or {}).get("path", ""),
        "mitre": ",".join(
            (a["rule"].get("mitre") or {}).get("id", []) or a["rule"].get("mitre_techniques", [])
        ),
    }


def to_case_alert(flat: dict[str, Any]) -> dict[str, Any]:
    sev = next(s for lvl, s in LEVEL_TO_SEVERITY if flat["level"] >= lvl)
    return {
        "title": flat["msg"],
        "severity": sev,
        "signal_quality": min(1.0, 0.3 + flat["level"] / 15),
        "tool": "edr",
        "host": flat["host"],
        "wazuh_id": flat["wazuh_id"],
        "events": [{"id": flat["wazuh_id"], "text": f"{flat['msg']} {flat['path']}".strip()}],
        "user": flat["user"],
        "title_rule": flat["rule_id"],
    }


def read_alerts(lines: Iterator[str], min_level: int = 5) -> Iterator[dict[str, Any]]:
    for ln in lines:
        try:
            a = json.loads(ln)
            if a["rule"]["level"] >= min_level:
                yield flatten(a)
        except (ValueError, KeyError):
            continue  # a partial or foreign line must not stop the shipper


class WazuhEdr(EdrConnector):
    """Host isolation = custom active-response commands `!secops-isolate` / `!secops-release`
    scripts shipped on the agent (the `!` prefix runs them without a manager-side definition). shortcut: is_isolated reflects what this connector last did, because
    the Wazuh API has no query for agent firewall state."""

    def __init__(
        self,
        url: str,
        user: str,
        password: str,
        client: httpx.Client | None = None,
        verify: bool
        | str = True,  # True, or a CA bundle path; False only for the lab's self-signed cert
    ):
        self.c = client or httpx.Client(base_url=url, verify=verify, timeout=15)
        self.auth = (user, password)
        self._state: dict[str, bool] = {}

    def _hdr(self) -> dict[str, str]:
        r = self.c.post("/security/user/authenticate?raw=true", auth=self.auth)
        r.raise_for_status()
        return {"Authorization": f"Bearer {r.text}"}

    def test(self) -> None:
        self._hdr()

    def _agent_id(self, host: str) -> str | None:
        r = self.c.get("/agents", params={"name": host}, headers=self._hdr())
        r.raise_for_status()
        items = r.json()["data"]["affected_items"]
        return str(items[0]["id"]) if items else None

    def get_host(self, host: str) -> dict[str, Any] | None:
        r = self.c.get("/agents", params={"name": host}, headers=self._hdr())
        r.raise_for_status()
        items = r.json()["data"]["affected_items"]
        return dict(items[0]) if items else None

    def _ar(self, host: str, cmd: str) -> bool:
        aid = self._agent_id(host)
        if aid is None:
            return False
        r = self.c.put(
            "/active-response",
            params={"agents_list": aid},
            json={"command": cmd, "arguments": [], "alert": {}},
            headers=self._hdr(),
        )
        return r.status_code == 200 and r.json().get("data", {}).get("total_affected_items") == 1

    def isolate_host(self, host: str) -> bool:
        ok = self._ar(host, "!secops-isolate")
        self._state[host] = self._state.get(host, False) or ok
        return ok

    def release_host(self, host: str) -> bool:
        ok = self._ar(host, "!secops-release")
        if ok:
            self._state[host] = False
        return ok

    def is_isolated(self, host: str) -> bool:
        return self._state.get(host, False)
