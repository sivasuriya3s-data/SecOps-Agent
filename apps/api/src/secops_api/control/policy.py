"""Policy decisions come from OPA (Rego in /policy). Default is deny if OPA is unreachable."""

from typing import Any, Protocol

import httpx


class PolicyEngine(Protocol):
    def decide(self, policy_input: dict[str, Any]) -> dict[str, Any]: ...


class OpaHttp:
    def __init__(self, url: str) -> None:
        self.url = url.rstrip("/")
        self.c = httpx.Client(timeout=3)  # one pooled client: no new connection per decision

    def decide(self, policy_input: dict[str, Any]) -> dict[str, Any]:
        try:
            r = self.c.post(
                f"{self.url}/v1/data/secops/containment/decision", json={"input": policy_input}
            )
            r.raise_for_status()
            return dict(r.json()["result"])
        except (httpx.HTTPError, KeyError):
            return {"result": "deny", "reasons": ["policy_engine_unavailable"]}
