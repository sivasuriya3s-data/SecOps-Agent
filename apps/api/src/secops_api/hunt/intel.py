"""Threat intel feed (OpenCTI). Indicators are untrusted input: they drive hunts, never actions."""

from typing import Any, Protocol

import httpx


class IntelFeed(Protocol):
    def indicators_since(self, cursor: str | None) -> tuple[list[dict[str, Any]], str]: ...


class FakeOpenCTI:
    def __init__(self, items: list[dict[str, Any]] | None = None) -> None:
        self.items = items or []

    def push(self, item: dict[str, Any]) -> None:
        self.items.append({**item, "seq": len(self.items) + 1})

    def indicators_since(self, cursor: str | None) -> tuple[list[dict[str, Any]], str]:
        after = int(cursor or 0)
        new = [i for i in self.items if i["seq"] > after]
        return new, str(len(self.items))


class OpenCtiClient:
    """GraphQL client for OpenCTI. shortcut: first page only, no pagination or retries."""

    Q = """query($after: DateTime){ indicators(first: 100, filters:{mode: and, filters:
           [{key:"created_at", values:[$after], operator: gt}], filterGroups: []}){
           edges{ node{ id name pattern confidence created_at } } } }"""

    def __init__(self, url: str, token: str, client: httpx.Client | None = None) -> None:
        self.c = client or httpx.Client(
            base_url=url, headers={"Authorization": f"Bearer {token}"}, timeout=15
        )

    def indicators_since(self, cursor: str | None) -> tuple[list[dict[str, Any]], str]:
        r = self.c.post(
            "/graphql",
            json={"query": self.Q, "variables": {"after": cursor or "1970-01-01T00:00:00Z"}},
        )
        r.raise_for_status()
        nodes = [e["node"] for e in r.json()["data"]["indicators"]["edges"]]
        out = [
            {
                "id": n["id"],
                "name": n["name"],
                "pattern": n["pattern"],
                "confidence": n["confidence"],
                "created_at": n["created_at"],
            }
            for n in nodes
        ]
        return out, max((n["created_at"] for n in nodes), default=cursor or "")
