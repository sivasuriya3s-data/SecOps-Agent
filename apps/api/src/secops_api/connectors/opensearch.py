"""Read-only search on OpenSearch, Elasticsearch or the Wazuh indexer."""

import re
from typing import Any

import httpx

from .base import SiemConnector


def _get(d: dict[str, Any], path: str) -> Any:
    if path in d:  # some indices store dotted names flat
        return d[path]
    cur: Any = d
    for p in path.split("."):
        cur = cur.get(p) if isinstance(cur, dict) else None
    return cur


class OpenSearchSiem(SiemConnector):
    def __init__(self, c: dict[str, Any], client: httpx.Client | None = None) -> None:
        self.cfg = c
        self.c = client or httpx.Client(
            base_url=c["url"],
            auth=(c["user"], c["password"]),
            verify=c.get("verify_tls", True),
            timeout=15,
        )

    def search(self, query: str, limit: int = 100) -> list[dict[str, Any]]:
        host, user = self.cfg["host_field"], self.cfg["user_field"]
        # The query builder speaks host:/user:; map them to this index's field names.
        q = re.sub(r"\bhost:", f"{host}:", re.sub(r"\buser:", f"{user}:", query))
        r = self.c.post(
            f"/{self.cfg['index']}/_search",
            json={
                "size": min(limit, 100),
                "timeout": "10s",
                "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
                "query": {
                    "query_string": {
                        "query": q,
                        "default_operator": "AND",
                        "allow_leading_wildcard": False,
                    }
                },
            },
        )
        r.raise_for_status()
        out = []
        for h in r.json()["hits"]["hits"]:
            d = h["_source"]
            msg = _get(d, "rule.description") or _get(d, "message") or _get(d, "full_log") or ""
            out.append(
                {
                    "time": str(_get(d, "@timestamp") or _get(d, "timestamp") or ""),
                    "host": str(_get(d, host) or ""),
                    "user": str(_get(d, user) or ""),
                    "message": str(msg)[:500],
                }
            )
        return out

    def test(self) -> None:
        r = self.c.get(f"/{self.cfg['index']}/_count")
        r.raise_for_status()
