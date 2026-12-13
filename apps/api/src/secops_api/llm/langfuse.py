"""Send each LLM call to Langfuse via its public ingestion API. Pass as LLMGateway(on_trace=...)."""

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import httpx


class LangfuseTrace:
    # shortcut: synchronous POST per call and errors are swallowed so tracing never breaks triage;
    # batch + background-flush when call volume matters.
    def __init__(self, host: str, public_key: str, secret_key: str) -> None:
        self.c = httpx.Client(base_url=host, auth=(public_key, secret_key), timeout=5)

    def __call__(self, ev: dict[str, Any]) -> None:
        now = datetime.now(UTC).isoformat()
        body = {
            "id": str(uuid4()),
            "traceId": str(uuid4()),
            "name": "llm.complete",
            "model": ev["model"],
            "startTime": now,
            "endTime": now,
            "output": ev["response"],
            "metadata": {"tenant_id": str(ev["tenant_id"]), "case": ev["case"]},
            "costDetails": {"total": ev["cost_usd"]},
        }
        batch = [{"id": str(uuid4()), "type": "generation-create", "timestamp": now, "body": body}]
        try:
            self.c.post("/api/public/ingestion", json={"batch": batch}).raise_for_status()
        except httpx.HTTPError:
            pass
