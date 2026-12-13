"""Event bus with retry, dead-letter queue and replay. InMemoryBus for tests; NatsBus for real."""

import json
from collections import defaultdict
from collections.abc import Callable
from typing import Any
from uuid import UUID

Handler = Callable[[dict[str, Any]], None]
MAX_ATTEMPTS = 3


def subject(tenant_id: UUID, domain: str, event: str) -> str:
    return f"t.{tenant_id}.{domain}.{event}"


class InMemoryBus:
    def __init__(self) -> None:
        self.handlers: dict[str, list[Handler]] = defaultdict(list)
        self.dlq: list[tuple[str, dict[str, Any], str]] = []
        self.log: list[tuple[str, dict[str, Any]]] = []

    def subscribe(self, subj: str, h: Handler) -> None:
        self.handlers[subj].append(h)

    def publish(self, subj: str, msg: dict[str, Any]) -> None:
        if not subj.startswith("t."):
            raise ValueError("subject must be tenant-scoped")
        self.log.append((subj, msg))
        for h in self.handlers[subj]:
            for attempt in range(MAX_ATTEMPTS):
                try:
                    h(msg)
                    break
                except Exception as e:  # noqa: BLE001 - any handler failure goes to DLQ
                    if attempt == MAX_ATTEMPTS - 1:
                        self.dlq.append((subj, msg, repr(e)))

    def replay_dlq(self) -> int:
        items, self.dlq = self.dlq, []
        for subj, msg, _ in items:
            self.publish(subj, msg)
        return len(items)


class NatsBus:
    """JetStream adapter. shortcut: publish only; consumer workers come in Phase 8."""

    def __init__(self, url: str) -> None:
        self.url = url

    async def publish(self, subj: str, msg: dict[str, Any]) -> None:
        import nats

        nc = await nats.connect(self.url)
        js = nc.jetstream()
        await js.add_stream(name="EVENTS", subjects=["t.>"])
        await js.publish(subj, json.dumps(msg, default=str).encode())
        await nc.close()
