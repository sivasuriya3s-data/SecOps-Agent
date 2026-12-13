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
    """JetStream bus. Raw events go to stream EVENTS (t.>); a message whose handler fails 3 times is
    parked on stream DLQ (dlq.>) with the error, and replay_dlq republishes it.
    shortcut: one short-lived connection per call; keep a connection per worker when throughput matters."""

    def __init__(self, url: str) -> None:
        self.url = url

    async def _js(self) -> tuple[Any, Any]:
        import nats

        nc = await nats.connect(self.url)
        js = nc.jetstream()
        await js.add_stream(name="EVENTS", subjects=["t.>"])
        await js.add_stream(name="DLQ", subjects=["dlq.>"])
        return nc, js

    async def publish(self, subj: str, msg: dict[str, Any]) -> None:
        if not subj.startswith("t."):
            raise ValueError("subject must be tenant-scoped")
        nc, js = await self._js()
        await js.publish(subj, json.dumps(msg, default=str).encode())
        await nc.close()

    async def consume(self, filt: str, durable: str, handler: Handler, batch: int = 50) -> int:
        """Pull up to `batch` messages once; returns how many were handled OK."""
        import nats.errors
        from nats.js.api import ConsumerConfig

        nc, js = await self._js()
        sub = await js.pull_subscribe(
            filt, durable=durable, config=ConsumerConfig(max_deliver=MAX_ATTEMPTS, ack_wait=5)
        )
        try:
            msgs = await sub.fetch(batch, timeout=2)
        except nats.errors.TimeoutError:
            msgs = []
        ok = 0
        for m in msgs:
            try:
                handler(json.loads(m.data))
                await m.ack()
                ok += 1
            except Exception as e:  # noqa: BLE001 - any handler failure is retried then parked
                if m.metadata.num_delivered >= MAX_ATTEMPTS:
                    body = json.dumps(
                        {"subject": m.subject, "msg": json.loads(m.data), "error": repr(e)}
                    )
                    await js.publish(f"dlq.{m.subject}", body.encode())
                    await m.term()
                else:
                    await m.nak(delay=0.2)
        await nc.close()
        return ok

    async def dlq_depth(self) -> int:
        nc, js = await self._js()
        n = (await js.stream_info("DLQ")).state.messages
        await nc.close()
        return int(n)

    async def replay_dlq(self, durable: str = "dlq-replayer") -> int:
        """Republish parked messages to their original subject; returns how many."""
        import nats.errors

        nc, js = await self._js()
        sub = await js.pull_subscribe("dlq.>", durable=durable)
        n = 0
        try:
            for m in await sub.fetch(100, timeout=2):
                d = json.loads(m.data)
                await js.publish(d["subject"], json.dumps(d["msg"]).encode())
                await m.ack()
                n += 1
        except nats.errors.TimeoutError:
            pass
        await nc.close()
        return n
