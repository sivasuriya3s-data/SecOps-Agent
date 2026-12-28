"""Event bus with retry, dead-letter queue and replay. InMemoryBus for tests; NatsBus for real."""

import asyncio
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
    parked on stream DLQ (dlq.>) with the error, and replay_dlq republishes it. One connection is
    kept per event loop and reconnects by itself."""

    def __init__(self, url: str) -> None:
        self.url = url
        self._conn: tuple[Any, Any, Any] | None = None  # loop, connection, jetstream
        self._subs: dict[str, Any] = {}

    async def _js(self) -> tuple[Any, Any]:
        import nats

        loop = asyncio.get_running_loop()
        if self._conn and self._conn[0] is loop and not self._conn[1].is_closed:
            return self._conn[1], self._conn[2]
        nc = await nats.connect(self.url, connect_timeout=5, max_reconnect_attempts=-1)
        js = nc.jetstream()
        # Bounded, so a stopped worker cannot fill the disk. Ages are in seconds.
        await js.add_stream(name="EVENTS", subjects=["t.>"], max_age=7 * 86400)
        await js.add_stream(name="DLQ", subjects=["dlq.>"], max_age=30 * 86400)
        self._conn, self._subs = (loop, nc, js), {}
        return nc, js

    async def close(self) -> None:
        if self._conn:
            await self._conn[1].close()
            self._conn = None

    async def publish(self, subj: str, msg: dict[str, Any]) -> None:
        await self.publish_many([(subj, msg)])

    async def publish_many(self, items: list[tuple[str, dict[str, Any]]]) -> None:
        """Returns only when the server has stored every message."""
        if any(not subj.startswith("t.") for subj, _ in items):
            raise ValueError("subject must be tenant-scoped")
        _, js = await self._js()
        await asyncio.gather(
            *(js.publish(subj, json.dumps(msg, default=str).encode()) for subj, msg in items)
        )

    async def consume(
        self, filt: str, durable: str, handler: Handler, batch: int = 50, parallel: int = 1
    ) -> int:
        """Pull up to `batch` messages once, `parallel` at a time; returns how many were handled."""
        import nats.errors
        from nats.js.api import ConsumerConfig

        _, js = await self._js()
        if durable not in self._subs:
            self._subs[durable] = await js.pull_subscribe(
                filt,
                durable=durable,
                # Longer than a full batch of slow model calls, or work in progress is redelivered.
                config=ConsumerConfig(max_deliver=MAX_ATTEMPTS, ack_wait=900),
            )
        try:
            msgs = await self._subs[durable].fetch(batch, timeout=2)
        except nats.errors.TimeoutError:
            return 0
        gate = asyncio.Semaphore(parallel)

        async def one(m: Any) -> int:
            async with gate:
                try:
                    await asyncio.to_thread(handler, json.loads(m.data))  # NATS pings stay alive
                    await m.ack()
                    return 1
                except Exception as e:  # noqa: BLE001 - any failure is retried, then parked
                    if m.metadata.num_delivered >= MAX_ATTEMPTS:
                        parked = {"subject": m.subject, "msg": json.loads(m.data), "error": repr(e)}
                        await js.publish(f"dlq.{m.subject}", json.dumps(parked).encode())
                        await m.term()
                    else:
                        await m.nak(delay=0.2)
                    return 0

        return sum(await asyncio.gather(*(one(m) for m in msgs)))

    async def stats(self) -> dict[str, int]:
        """waiting: not processed yet; failed: parked; workers: consumers asking for work now."""
        from nats.js.errors import NotFoundError

        _, js = await self._js()
        waiting = workers = 0
        for _ in range(8):  # an idle worker re-asks every 2 s, so one look can miss it
            try:
                info = await js.consumer_info("EVENTS", "ingest")
            except NotFoundError:
                break
            waiting = (info.num_pending or 0) + (info.num_ack_pending or 0)
            workers = (info.num_waiting or 0) + (info.num_ack_pending or 0)
            if workers:
                break
            await asyncio.sleep(0.3)
        return {"waiting": waiting, "failed": await self.dlq_depth(), "workers": workers}

    async def dlq_depth(self) -> int:
        _, js = await self._js()
        return int((await js.stream_info("DLQ")).state.messages)

    async def _dlq(self, limit: int) -> list[tuple[int, Any, dict[str, Any]]]:
        """(sequence, time, body) of the oldest parked messages, without consuming them."""
        from nats.js.errors import NotFoundError

        _, js = await self._js()
        st = (await js.stream_info("DLQ")).state
        out: list[tuple[int, Any, dict[str, Any]]] = []
        for seq in range(st.first_seq, st.last_seq + 1):
            if len(out) >= limit or not st.messages:
                break
            try:
                m = await js.get_msg("DLQ", seq)
            except NotFoundError:  # deleted earlier
                continue
            out.append((seq, getattr(m, "time", None), json.loads(m.data)))
        return out

    async def dlq_list(self, limit: int = 50) -> list[dict[str, Any]]:
        return [
            {"seq": n, "at": str(t) if t else None, "subject": d["subject"], "error": d["error"]}
            for n, t, d in await self._dlq(limit)
        ]

    async def replay_dlq(self, _durable: str = "") -> int:
        """Send parked messages back to be processed; each leaves the DLQ once it is requeued."""
        _, js = await self._js()
        items = await self._dlq(1000)
        for seq, _, d in items:
            await js.publish(d["subject"], json.dumps(d["msg"]).encode())
            await js.delete_msg("DLQ", seq)
        return len(items)

    async def dlq_discard(self) -> int:
        _, js = await self._js()
        n = await self.dlq_depth()
        await js.purge_stream("DLQ")
        return n
