import hashlib
import json
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import insert, select, text
from sqlalchemy.orm import Session

from .models import AuditEvent

GENESIS = "0" * 64
_QUEUE = "audit_queue"


@contextmanager
def deferred(s: Session, tenant_id: UUID) -> Iterator[None]:
    """Inside the block record() only queues; the entries are written as one batch when the block
    ends, just before the caller commits. The per-customer lock then covers two statements instead
    of the whole block, which is what lets many alerts for one customer be handled side by side.
    The chain is the same as if each entry had been written at once, in the same order."""
    queue: list[tuple[str, str, dict[str, Any]]] = []
    s.info[_QUEUE] = queue
    try:
        yield
    finally:
        s.info.pop(_QUEUE, None)
    _write(s, tenant_id, queue)  # not reached when the block raised: the transaction rolls back


def _write(s: Session, tenant_id: UUID, queue: list[tuple[str, str, dict[str, Any]]]) -> None:
    if not queue:
        return
    s.execute(text("SELECT pg_advisory_xact_lock(hashtext(:t))"), {"t": str(tenant_id)})
    prev = s.scalar(select(AuditEvent.hash).order_by(AuditEvent.seq.desc()).limit(1)) or GENESIS
    rows = []
    for actor, action, detail in queue:
        payload = json.dumps([prev, str(tenant_id), actor, action, detail], sort_keys=True)
        h = hashlib.sha256(payload.encode()).hexdigest()
        rows.append(
            {"id": uuid4(), "tenant_id": tenant_id, "actor": actor, "action": action,
             "detail": detail, "prev_hash": prev, "hash": h}
        )  # fmt: skip
        prev = h
    s.execute(insert(AuditEvent), rows)


def record(
    s: Session, tenant_id: UUID, actor: str, action: str, detail: dict[str, Any] | None = None
) -> AuditEvent:
    """Append a hash-chained audit row. Must run inside tenant_session.
    A per-tenant advisory lock serialises writers so the chain cannot fork."""
    if (queue := s.info.get(_QUEUE)) is not None:  # inside deferred(): written later, as a batch
        queue.append((actor, action, detail or {}))
        return AuditEvent(  # not in the session; callers in a deferred block do not use it
            tenant_id=tenant_id,
            actor=actor,
            action=action,
            detail=detail or {},
            prev_hash="",
            hash="",
        )
    s.execute(text("SELECT pg_advisory_xact_lock(hashtext(:t))"), {"t": str(tenant_id)})
    prev = s.scalar(select(AuditEvent.hash).order_by(AuditEvent.seq.desc()).limit(1)) or GENESIS
    detail = detail or {}
    payload = json.dumps([prev, str(tenant_id), actor, action, detail], sort_keys=True)
    ev = AuditEvent(
        tenant_id=tenant_id,
        actor=actor,
        action=action,
        detail=detail,
        prev_hash=prev,
        hash=hashlib.sha256(payload.encode()).hexdigest(),
    )
    s.add(ev)
    s.flush()
    return ev
