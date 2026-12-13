import hashlib
import json
from typing import Any
from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from .models import AuditEvent

GENESIS = "0" * 64


def record(
    s: Session, tenant_id: UUID, actor: str, action: str, detail: dict[str, Any] | None = None
) -> AuditEvent:
    """Append a hash-chained audit row. Must run inside tenant_session.
    A per-tenant advisory lock serialises writers so the chain cannot fork."""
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
