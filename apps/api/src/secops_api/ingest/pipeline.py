from typing import Any
from uuid import UUID

from sqlalchemy import text

from ..db import tenant_session
from .bus import InMemoryBus, subject
from .parsers import FormatDrift, ParserGenerator, ParserRegistry


class Pipeline:
    """raw log -> parser -> OCSF -> events table. Unparseable/changed formats go to the DLQ
    and a parser is proposed (never auto-approved)."""

    def __init__(
        self, registry: ParserRegistry, bus: InMemoryBus, gen: ParserGenerator, engine: Any = None
    ) -> None:
        self.registry, self.bus, self.gen, self.engine = registry, bus, gen, engine
        self._cls: dict[tuple[UUID, str], str] = {}

    def ingest(self, tenant_id: UUID, source: str, raw: dict[str, Any], class_name: str) -> bool:
        subj = subject(tenant_id, "raw", source)
        self._cls[(tenant_id, source)] = class_name
        try:
            ev = self.registry.parse(tenant_id, source, raw)
        except FormatDrift as d:
            self.bus.dlq.append((subj, raw, repr(d)))
            self.registry.add(self.gen.propose(source, class_name, raw))
            return False
        with tenant_session(tenant_id, self.engine) as s:
            s.execute(
                text(
                    "INSERT INTO events (tenant_id, class_name, time, host, usr, severity_id,"
                    " body) VALUES (:t,:c,:ts,:h,:u,:sev,CAST(:b AS jsonb))"
                ),
                {
                    "t": tenant_id,
                    "c": ev.class_name,
                    "ts": ev.time,
                    "h": ev.host,
                    "u": ev.user,
                    "sev": ev.severity_id,
                    "b": ev.model_dump_json(),
                },
            )
        self.bus.publish(subject(tenant_id, "ocsf", ev.class_name), {"host": ev.host})
        return True

    def replay_dlq(self) -> int:
        """After a parser is approved, reprocess parked events."""
        items, self.bus.dlq = self.bus.dlq, []
        ok = 0
        for subj, raw, _ in items:
            parts = subj.split(".")
            tenant, source = UUID(parts[1]), parts[3]
            ok += self.ingest(tenant, source, raw, self._cls[(tenant, source)])
        return ok
