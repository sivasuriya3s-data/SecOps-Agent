"""Declarative parsers. An LLM may *propose* a mapping, never code; a human approves it,
and only approved mappings are used. Format drift is detected by field fingerprint."""

import hashlib
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel

from .ocsf import CLASSES, OcsfEvent, epoch


def fingerprint(raw: dict[str, Any]) -> str:
    return hashlib.sha256(",".join(sorted(raw)).encode()).hexdigest()[:16]


class ParserSpec(BaseModel):
    source: str
    class_name: str
    fingerprint: str
    fields: dict[str, str]  # OCSF field -> raw field name
    status: Literal["proposed", "approved", "rejected"] = "proposed"
    proposed_by: str = "human"
    approved_by: str | None = None


class FormatDrift(Exception):
    def __init__(self, source: str, fp: str) -> None:
        super().__init__(f"no approved parser for {source} fingerprint {fp}")
        self.source, self.fp = source, fp


def apply(spec: ParserSpec, tenant_id: UUID, raw: dict[str, Any]) -> OcsfEvent:
    g = {k: raw.get(v) for k, v in spec.fields.items()}
    return OcsfEvent(
        tenant_id=tenant_id,
        class_uid=CLASSES[spec.class_name],
        class_name=spec.class_name,
        time=epoch(g.pop("time")),
        source=spec.source,
        raw=raw,
        **g,
    )


class ParserRegistry:
    def __init__(self) -> None:
        self._specs: dict[tuple[str, str], ParserSpec] = {}

    def add(self, spec: ParserSpec) -> None:
        self._specs[(spec.source, spec.fingerprint)] = spec

    def approve(self, source: str, fp: str, approver: str) -> None:
        s = self._specs[(source, fp)]
        if s.proposed_by == approver:
            raise PermissionError("proposer cannot approve their own parser")
        s.status, s.approved_by = "approved", approver

    def pending(self) -> list[ParserSpec]:
        return [s for s in self._specs.values() if s.status == "proposed"]

    def parse(self, tenant_id: UUID, source: str, raw: dict[str, Any]) -> OcsfEvent:
        fp = fingerprint(raw)
        spec = self._specs.get((source, fp))
        if not spec or spec.status != "approved":
            raise FormatDrift(source, fp)
        return apply(spec, tenant_id, raw)


# Synonyms the fake generator knows; a real LLM generator implements the same interface.
_SYN = {
    "time": ["time", "ts", "timestamp", "@timestamp", "event_time"],
    "host": ["host", "hostname", "computer", "device"],
    "user": ["user", "username", "account", "user_name"],
    "src_ip": ["src_ip", "source_ip", "src", "client_ip"],
    "dst_ip": ["dst_ip", "dest_ip", "dst", "destination_ip"],
    "process_name": ["process", "process_name", "image"],
    "cmd_line": ["cmd", "cmdline", "command_line"],
    "file_sha256": ["sha256", "hash", "file_hash"],
    "message": ["msg", "message", "description"],
}


class ParserGenerator:
    """Proposes a spec from a sample, then self-tests it. Heuristic stand-in for the LLM."""

    def propose(self, source: str, class_name: str, sample: dict[str, Any]) -> ParserSpec:
        fields = {o: n for o, names in _SYN.items() for n in names if n in sample}
        if "time" not in fields:
            raise ValueError("cannot find a time field")
        spec = ParserSpec(
            source=source,
            class_name=class_name,
            fingerprint=fingerprint(sample),
            fields=fields,
            proposed_by="llm-parser-gen",
        )
        apply(spec, UUID(int=0), sample)  # self-test: must produce a valid OCSF event
        return spec
