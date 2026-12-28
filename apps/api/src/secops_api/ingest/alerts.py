"""Alert intake: any tool that can send JSON over HTTPS can open a case. One documented shape, plus
Wazuh's native alert JSON. Alerts are queued, so a burst never blocks the sender."""

import re
from datetime import UTC, datetime
from typing import Annotated, Any
from uuid import uuid4

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..auth import Principal, require_role
from ..errors import ApiError
from ..telemetry import tag_tenant

router = APIRouter(prefix="/api/v1/alerts")
Sender = Annotated[Principal, Depends(require_role("ingest", "admin", "analyst"))]
SEVERITY = {"informational": 1, "info": 1, "low": 1, "medium": 2, "high": 3, "critical": 4}
HASH = re.compile(r"^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$", re.I)
DOMAIN = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9-]{0,62})\.)+[a-z]{2,63}$", re.I)
Short = Annotated[str, Field(max_length=253)]


class Iocs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    hashes: list[Short] = Field(default_factory=list, max_length=20)
    domains: list[Short] = Field(default_factory=list, max_length=20)
    users: list[Short] = Field(default_factory=list, max_length=20)

    @field_validator("hashes")
    @classmethod
    def _hash(cls, v: list[str]) -> list[str]:
        if bad := [x for x in v if not HASH.match(x)]:
            raise ValueError(f"not an MD5, SHA-1 or SHA-256 hash: {bad[0]}")
        return v

    @field_validator("domains")
    @classmethod
    def _domain(cls, v: list[str]) -> list[str]:
        if bad := [x for x in v if not DOMAIN.match(x)]:
            raise ValueError(f"not a domain name: {bad[0]}")
        return v


class AlertIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=1, max_length=300)
    severity: int = Field(ge=1, le=4)
    host: Short = ""
    user: Short = ""
    source_ip: Short = ""
    source: str = Field("custom", pattern=r"^[A-Za-z0-9_-]{1,40}$")
    external_id: str = Field("", max_length=200)
    confidence: float = Field(0.8, ge=0, le=1)
    occurred_at: datetime | None = None
    events: list[Annotated[str, Field(max_length=4000)]] = Field(
        default_factory=list, max_length=50
    )
    iocs: Iocs = Field(default_factory=Iocs)

    @field_validator("severity", mode="before")
    @classmethod
    def _sev(cls, v: Any) -> Any:
        return SEVERITY.get(v.lower(), v) if isinstance(v, str) else v


def _clean(v: Any) -> Any:
    """Postgres text and jsonb cannot hold NUL, and one bad log line must not park the alert."""
    if isinstance(v, str):
        return v.replace("\x00", "")
    if isinstance(v, list):
        return [_clean(x) for x in v]
    return {k: _clean(x) for k, x in v.items()} if isinstance(v, dict) else v


def to_message(a: AlertIn, tenant: str) -> dict[str, Any]:
    # Without an id from the sender every post is a new alert; with one, resends are ignored.
    ext = f"{a.source}:{a.external_id or uuid4()}"
    when = a.occurred_at or datetime.now(UTC)
    raw = {
        "ts": int(when.timestamp()),
        "host": a.host,
        "user": a.user,
        "src_ip": a.source_ip or None,
        "msg": a.title,
        "severity": a.severity,
        "external_id": ext,
        "origin": a.source,
    }
    case = {
        "title": a.title,
        "severity": a.severity,
        "signal_quality": a.confidence,
        "tool": "edr" if a.source in ("wazuh", "edr") else "siem",
        "host": a.host or None,
        "user": a.user,
        "source": a.source,
        "external_id": ext,
        "events": [
            {"id": f"e{i}", "text": t} for i, t in enumerate(a.events or [a.title], start=1)
        ],
        "iocs": a.iocs.model_dump(),
    }
    out: dict[str, Any] = _clean({"tenant": tenant, "source": "alert", "raw": raw, "case": case})
    return out


async def _queue(request: Request, p: Principal, msgs: list[dict[str, Any]]) -> dict[str, Any]:
    tag_tenant(str(p.tenant_id))
    bus = request.app.state.bus
    if bus is None:
        raise ApiError(503, "bus_unavailable", "Event bus is not configured")
    try:
        await bus.publish_many([(f"t.{p.tenant_id}.raw.{m['source']}", m) for m in msgs])
    except Exception as e:  # noqa: BLE001 - the sender must retry; nothing was lost silently
        raise ApiError(503, "bus_unavailable", "The alert queue is down; send again") from e
    return {"accepted": len(msgs), "ids": [m["case"]["external_id"] for m in msgs]}


class Batch(BaseModel):
    alerts: list[AlertIn] = Field(min_length=1, max_length=100)


@router.post("", status_code=202)
async def post_alerts(body: Batch, request: Request, p: Sender) -> dict[str, Any]:
    return await _queue(request, p, [to_message(a, str(p.tenant_id)) for a in body.alerts])


@router.post("/wazuh", status_code=202)
async def post_wazuh(body: dict[str, Any], request: Request, p: Sender) -> dict[str, Any]:
    """One native Wazuh alert, as sent by the integration script in deploy/integrations."""
    from ..connectors.wazuh import flatten, to_case_alert

    try:
        flat = flatten(body)
        case = {**to_case_alert(flat), "external_id": f"wazuh:{flat['wazuh_id']}"}
    except (KeyError, ValueError, TypeError, AttributeError) as e:
        raise ApiError(422, "validation_error", "Not a Wazuh alert") from e
    msg = {"tenant": str(p.tenant_id), "source": "wazuh", "raw": flat, "case": case}
    return await _queue(request, p, [_clean(msg)])
