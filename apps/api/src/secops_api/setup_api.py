"""Self-service setup for a tenant admin: connectors, response policy, asset inventory, API keys.
Every write needs a signed-in person (never an API key) and is audited without secrets."""

import csv
import hashlib
import io
import json
import re
import secrets
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text
from sqlalchemy.orm import Session

from . import audit
from .auth import KEY_SCOPES, Principal, require_human, require_role
from .connectors import registry
from .db import tenant_session
from .errors import ApiError
from .settings import get_settings

router = APIRouter(prefix="/api/v1/setup")
Admin = Annotated[Principal, Depends(require_human("admin"))]
MAX_ASSETS = 5000
ASSET_NAME = re.compile(r"^[\w.\-@:/ ]{1,253}$")


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    require_approval: bool = False
    auto_propose: bool = True
    blast_threshold: int = Field(5, ge=0, le=1000)
    correlation_minutes: int = Field(0, ge=0, le=1440)
    monthly_llm_budget_usd: float = Field(50, ge=0, le=100_000)
    retention_days: int = Field(365, ge=30, le=3650)


def _config(s: Session, tid: UUID) -> dict[str, Any]:
    return s.execute(text("SELECT config FROM tenants WHERE id=:i"), {"i": tid}).scalar() or {}


@router.get("")
def overview(p: Admin) -> dict[str, Any]:
    with tenant_session(p.tenant_id) as s:
        cfg = _config(s, p.tenant_id)
        conns = (
            s.execute(
                text(
                    "SELECT kind,vendor,config,last_ok,last_error,last_test_at,updated_at "
                    "FROM connectors ORDER BY kind"
                )
            )
            .mappings()
            .all()
        )
        assets = s.execute(text("SELECT count(*) FROM assets")).scalar()
        keys = s.execute(
            text("SELECT count(*) FROM api_keys WHERE revoked_at IS NULL AND expires_at>now()")
        ).scalar()
        name = s.execute(text("SELECT name FROM tenants WHERE id=:i"), {"i": p.tenant_id}).scalar()
    known = {k: v for k, v in cfg.items() if k in Policy.model_fields}
    return {
        "tenant": {"id": str(p.tenant_id), "name": name},
        "policy": Policy(**known).model_dump(),
        "catalog": registry.CATALOG,
        "connectors": {c["kind"]: dict(c) for c in conns},
        "secrets_ready": bool(get_settings().secret_key),
        "assets": assets,
        "active_keys": keys,
    }


@router.post("/policy")
def set_policy(body: Policy, p: Admin) -> dict[str, Any]:
    new = body.model_dump()
    with tenant_session(p.tenant_id) as s:
        old = _config(s, p.tenant_id)
        s.execute(
            text("UPDATE tenants SET config = config || CAST(:c AS jsonb) WHERE id=:i"),
            {"c": json.dumps(new), "i": p.tenant_id},
        )
        changed = {k: [old.get(k), v] for k, v in new.items() if old.get(k) != v}
        audit.record(s, p.tenant_id, p.sub, "settings.policy_changed", {"changed": changed})
    return new


class ConnectorIn(BaseModel):
    vendor: str = Field(max_length=40)
    values: dict[str, Any]


@router.post("/connectors/{kind}")
def save_connector(kind: str, body: ConnectorIn, p: Admin) -> dict[str, str]:
    with tenant_session(p.tenant_id) as s:
        registry.save(s, p.tenant_id, kind, body.vendor, body.values, p.sub)
        audit.record(
            s, p.tenant_id, p.sub, "connector.saved", {"kind": kind, "vendor": body.vendor}
        )
    return {"status": "saved"}


@router.post("/connectors/{kind}/test")
def test_connector(kind: str, p: Admin) -> dict[str, Any]:
    err = None
    with tenant_session(p.tenant_id) as s:
        try:
            c = registry.load(s, kind)
        except ApiError as e:
            c, err = None, e.detail
    if c is None and err is None:
        raise ApiError(404, "not_found", "Not connected")
    if c is not None:  # outside the transaction: the remote side may take seconds
        try:
            c.test()
        except Exception as e:  # noqa: BLE001 - every failure is reported to the admin
            err = registry.explain(e)
    with tenant_session(p.tenant_id) as s:
        s.execute(
            text("UPDATE connectors SET last_ok=:o,last_error=:e,last_test_at=now() WHERE kind=:k"),
            {"o": err is None, "e": err, "k": kind},
        )
    return {"ok": err is None, "error": err}


@router.post("/connectors/{kind}/remove")
def remove_connector(kind: str, p: Admin) -> dict[str, str]:
    with tenant_session(p.tenant_id) as s:
        row = s.execute(
            text("DELETE FROM connectors WHERE kind=:k RETURNING vendor"), {"k": kind}
        ).first()
        if row is None:
            raise ApiError(404, "not_found", "Not connected")
        audit.record(s, p.tenant_id, p.sub, "connector.removed", {"kind": kind, "vendor": row[0]})
    return {"status": "removed"}


# --- assets ---------------------------------------------------------------------------------


@router.get("/assets")
def list_assets(
    p: Annotated[
        Principal, Depends(require_role("admin", "analyst", "approver", "auditor", "read-only"))
    ],
) -> list[dict[str, Any]]:
    with tenant_session(p.tenant_id) as s:
        rows = s.execute(text("SELECT name,kind,tier,depends_on FROM assets ORDER BY tier,name"))
        return [dict(r) for r in rows.mappings()]


class AssetsIn(BaseModel):
    csv: str = Field(max_length=2_000_000)


def parse_assets(body: str) -> list[dict[str, Any]]:
    """name,kind,tier,depends_on (separated by ;). Every problem names its line."""

    def bad(line: int, why: str) -> ApiError:
        return ApiError(422, "bad_csv", f"Line {line}: {why}")

    rd = csv.DictReader(io.StringIO(body.lstrip("\ufeff").replace("\x00", "")))
    if not {"name", "tier"} <= set(rd.fieldnames or []):
        raise ApiError(422, "bad_csv", "The first line must be: name,kind,tier,depends_on")
    out: dict[str, dict[str, Any]] = {}
    for r in rd:
        n = rd.line_num
        name = (r["name"] or "").strip()
        if not ASSET_NAME.match(name):
            raise bad(n, "missing or invalid name")
        if name in out:
            raise bad(n, f"{name} is listed twice")
        if (r["tier"] or "").strip() not in ("0", "1", "2", "3"):
            raise bad(n, "tier must be 0, 1, 2 or 3 (0 is most critical)")
        deps = [d.strip() for d in (r.get("depends_on") or "").split(";") if d.strip()]
        out[name] = {
            "name": name,
            "kind": (r.get("kind") or "host").strip()[:40],
            "tier": int(r["tier"]),
            "depends_on": sorted(set(deps)),
        }
        if len(out) > MAX_ASSETS:
            raise ApiError(422, "bad_csv", f"At most {MAX_ASSETS} assets")
    if not out:
        raise ApiError(422, "bad_csv", "No assets in the file")
    for a in out.values():
        for d in a["depends_on"]:
            if d not in out:
                raise ApiError(422, "bad_csv", f"{a['name']} depends on {d}, which is not listed")
    return list(out.values())


@router.post("/assets")
def import_assets(body: AssetsIn, request: Request, p: Admin) -> dict[str, int]:
    """Replaces the whole inventory: an asset missing from the file is gone, and policy then
    treats it as Tier 0 (never touched automatically)."""
    rows = parse_assets(body.csv)
    with tenant_session(p.tenant_id) as s:
        s.execute(text("DELETE FROM assets"))
        s.execute(
            text(
                "INSERT INTO assets (tenant_id,name,kind,tier,depends_on) "
                "VALUES (:t,:name,:kind,:tier,CAST(:d AS jsonb))"
            ),
            [{**r, "t": p.tenant_id, "d": json.dumps(r["depends_on"])} for r in rows],
        )
        audit.record(s, p.tenant_id, p.sub, "assets.imported", {"count": len(rows)})
        # Last, so a graph failure rolls the table back and the two never disagree.
        request.app.state.orch.graph.replace(str(p.tenant_id), rows)
    return {"imported": len(rows)}


# --- API keys -------------------------------------------------------------------------------


@router.get("/keys")
def list_keys(p: Admin) -> list[dict[str, Any]]:
    with tenant_session(p.tenant_id) as s:
        rows = s.execute(
            text(
                "SELECT id,name,scopes,created_at,expires_at,revoked_at FROM api_keys "
                "ORDER BY created_at DESC"
            )
        )
        return [{**r, "id": str(r["id"])} for r in rows.mappings()]


class KeyIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    scope: str
    days: int = Field(365, ge=1, le=730)


@router.post("/keys", status_code=201)
def create_key(body: KeyIn, p: Admin) -> dict[str, str]:
    if body.scope not in KEY_SCOPES:
        raise ApiError(422, "bad_scope", f"Scope must be one of {', '.join(sorted(KEY_SCOPES))}")
    kid, secret = uuid4(), secrets.token_urlsafe(32)
    with tenant_session(p.tenant_id) as s:
        s.execute(
            text(
                "INSERT INTO api_keys (id,tenant_id,name,key_hash,scopes,expires_at) "
                "VALUES (:i,:t,:n,:h,CAST(:s AS jsonb),:e)"
            ),
            {
                "i": kid,
                "t": p.tenant_id,
                "n": body.name,
                "h": hashlib.sha256(secret.encode()).hexdigest(),
                "s": json.dumps([body.scope]),
                "e": datetime.now(UTC) + timedelta(days=body.days),
            },
        )
        detail = {"key": str(kid), "name": body.name, "scopes": [body.scope]}
        audit.record(s, p.tenant_id, p.sub, "apikey.issued", detail)
    return {"id": str(kid), "key": f"sk.{p.tenant_id}.{kid}.{secret}"}  # shown once


@router.post("/keys/{key_id}/revoke")
def revoke_key(key_id: UUID, p: Admin) -> dict[str, str]:
    with tenant_session(p.tenant_id) as s:
        row = s.execute(
            text(
                "UPDATE api_keys SET revoked_at=now() WHERE id=:k AND revoked_at IS NULL RETURNING id"
            ),
            {"k": key_id},
        ).first()
        if row is None:
            raise ApiError(404, "not_found", "No active key with that id")
        audit.record(s, p.tenant_id, p.sub, "apikey.revoked", {"key": str(key_id)})
    return {"status": "revoked"}
