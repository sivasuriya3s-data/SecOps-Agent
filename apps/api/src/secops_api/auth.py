import hashlib
import hmac
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache
from typing import Annotated, Any
from uuid import UUID

import jwt
from fastapi import Depends, Request
from sqlalchemy import text

from .db import tenant_session
from .errors import ApiError
from .settings import Settings, get_settings

log = logging.getLogger("secops.auth")
ROLES = {"admin", "analyst", "approver", "auditor", "read-only"}
# "ingest" can only post alerts. Keys never approve: an approval is a person's decision.
KEY_SCOPES = {"ingest", "read-only", "analyst"}


@dataclass(frozen=True)
class Principal:
    sub: str
    tenant_id: UUID
    roles: frozenset[str]
    name: str = ""  # for display only; audit rows use sub

    @property
    def is_key(self) -> bool:
        return self.sub.startswith("apikey:")


@lru_cache
def _jwks(url: str) -> jwt.PyJWKClient:
    return jwt.PyJWKClient(url, cache_keys=True)


def signing_key(token: str, settings: Settings) -> Any:
    """Overridden in tests so no Keycloak is needed."""
    return _jwks(settings.oidc_jwks_url).get_signing_key_from_jwt(token).key


_STATUS: dict[UUID, tuple[float, str]] = {}
STATUS_TTL_S = 10.0  # shortcut: a suspension takes up to this long to bite on a warm replica


def tenant_status(tid: UUID) -> str:
    now = time.monotonic()
    hit = _STATUS.get(tid)
    if hit and now - hit[0] < STATUS_TTL_S:
        return hit[1]
    with tenant_session(tid) as s:
        st = s.execute(text("SELECT status FROM tenants WHERE id=:i"), {"i": tid}).scalar()
    _STATUS[tid] = (now, st or "unknown")
    return st or "unknown"


def _check_tenant(tid: UUID) -> None:
    if tenant_status(tid) != "active":
        raise ApiError(403, "tenant_inactive", "Tenant is suspended or deleted")


def _api_key_principal(token: str) -> Principal:
    """sk.<tenant>.<key id>.<secret>. The tenant is in the key so the lookup runs under that
    tenant's row-level security: a key can only ever match a row of its own tenant."""
    try:
        _, t, k, secret = token.split(".", 3)
        tid, kid = UUID(t), UUID(k)
    except ValueError as e:
        raise ApiError(401, "invalid_token", "Token rejected") from e
    with tenant_session(tid) as s:
        row = s.execute(
            text(
                "SELECT key_hash,scopes FROM api_keys WHERE id=:k AND revoked_at IS NULL "
                "AND expires_at > now()"
            ),
            {"k": kid},
        ).first()
    ok = row is not None and hmac.compare_digest(
        row[0], hashlib.sha256(secret.encode()).hexdigest()
    )
    if not ok:
        log.warning("api key rejected for tenant %s", tid)
        raise ApiError(401, "invalid_token", "Token rejected")
    _check_tenant(tid)
    scopes = frozenset(row[1]) & (ROLES | {"ingest"})  # type: ignore[index]
    return Principal(f"apikey:{kid}", tid, scopes, "API key")


def current_principal(request: Request) -> Principal:
    settings = get_settings()
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("apikey "):
        return _api_key_principal(auth[7:].strip())
    if not auth.lower().startswith("bearer "):
        raise ApiError(401, "unauthenticated", "Missing bearer token")
    token = auth[7:]
    try:
        claims = jwt.decode(
            token,
            request.app.state.signing_key(token, settings),
            algorithms=["RS256"],
            audience=settings.oidc_audience,
            issuer=settings.oidc_issuer,
            options={"require": ["exp", "sub"]},
            leeway=30,  # tolerate small clock skew between the IdP and this service
        )
        tenant = UUID(claims["tenant_id"])
    except (jwt.PyJWTError, KeyError, ValueError) as e:
        log.warning("token rejected: %s: %s", type(e).__name__, e)  # reason is logged, not returned
        raise ApiError(401, "invalid_token", "Token rejected") from e
    roles = frozenset(claims.get("roles", [])) & ROLES
    _check_tenant(tenant)
    name = str(claims.get("name") or claims.get("preferred_username") or "")[:100]
    return Principal(claims["sub"], tenant, roles, name)


def require_role(*allowed: str) -> Callable[[Principal], Principal]:
    def dep(p: Annotated[Principal, Depends(current_principal)]) -> Principal:
        if not p.roles & set(allowed):
            raise ApiError(403, "forbidden", "Role not permitted")
        return p

    return dep


def require_human(*allowed: str) -> Callable[[Principal], Principal]:
    """Approvals and setup: the role, and a signed-in person rather than an API key."""

    def dep(p: Annotated[Principal, Depends(require_role(*allowed))]) -> Principal:
        if p.is_key:
            raise ApiError(403, "forbidden", "This needs a signed-in person, not an API key")
        return p

    return dep
