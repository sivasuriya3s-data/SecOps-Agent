import logging
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache
from typing import Annotated, Any
from uuid import UUID

import jwt
from fastapi import Depends, Request

from .errors import ApiError
from .settings import Settings, get_settings

log = logging.getLogger("secops.auth")
ROLES = {"admin", "analyst", "approver", "auditor", "read-only"}


@dataclass(frozen=True)
class Principal:
    sub: str
    tenant_id: UUID
    roles: frozenset[str]


@lru_cache
def _jwks(url: str) -> jwt.PyJWKClient:
    return jwt.PyJWKClient(url, cache_keys=True)


def signing_key(token: str, settings: Settings) -> Any:
    """Overridden in tests so no Keycloak is needed."""
    return _jwks(settings.oidc_jwks_url).get_signing_key_from_jwt(token).key


def current_principal(request: Request) -> Principal:
    settings = get_settings()
    auth = request.headers.get("authorization", "")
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
    return Principal(claims["sub"], tenant, roles)


def require_role(*allowed: str) -> Callable[[Principal], Principal]:
    def dep(p: Annotated[Principal, Depends(current_principal)]) -> Principal:
        if not p.roles & set(allowed):
            raise ApiError(403, "forbidden", "Role not permitted")
        return p

    return dep
