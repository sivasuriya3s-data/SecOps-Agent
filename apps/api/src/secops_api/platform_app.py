"""The control service: people (for a customer's own admin) and the platform (for the operator).
A separate process from the API on purpose. It holds the database owner role and the identity
service account, so the API that handles customer data and alerts never has either.
Run: uvicorn secops_api.platform_app:app"""

import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Any, Literal
from uuid import UUID, uuid4

import httpx
import jwt
from fastapi import APIRouter, Depends, FastAPI, Request
from pydantic import BaseModel, Field
from sqlalchemy import Engine, create_engine, text

from . import admin, errors
from .auth import Principal, signing_key
from .errors import ApiError
from .ingest.bus import NatsBus
from .keycloak import PLATFORM_ROLE, TENANT_ROLES, Keycloak
from .settings import get_settings
from .telemetry import setup_logging
from .verify_audit import verify

router = APIRouter()
Name = Annotated[str, Field(min_length=1, max_length=100, pattern=r"^[^<>\"&\x00-\x1f]+$")]
Username = Annotated[str, Field(pattern=r"^[A-Za-z0-9._-]{2,60}$")]
Email = Annotated[str, Field(max_length=254, pattern=r"^[^\s@\"<>]+@[^\s@\"<>]+\.[^\s@\"<>]+$")]
Role = Literal["admin", "analyst", "approver", "auditor", "read-only"]


def need(role: str) -> Callable[[Request], Principal]:
    """Only a signed-in person's token works here; API keys are not accepted at all."""

    def dep(request: Request) -> Principal:
        st = get_settings()
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise ApiError(401, "unauthenticated", "Sign in first")
        try:
            c = jwt.decode(
                token,
                request.app.state.signing_key(token, st),
                algorithms=["RS256"],
                audience=st.oidc_audience,
                issuer=st.oidc_issuer,
                options={"require": ["exp", "sub"]},
                leeway=30,
            )
            tid = UUID(c["tenant_id"])
        except (jwt.PyJWTError, KeyError, ValueError) as e:
            raise ApiError(401, "invalid_token", "Token rejected") from e
        roles = frozenset(c.get("roles", [])) & {*TENANT_ROLES, PLATFORM_ROLE}
        if role not in roles:
            raise ApiError(403, "forbidden", "Role not permitted")
        if role != PLATFORM_ROLE:
            with request.app.state.eng.connect() as conn:
                q = text("SELECT status FROM tenants WHERE id=:i")
                if conn.execute(q, {"i": tid}).scalar() != "active":
                    raise ApiError(403, "tenant_inactive", "Tenant is suspended or deleted")
        return Principal(c["sub"], tid, roles, str(c.get("name") or "")[:100])

    return dep


TenantAdmin = Annotated[Principal, Depends(need("admin"))]
Operator = Annotated[Principal, Depends(need(PLATFORM_ROLE))]


def _kc(request: Request) -> Keycloak:
    kc: Keycloak | None = request.app.state.kc
    if kc is None:
        raise ApiError(503, "identity_unavailable", "User management is not set up on this server")
    return kc


def _audit(request: Request, p: Principal, action: str, **detail: Any) -> None:
    with request.app.state.eng.begin() as c:
        admin._audit(c, p.tenant_id, p.sub, action, detail)


# --- the customer's own people ------------------------------------------------------------------


class Person(BaseModel):
    username: Username
    email: Email
    first_name: Name
    last_name: Name
    roles: list[Role] = Field(min_length=1, max_length=5)


@router.get("/api/team")
def team(request: Request, p: TenantAdmin) -> list[dict[str, Any]]:
    rows = _kc(request).users(p.tenant_id)
    return [{**u, "you": u["id"] == p.sub} for u in sorted(rows, key=lambda u: u["username"])]


@router.post("/api/team", status_code=201)
def add_person(body: Person, request: Request, p: TenantAdmin) -> dict[str, str]:
    uid, pw = _kc(request).create(
        p.tenant_id, body.username, body.email, body.first_name, body.last_name, list(body.roles)
    )
    _audit(request, p, "user.created", user=uid, username=body.username, roles=sorted(body.roles))
    return {"id": uid, "username": body.username, "temporary_password": pw}


class Roles(BaseModel):
    roles: list[Role] = Field(min_length=1, max_length=5)


def _other(request: Request, p: Principal, uid: UUID) -> dict[str, Any]:
    """Someone else in the same tenant. Nobody locks themselves out, so an admin always remains."""
    if str(uid) == p.sub:
        raise ApiError(409, "not_yourself", "Ask another administrator to change your own account")
    return _kc(request).get(uid, p.tenant_id)


@router.post("/api/team/{uid}/roles")
def change_roles(uid: UUID, body: Roles, request: Request, p: TenantAdmin) -> dict[str, str]:
    u = _other(request, p, uid)
    _kc(request).set_roles(uid, u["_roles"], set(body.roles))
    _audit(
        request, p, "user.roles_changed",
        user=str(uid), username=u["username"], roles=sorted(body.roles), was=sorted(u["_roles"]),
    )  # fmt: skip
    return {"status": "saved"}


@router.post("/api/team/{uid}/{what}")
def change_person(
    uid: UUID,
    what: Literal["enable", "disable", "reset-password", "reset-mfa"],
    request: Request,
    p: TenantAdmin,
) -> dict[str, str]:
    u, kc = _other(request, p, uid), _kc(request)
    out = {"status": "done"}
    if what in ("enable", "disable"):
        kc.set_enabled(u, what == "enable")
    elif what == "reset-password":
        out["temporary_password"] = kc.reset_password(uid)
    else:
        kc.reset_mfa(u)
    _audit(request, p, f"user.{what.replace('-', '_')}", user=str(uid), username=u["username"])
    return out


# --- the operator's view --------------------------------------------------------------------------


@router.get("/api/platform/tenants")
def tenants(request: Request, p: Operator) -> list[dict[str, Any]]:
    with request.app.state.eng.connect() as c:
        rows = c.execute(
            text(
                "SELECT t.id,t.name,t.status,t.purge_after,"
                "coalesce(c.n,0) incidents, coalesce(c.a,0) alerts, coalesce(c.o,0) open,"
                "coalesce(c.usd,0) llm_usd, c.last, coalesce(m.a,0) alerts_30d,"
                "coalesce(m.usd,0) llm_usd_30d, coalesce(s.n,0) assets, coalesce(k.n,0) connectors "
                "FROM tenants t "
                "LEFT JOIN (SELECT tenant_id, count(*) n, sum(alert_count) a, "
                "  count(*) FILTER (WHERE status<>'closed') o, sum(llm_cost_usd) usd, "
                "  max(created_at) last FROM cases GROUP BY 1) c ON c.tenant_id=t.id "
                "LEFT JOIN (SELECT tenant_id, sum(alert_count) a, sum(llm_cost_usd) usd FROM cases "
                "  WHERE created_at > now()-interval '30 days' GROUP BY 1) m ON m.tenant_id=t.id "
                "LEFT JOIN (SELECT tenant_id, count(*) n FROM assets GROUP BY 1) s ON s.tenant_id=t.id "
                "LEFT JOIN (SELECT tenant_id, count(*) n FROM connectors GROUP BY 1) k "
                "  ON k.tenant_id=t.id ORDER BY t.name"
            )
        ).mappings()
        return [
            {
                **r,
                "id": str(r["id"]),
                "llm_usd": float(r["llm_usd"]),
                "llm_usd_30d": float(r["llm_usd_30d"]),
                "yours": r["id"] == p.tenant_id,
            }
            for r in rows
        ]


class NewTenant(BaseModel):
    name: Name
    admin: Person


@router.post("/api/platform/tenants", status_code=201)
def add_tenant(body: NewTenant, request: Request, p: Operator) -> dict[str, str]:
    """The organisation and its first administrator together: neither is useful alone."""
    eng: Engine = request.app.state.eng
    with eng.connect() as c:
        if c.execute(text("SELECT 1 FROM tenants WHERE name=:n"), {"n": body.name}).first():
            raise ApiError(409, "tenant_exists", "A customer with that name already exists")
    tid, a, kc = uuid4(), body.admin, _kc(request)
    uid, pw = kc.create(tid, a.username, a.email, a.first_name, a.last_name, list(a.roles))
    try:
        admin.create_tenant(body.name, None, tid=tid, actor=p.sub, eng=eng)
    except Exception:
        kc.delete(uid)
        raise
    return {"id": str(tid), "username": a.username, "temporary_password": pw}


class Status(BaseModel):
    status: Literal["active", "suspended", "deleted"]
    confirm_name: str = Field(max_length=200)


@router.post("/api/platform/tenants/{tid}/status")
def tenant_status(tid: UUID, body: Status, request: Request, p: Operator) -> dict[str, str]:
    eng: Engine = request.app.state.eng
    if tid == p.tenant_id and body.status != "active":
        raise ApiError(409, "not_yourself", "You cannot suspend or delete your own organisation")
    with eng.connect() as c:
        name = c.execute(text("SELECT name FROM tenants WHERE id=:i"), {"i": tid}).scalar()
    if name is None:
        raise ApiError(404, "not_found", "No such customer")
    if name != body.confirm_name:
        raise ApiError(422, "name_mismatch", "The name does not match")
    admin.set_status(tid, body.status, actor=p.sub, eng=eng)
    return {"status": body.status}


OPS = Path("/ops")  # shared with the backup container: it reads `request` and writes status.json


def _backup() -> dict[str, Any]:
    try:
        d: dict[str, Any] = json.loads((OPS / "status.json").read_text())
    except (OSError, ValueError):
        d = {"files": []}
    return {**d, "running": (OPS / "request").exists(), "available": OPS.exists()}


async def _probe(name: str, f: Callable[[], Any]) -> dict[str, Any]:
    import asyncio

    t = time.perf_counter()
    try:
        out = f()
        detail = await asyncio.wait_for(out, 6) if hasattr(out, "__await__") else out
        ms = round((time.perf_counter() - t) * 1000)
        return {"name": name, "ok": True, "ms": ms, "detail": detail or ""}
    except Exception as e:  # noqa: BLE001 - a probe reports every failure
        return {"name": name, "ok": False, "ms": 0, "detail": type(e).__name__}


@router.get("/api/platform/health")
async def health(request: Request, p: Operator) -> dict[str, Any]:
    import asyncio

    st, bus = get_settings(), NatsBus(get_settings().nats_url or "")

    async def db() -> str:
        def q() -> str:
            with request.app.state.eng.connect() as c:
                size = c.execute(
                    text("SELECT pg_size_pretty(pg_database_size(current_database()))")
                )
                return f"{size.scalar()} stored"

        return await asyncio.to_thread(q)

    async def web(url: str) -> str:
        async with httpx.AsyncClient(timeout=5) as c:
            (await c.get(url)).raise_for_status()
        return ""

    async def graph() -> str:
        from .graph.store import Neo4jGraph

        def q() -> str:
            g = Neo4jGraph(st.neo4j_url or "", "neo4j", st.neo4j_password or "")
            try:
                return f"{g._run('MATCH (a:Asset) RETURN count(a) AS n')[0]['n']} assets"
            finally:
                g.drv.close()

        return await asyncio.to_thread(q)

    queue: dict[str, Any] = {"waiting": None, "failed": None}

    async def nats() -> str:
        s = await bus.stats()
        queue.update(waiting=s["waiting"], failed=s["failed"])
        return ""

    async def worker() -> str:
        if not (await bus.stats())["workers"]:
            raise RuntimeError("no worker is listening")
        return ""

    kc = f"{(st.keycloak_url or '').rstrip('/')}/realms/secops"
    checks = await asyncio.gather(
        _probe("Database", db),
        _probe("Policy engine", lambda: web(f"{st.opa_url}/health")),
        _probe("Asset graph", graph),
        _probe("Alert queue", nats),
        _probe("Processing engine", worker),
        _probe("Sign-in", lambda: web(kc)),
    )
    await bus.close()
    return {"services": checks, "queue": queue, "backup": _backup()}


@router.get("/api/platform/failed-alerts")
async def failed(request: Request, p: Operator) -> list[dict[str, Any]]:
    """Alerts that could not be processed after three tries. Contents stay out: they belong to
    the customer, and the operator needs only what went wrong."""
    bus = NatsBus(get_settings().nats_url or "")
    items = await bus.dlq_list(50)
    await bus.close()
    with request.app.state.eng.connect() as c:
        names = {str(i): n for i, n in c.execute(text("SELECT id,name FROM tenants"))}
    return [
        {
            "seq": d["seq"],
            "at": d["at"],
            "customer": names.get(d["subject"].split(".")[1], "unknown"),
            "source": d["subject"].split(".")[-1],
            "error": d["error"][:300],
        }
        for d in items
    ]


@router.post("/api/platform/failed-alerts/{what}")
async def failed_do(
    what: Literal["replay", "discard"], request: Request, p: Operator
) -> dict[str, int]:
    bus = NatsBus(get_settings().nats_url or "")
    n = await (bus.replay_dlq() if what == "replay" else bus.dlq_discard())
    await bus.close()
    _audit(request, p, f"platform.failed_alerts_{what}", count=n)
    return {"count": n}


@router.post("/api/platform/backup", status_code=202)
def backup_now(request: Request, p: Operator) -> dict[str, str]:
    if not OPS.exists():
        raise ApiError(503, "no_backup_service", "This server has no backup service")
    (OPS / "request").touch()
    _audit(request, p, "platform.backup_requested")
    return {"status": "started"}


@router.post("/api/platform/verify-audit")
def verify_audit(request: Request, p: Operator) -> dict[str, Any]:
    n, bad = verify(eng=request.app.state.eng)
    _audit(request, p, "platform.audit_verified", rows=n, broken=len(bad))
    return {"rows": n, "broken": bad[:20]}


def create_app(eng: Engine | None = None, kc: Keycloak | None = None) -> FastAPI:
    setup_logging()
    st = get_settings()
    app = FastAPI(title="SecOps control service", version="1.0.0", docs_url=None, redoc_url=None)
    app.state.signing_key = signing_key
    app.state.eng = eng or create_engine(st.admin_database_url, pool_pre_ping=True, pool_size=3)
    if kc is None and st.keycloak_url and st.keycloak_client_secret:
        kc = Keycloak(st.keycloak_url, st.keycloak_client_secret)
    app.state.kc = kc
    errors.install(app)
    from fastapi.middleware.cors import CORSMiddleware

    app.add_middleware(
        CORSMiddleware,
        allow_origins=st.cors_origins.split(","),
        allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.middleware("http")
    async def headers(request, call_next):  # type: ignore[no-untyped-def]
        r = await call_next(request)
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["Cache-Control"] = "no-store"
        return r

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        with app.state.eng.connect() as c:
            c.execute(text("SELECT 1"))
        return {"status": "ok"}

    app.include_router(router)
    return app


def __getattr__(name: str) -> Any:
    """Built on first use, so importing this module needs no database settings."""
    if name == "app":
        return create_app()
    raise AttributeError(name)
