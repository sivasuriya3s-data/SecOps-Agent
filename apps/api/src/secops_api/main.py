from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI
from sqlalchemy import select, text

from . import audit, errors, observability
from .auth import Principal, current_principal, require_role, signing_key
from .db import engine, tenant_session
from .ingest.alerts import router as alerts_router
from .models import AuditEvent
from .reports import router as reports_router
from .settings import get_settings
from .setup_api import router as setup_router
from .telemetry import setup_logging, setup_tracing, tag_tenant
from .workbench import router as workbench_router


def tenant_principal(p: Annotated[Principal, Depends(current_principal)]) -> Principal:
    tag_tenant(str(p.tenant_id))
    return p


v1 = APIRouter(prefix="/api/v1")


@v1.get("/me")
def me(p: Annotated[Principal, Depends(tenant_principal)]) -> dict[str, object]:
    return {"sub": p.sub, "tenant_id": str(p.tenant_id), "roles": sorted(p.roles)}


@v1.get("/audit")
def list_audit(
    p: Annotated[Principal, Depends(require_role("auditor", "admin"))],
    before: int | None = None,
) -> list[dict[str, object]]:
    """The newest 200 entries (or the 200 before `before`), oldest first within the page."""
    tag_tenant(str(p.tenant_id))
    with tenant_session(p.tenant_id) as s:
        q = select(AuditEvent).order_by(AuditEvent.seq.desc()).limit(200)
        if before is not None:
            q = q.where(AuditEvent.seq < before)
        rows = list(reversed(s.scalars(q).all()))
        return [
            {
                "seq": r.seq,
                "actor": r.actor,
                "action": r.action,
                "hash": r.hash,
                "prev_hash": r.prev_hash,
                "detail": r.detail,
                "at": r.created_at.isoformat(),
            }
            for r in rows
        ]


@v1.get("/audit/export")
def export_audit(
    p: Annotated[Principal, Depends(require_role("auditor", "admin"))],
) -> dict[str, object]:
    """Whole tenant chain, re-verified on the way out, with an HMAC over the result so a later edit
    of the exported file is detectable by whoever holds the key."""
    import hashlib
    import hmac
    import json

    from .audit import GENESIS
    from .errors import ApiError

    key = get_settings().audit_export_key
    if not key:
        raise ApiError(503, "export_disabled", "SECOPS_AUDIT_EXPORT_KEY is not set")
    tag_tenant(str(p.tenant_id))
    prev, ok = GENESIS, True
    events = []
    with tenant_session(p.tenant_id) as s:
        for r in s.scalars(select(AuditEvent).order_by(AuditEvent.seq)):
            payload = json.dumps(
                [r.prev_hash, str(r.tenant_id), r.actor, r.action, r.detail], sort_keys=True
            )
            ok = (
                ok
                and r.prev_hash == prev
                and hashlib.sha256(payload.encode()).hexdigest() == r.hash
            )
            prev = r.hash
            events.append(
                {
                    "seq": r.seq,
                    "actor": r.actor,
                    "action": r.action,
                    "detail": r.detail,
                    "hash": r.hash,
                }
            )
    body = json.dumps(
        {"tenant_id": str(p.tenant_id), "chain_valid": ok, "events": events}, sort_keys=True
    )
    sig = hmac.new(key.encode(), body.encode(), hashlib.sha256).hexdigest()
    return {"body": body, "hmac_sha256": sig, "chain_valid": ok, "count": len(events)}


@v1.post("/audit/test-event", status_code=201)
def add_event(p: Annotated[Principal, Depends(require_role("admin", "analyst"))]) -> dict[str, str]:
    """Phase 1 stand-in so the audit path is exercised end to end."""
    tag_tenant(str(p.tenant_id))
    with tenant_session(p.tenant_id) as s:
        ev = audit.record(s, p.tenant_id, p.sub, "test.event")
        return {"hash": ev.hash}


def _wire_services(app: FastAPI) -> None:
    """Policy (OPA) and the graph are server-wide. EDR, SIEM, ticketing and response tooling
    belong to each tenant (services.py); the stand-ins below exist only in demo mode."""
    import os
    from pathlib import Path

    from .connectors.fakes import FakeSiem
    from .connectors.ticketing import FakeTicketing
    from .control.orchestrator import Orchestrator
    from .control.policy import OpaHttp
    from .graph.store import GraphStore, InMemoryGraph, import_cmdb
    from .services import demo_executor

    st = get_settings()
    g: GraphStore = InMemoryGraph()
    if st.neo4j_url:
        from .graph.store import Neo4jGraph

        g = Neo4jGraph(st.neo4j_url, "neo4j", st.neo4j_password or "")
    csv = os.environ.get("SECOPS_CMDB_CSV")
    if csv and (tenant := os.environ.get("SECOPS_DEMO_TENANT")):
        import_cmdb(g, tenant, Path(csv).read_text())
    app.state.orch = Orchestrator(OpaHttp(st.opa_url), g)
    app.state.executor = demo_executor()
    app.state.siem = (
        FakeSiem([{"host": "web-1", "msg": "powershell -enc ..."}]) if st.demo_mode else None
    )
    app.state.tickets = FakeTicketing() if st.demo_mode else None
    from .ingest.bus import NatsBus

    app.state.nats_url = st.nats_url
    app.state.bus = NatsBus(st.nats_url) if st.nats_url else None


def create_app() -> FastAPI:
    setup_logging()
    app = FastAPI(title="SecOps API", version="0.1.0")
    app.state.signing_key = signing_key
    errors.install(app)
    from fastapi.middleware.cors import CORSMiddleware

    app.add_middleware(
        CORSMiddleware,
        allow_origins=get_settings().cors_origins.split(","),
        allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.middleware("http")
    async def security_headers(request, call_next):  # type: ignore[no-untyped-def]
        r = await call_next(request)
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["Cross-Origin-Resource-Policy"] = "same-site"
        r.headers["Cache-Control"] = "no-store"
        return r

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz() -> dict[str, str]:
        with engine().connect() as c:
            c.execute(text("SELECT 1"))
        return {"status": "ready"}

    observability.install(app)
    _wire_services(app)
    app.include_router(v1)
    app.include_router(workbench_router)
    app.include_router(alerts_router)
    app.include_router(setup_router)
    app.include_router(reports_router)
    setup_tracing(app)
    return app


app = create_app()
