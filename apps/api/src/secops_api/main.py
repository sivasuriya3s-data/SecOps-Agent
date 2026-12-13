from typing import Annotated, Any

from fastapi import APIRouter, Depends, FastAPI
from sqlalchemy import select, text

from . import audit, errors
from .auth import Principal, current_principal, require_role, signing_key
from .db import engine, tenant_session
from .models import AuditEvent
from .settings import get_settings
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
) -> list[dict[str, object]]:
    tag_tenant(str(p.tenant_id))
    with tenant_session(p.tenant_id) as s:
        rows = s.scalars(select(AuditEvent).order_by(AuditEvent.seq).limit(200)).all()
        return [{"seq": r.seq, "actor": r.actor, "action": r.action, "hash": r.hash} for r in rows]


@v1.post("/audit/test-event", status_code=201)
def add_event(p: Annotated[Principal, Depends(require_role("admin", "analyst"))]) -> dict[str, str]:
    """Phase 1 stand-in so the audit path is exercised end to end."""
    tag_tenant(str(p.tenant_id))
    with tenant_session(p.tenant_id) as s:
        ev = audit.record(s, p.tenant_id, p.sub, "test.event")
        return {"hash": ev.hash}


def _wire_services(app: FastAPI) -> None:
    """Demo wiring: fake connectors and an in-memory graph. shortcut: real MCP connectors and
    Neo4j are selected here by config in Phase 8; policy always comes from OPA."""
    import os
    from pathlib import Path

    from .connectors.fakes import FakeEdr, FakeSiem
    from .connectors.ticketing import FakeTicketing
    from .control.orchestrator import Orchestrator
    from .control.policy import OpaHttp
    from .graph.store import GraphStore, InMemoryGraph, import_cmdb
    from .response.actions import Executor, FakeEnvironment

    st = get_settings()
    g: GraphStore = InMemoryGraph()
    if st.neo4j_url:
        from .graph.store import Neo4jGraph

        g = Neo4jGraph(st.neo4j_url, "neo4j", st.neo4j_password or "")
    if (csv := os.environ.get("SECOPS_CMDB_CSV")) and (
        tenant := os.environ.get("SECOPS_DEMO_TENANT")
    ):
        import_cmdb(g, tenant, Path(csv).read_text())
    app.state.orch = Orchestrator(OpaHttp(get_settings().opa_url), g)
    edr: Any = FakeEdr({h: {} for h in ("web-1", "app-1", "dc-1")})
    if st.wazuh_url:  # real EDR: containment goes through Wazuh active response
        from .connectors.wazuh import WazuhEdr

        edr = WazuhEdr(st.wazuh_url, st.wazuh_user, st.wazuh_password)
    app.state.executor = Executor(edr, FakeEnvironment())
    app.state.siem = FakeSiem([{"host": "web-1", "msg": "powershell -enc ..."}])
    app.state.tickets = FakeTicketing()
    app.state.nats_url = st.nats_url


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

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz() -> dict[str, str]:
        with engine().connect() as c:
            c.execute(text("SELECT 1"))
        return {"status": "ready"}

    _wire_services(app)
    app.include_router(v1)
    app.include_router(workbench_router)
    setup_tracing(app)
    return app


app = create_app()
