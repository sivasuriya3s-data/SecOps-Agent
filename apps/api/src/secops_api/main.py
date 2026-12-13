from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI
from sqlalchemy import select, text

from . import audit, errors
from .auth import Principal, current_principal, require_role, signing_key
from .db import engine, tenant_session
from .models import AuditEvent
from .telemetry import setup_logging, setup_tracing, tag_tenant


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


def create_app() -> FastAPI:
    setup_logging()
    app = FastAPI(title="SecOps API", version="0.1.0")
    app.state.signing_key = signing_key
    errors.install(app)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz() -> dict[str, str]:
        with engine().connect() as c:
            c.execute(text("SELECT 1"))
        return {"status": "ready"}

    app.include_router(v1)
    setup_tracing(app)
    return app


app = create_app()
