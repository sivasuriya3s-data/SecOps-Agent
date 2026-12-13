import time
from uuid import uuid4

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from secops_api import db, settings
from secops_api.main import create_app

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
S = settings.Settings()


def token(tenant, roles, **over):  # type: ignore[no-untyped-def]
    claims = {
        "sub": "u1",
        "tenant_id": str(tenant),
        "roles": roles,
        "iss": S.oidc_issuer,
        "aud": S.oidc_audience,
        "exp": int(time.time()) + 300,
        **over,
    }
    return jwt.encode(claims, KEY, algorithm="RS256")


@pytest.fixture
def client(pg_urls, monkeypatch):  # type: ignore[no-untyped-def]
    owner, app_url = pg_urls
    monkeypatch.setenv("SECOPS_DATABASE_URL", app_url)
    settings.get_settings.cache_clear()
    db.engine.cache_clear()
    tid = uuid4()
    with create_engine(owner).begin() as c:
        c.execute(
            text("INSERT INTO tenants (id, name) VALUES (:i, :n)"), {"i": tid, "n": f"t-{tid}"}
        )
    app = create_app()
    app.state.signing_key = lambda *_: KEY.public_key()
    return TestClient(app, raise_server_exceptions=False), tid


def h(t):  # type: ignore[no-untyped-def]
    return {"Authorization": f"Bearer {t}"}


def test_health_and_ready(client):  # type: ignore[no-untyped-def]
    c, _ = client
    assert c.get("/healthz").json() == {"status": "ok"}
    assert c.get("/readyz").json() == {"status": "ready"}


def test_missing_and_bad_tokens_are_401_problem_json(client):  # type: ignore[no-untyped-def]
    c, tid = client
    r = c.get("/api/v1/me")
    assert r.status_code == 401 and r.headers["content-type"].startswith("application/problem+json")
    assert c.get("/api/v1/me", headers=h("garbage")).status_code == 401
    assert c.get("/api/v1/me", headers=h(token(tid, [], exp=1))).status_code == 401
    assert c.get("/api/v1/me", headers=h(token(tid, [], aud="other"))).status_code == 401
    assert c.get("/api/v1/me", headers=h(token("not-a-uuid", []))).status_code == 401


@pytest.mark.parametrize(
    ("role", "audit_read", "audit_write"),
    [
        ("admin", 200, 201),
        ("analyst", 403, 201),
        ("approver", 403, 403),
        ("auditor", 200, 403),
        ("read-only", 403, 403),
    ],
)
def test_rbac_matrix(client, role, audit_read, audit_write):  # type: ignore[no-untyped-def]
    c, tid = client
    hh = h(token(tid, [role]))
    assert c.get("/api/v1/me", headers=hh).json()["roles"] == [role]
    assert c.post("/api/v1/audit/test-event", headers=hh).status_code == audit_write
    assert c.get("/api/v1/audit", headers=hh).status_code == audit_read


def test_audit_is_tenant_scoped_over_http(client):  # type: ignore[no-untyped-def]
    c, tid = client
    other = uuid4()
    assert c.post("/api/v1/audit/test-event", headers=h(token(tid, ["admin"]))).status_code == 201
    rows = c.get("/api/v1/audit", headers=h(token(tid, ["auditor"]))).json()
    assert len(rows) == 1
    # A valid token for a tenant that does not exist is refused outright.
    r = c.get("/api/v1/audit", headers=h(token(other, ["auditor"])))
    assert r.status_code == 403 and "suspended or deleted" in r.json()["detail"]
