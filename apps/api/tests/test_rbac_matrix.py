"""Every role against every protected route: allowed roles get past the gate, everyone else gets 403,
no token gets 401. The expectations are written out here on purpose, not read from the code."""

from typing import Any
from uuid import uuid4

import pytest
from test_api import client, h, token  # noqa: F401 - client is a fixture

ALL = ["admin", "analyst", "approver", "auditor", "read-only"]
ID = uuid4()
# (method, path, allowed roles)
ROUTES = [
    ("GET", "/api/v1/me", ALL),
    ("GET", "/api/v1/audit", ["admin", "auditor"]),
    ("GET", "/api/v1/cases", ALL),
    ("GET", "/api/v1/metrics", ALL),
    ("GET", f"/api/v1/cases/{ID}", ALL),
    ("GET", f"/api/v1/cases/{ID}/narrative", ALL),
    ("GET", "/api/v1/approvals", ["admin", "approver", "analyst"]),
    ("POST", f"/api/v1/approvals/{ID}/approve", ["approver"]),  # the policy counts only approvers
    ("POST", f"/api/v1/approvals/{ID}/reject", ["admin", "approver"]),
    ("POST", f"/api/v1/approvals/{ID}/rollback", ["admin", "approver"]),
    ("POST", "/api/v1/ingest/siem", ["admin", "analyst"]),
    ("POST", "/api/v1/query/run", ["admin", "analyst"]),
    ("POST", f"/api/v1/cases/{ID}/ticket", ["admin", "analyst"]),
]


@pytest.mark.parametrize("method,path,allowed", ROUTES)
def test_role_matrix(client: Any, method: str, path: str, allowed: list[str]) -> None:  # noqa: F811
    c, tid = client
    assert c.request(method, path, json={}).status_code == 401
    for role in ALL:
        r = c.request(method, path, json={}, headers=h(token(tid, [role])))
        if role in allowed:
            assert r.status_code not in (401, 403), (
                f"{role} should pass the gate on {method} {path}"
            )
        else:
            assert r.status_code == 403, (
                f"{role} must be refused on {method} {path}, got {r.status_code}"
            )


def test_tenant_a_token_cannot_see_tenant_b_cases(client: Any, pg_urls: Any) -> None:  # noqa: F811
    from sqlalchemy import create_engine, text

    from secops_api.control import cases
    from secops_api.db import tenant_session

    c, a = client
    b = uuid4()
    with create_engine(pg_urls[0]).begin() as conn:
        conn.execute(text("INSERT INTO tenants (id,name) VALUES (:i,:n)"), {"i": b, "n": str(b)})
    with tenant_session(b) as s:
        cid = cases.create_from_alert(
            s,
            b,
            "t",
            {"title": "B only", "severity": 2, "signal_quality": 0.9, "tool": "edr", "host": "h"},
        )
    assert c.get("/api/v1/cases", headers=h(token(a, ["admin"]))).json() == []
    assert c.get(f"/api/v1/cases/{cid}", headers=h(token(a, ["admin"]))).status_code == 404


def test_signed_audit_export_verifies_and_detects_tampering(
    client: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,  # noqa: F811
) -> None:
    import hashlib
    import hmac

    from secops_api import settings

    monkeypatch.setenv("SECOPS_AUDIT_EXPORT_KEY", "test-key")
    settings.get_settings.cache_clear()
    c, tid = client
    for _ in range(3):
        c.post("/api/v1/audit/test-event", headers=h(token(tid, ["admin"])))
    resp = c.get("/api/v1/audit/export", headers=h(token(tid, ["auditor"])))
    assert resp.status_code == 200, resp.text
    r = resp.json()
    assert r["chain_valid"] and r["count"] >= 3
    good = hmac.new(b"test-key", r["body"].encode(), hashlib.sha256).hexdigest()
    assert hmac.compare_digest(good, r["hmac_sha256"])
    forged = hmac.new(
        b"test-key", r["body"].replace("test.event", "x").encode(), hashlib.sha256
    ).hexdigest()
    assert forged != r["hmac_sha256"]
    settings.get_settings.cache_clear()


def test_security_headers_on_every_response(client: Any) -> None:  # noqa: F811
    c, _ = client
    for path in ("/healthz", "/api/v1/cases"):  # one open route, one that answers 401
        r = c.get(path)
        assert r.headers["x-content-type-options"] == "nosniff"
        assert r.headers["cross-origin-resource-policy"] == "same-site"
