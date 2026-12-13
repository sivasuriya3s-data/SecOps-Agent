from typing import Any
from uuid import UUID, uuid4

import pytest
from sqlalchemy import create_engine, text
from test_api import client, h, token  # noqa: F401 - client is a fixture

from secops_api import admin, auth


@pytest.fixture(autouse=True)
def _no_status_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(auth, "STATUS_TTL_S", 0.0)  # see suspensions immediately in tests


def keyh(k: str) -> dict[str, str]:
    return {"Authorization": f"ApiKey {k}"}


def test_suspend_blocks_everyone_resume_restores_delete_keeps_audit(
    client: Any,  # noqa: F811
    pg_urls: Any,
) -> None:
    c, tid = client
    own = pg_urls[0]
    t = token(tid, ["admin"])
    assert c.get("/api/v1/cases", headers=h(t)).status_code == 200
    admin.set_status(tid, "suspended", own)
    r = c.get("/api/v1/cases", headers=h(t))
    assert r.status_code == 403 and "tenant_inactive" in r.text
    admin.set_status(tid, "active", own)
    assert c.get("/api/v1/cases", headers=h(t)).status_code == 200
    admin.set_status(tid, "deleted", own)
    assert c.get("/api/v1/cases", headers=h(t)).status_code == 403
    with create_engine(own).connect() as conn:
        purge = conn.execute(
            text("SELECT purge_after FROM tenants WHERE id=:i"), {"i": tid}
        ).scalar()
        n = conn.execute(
            text("SELECT count(*) FROM audit_log WHERE tenant_id=:i"), {"i": tid}
        ).scalar()
    assert purge is not None and n >= 3  # purge is scheduled; the audit trail is still there


def test_create_tenant_is_audited_and_listed_in_usage(pg_urls: Any) -> None:
    tid = admin.create_tenant(f"acme-{uuid4().hex[:6]}", {"retention_days": 30}, pg_urls[0])
    rows = {r["id"]: r for r in admin.usage(pg_urls[0])}
    assert rows[str(tid)]["audit_events"] == 1 and rows[str(tid)]["status"] == "active"


def test_api_key_scopes_rotation_revocation_expiry(client: Any, pg_urls: Any) -> None:  # noqa: F811
    c, tid = client
    own = pg_urls[0]
    k = admin.issue_key(tid, "ci", ["read-only"], 90, own)
    assert c.get("/api/v1/cases", headers=keyh(k)).status_code == 200
    assert c.post("/api/v1/ingest/siem", json={"raw": {}}, headers=keyh(k)).status_code == 403
    assert c.get("/api/v1/cases", headers=keyh(k[:-3] + "xxx")).status_code == 401
    assert c.get("/api/v1/cases", headers=keyh("sk.bad")).status_code == 401
    kid = UUID(k.split(".")[2])
    k2 = admin.rotate_key(tid, kid, 90, own)
    assert c.get("/api/v1/cases", headers=keyh(k)).status_code == 401  # old key is dead
    assert c.get("/api/v1/cases", headers=keyh(k2)).status_code == 200
    admin.revoke_key(tid, UUID(k2.split(".")[2]), own)
    assert c.get("/api/v1/cases", headers=keyh(k2)).status_code == 401
    expired = admin.issue_key(tid, "old", ["read-only"], -1, own)
    assert c.get("/api/v1/cases", headers=keyh(expired)).status_code == 401
    with pytest.raises(ValueError):
        admin.issue_key(tid, "bad", ["root"], 90, own)


def test_a_key_cannot_be_replayed_against_another_tenant(client: Any, pg_urls: Any) -> None:  # noqa: F811
    c, a = client
    other = admin.create_tenant(f"other-{uuid4().hex[:6]}", None, pg_urls[0])
    ka = admin.issue_key(a, "k", ["admin"], 90, pg_urls[0])
    _, _, kid, secret = ka.split(".")
    forged = f"sk.{other}.{kid}.{secret}"  # tenant B prefix, tenant A's key id and secret
    assert c.get("/api/v1/cases", headers=keyh(forged)).status_code == 401
    assert c.get("/api/v1/cases", headers=keyh(ka)).status_code == 200


def test_suspended_tenant_api_key_is_refused(client: Any, pg_urls: Any) -> None:  # noqa: F811
    c, tid = client
    k = admin.issue_key(tid, "k", ["admin"], 90, pg_urls[0])
    admin.set_status(tid, "suspended", pg_urls[0])
    assert c.get("/api/v1/cases", headers=keyh(k)).status_code == 403
