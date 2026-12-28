"""The control service. A small in-memory Keycloak stands behind the real client, so the tests
exercise the actual requests and, above all, who may touch whom."""

import json
from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from test_api import KEY, h, token

from secops_api import admin, platform_app
from secops_api.keycloak import Keycloak


class FakeKeycloak:
    def __init__(self) -> None:
        self.users: dict[str, dict[str, Any]] = {}
        self.roles: dict[str, set[str]] = {}
        self.log: list[str] = []
        self.fail_roles = False

    def add(self, tid: Any, name: str, *roles: str) -> str:
        i = str(uuid4())
        self.users[i] = {
            "id": i, "username": name, "email": f"{name}@x.test", "enabled": True,
            "attributes": {"tenant_id": [str(tid)]}, "totp": True,
        }  # fmt: skip
        self.roles[i] = set(roles)
        return i

    def __call__(self, r: httpx.Request) -> httpx.Response:
        path = r.url.path.removeprefix("/auth/admin/realms/secops")
        self.log.append(f"{r.method} {path}")
        body = json.loads(r.content) if r.content.startswith((b"{", b"[")) else {}
        if path.endswith("/token"):
            return httpx.Response(200, json={"access_token": "t", "expires_in": 60})
        parts = path.strip("/").split("/")
        if parts[0] == "roles":
            if len(parts) == 2:
                return httpx.Response(200, json={"id": f"r-{parts[1]}", "name": parts[1]})
            return httpx.Response(
                200, json=[{"id": i} for i, x in self.roles.items() if parts[1] in x]
            )
        if len(parts) == 1:
            if r.method == "POST":
                if any(u["username"] == body["username"] for u in self.users.values()):
                    return httpx.Response(409, json={})
                i = str(uuid4())
                self.users[i] = {**body, "id": i}
                self.roles[i] = set()
                return httpx.Response(201)
            want = r.url.params.get("username")
            # Search deliberately returns everyone: the caller must check the tenant itself.
            return httpx.Response(
                200, json=[u for u in self.users.values() if not want or u["username"] == want]
            )
        u = self.users.get(parts[1])
        if u is None:
            return httpx.Response(404, json={})
        if parts[2:] == ["role-mappings", "realm"]:
            if r.method == "GET":
                return httpx.Response(200, json=[{"name": n} for n in self.roles[u["id"]]])
            if self.fail_roles:
                return httpx.Response(500)
            names = {x["name"] for x in body}
            f = self.roles[u["id"]].update if r.method == "POST" else self.roles[u["id"]].difference_update  # fmt: skip
            f(names)
        elif r.method == "GET":
            return httpx.Response(200, json=[] if len(parts) > 2 else u)
        elif r.method == "PUT" and len(parts) == 2:
            u.update(body)
        elif r.method == "DELETE":
            del self.users[u["id"]]
        return httpx.Response(204)


@pytest.fixture
def ctl(pg_urls: Any, tenant: Any) -> Any:
    tid, _ = tenant
    fake = FakeKeycloak()
    kc = Keycloak("http://kc/auth", "s", httpx.Client(transport=httpx.MockTransport(fake)))
    app = platform_app.create_app(create_engine(pg_urls[0]), kc)
    app.state.signing_key = lambda *_: KEY.public_key()
    return TestClient(app, raise_server_exceptions=False), tid, fake, pg_urls[0]


def adm(tid: Any, sub: str = "boss") -> dict[str, str]:
    return h(token(tid, ["admin"], sub=sub))


def op(tid: Any) -> dict[str, str]:
    return h(token(tid, ["platform-admin"], sub="operator"))


PERSON = {
    "username": "ravi",
    "email": "ravi@acme.test",
    "first_name": "Ravi",
    "last_name": "K",
    "roles": ["analyst", "approver"],
}


def test_admin_adds_a_person_who_must_set_password_and_mfa(ctl: Any) -> None:
    c, tid, kc, own = ctl
    r = c.post("/api/team", json=PERSON, headers=adm(tid))
    assert r.status_code == 201 and len(r.json()["temporary_password"]) > 20
    u = kc.users[r.json()["id"]]
    assert u["attributes"] == {"tenant_id": [str(tid)]}
    assert u["credentials"][0]["temporary"] and u["requiredActions"] == ["CONFIGURE_TOTP"]
    row = c.get("/api/team", headers=adm(tid)).json()[0]
    assert row["roles"] == ["analyst", "approver"] and "temporary_password" not in row
    assert c.post("/api/team", json=PERSON, headers=adm(tid)).status_code == 409
    with create_engine(own).connect() as x:
        log = str(
            x.execute(
                text("SELECT action,detail FROM audit_log WHERE tenant_id=:t"), {"t": tid}
            ).all()
        )
    assert "user.created" in log and r.json()["temporary_password"] not in log


def test_a_failed_role_assignment_leaves_no_account(ctl: Any) -> None:
    c, tid, kc, _ = ctl
    kc.fail_roles = True
    assert c.post("/api/team", json=PERSON, headers=adm(tid)).status_code == 500
    assert kc.users == {}


def test_an_admin_cannot_see_or_touch_another_customers_people(ctl: Any) -> None:
    c, tid, kc, own = ctl
    other = admin.create_tenant(f"b-{uuid4().hex[:6]}", None, own)
    victim = kc.add(other, "victim", "admin")
    assert c.get("/api/team", headers=adm(tid)).json() == []
    for what in ("disable", "enable", "reset-password", "reset-mfa"):
        assert c.post(f"/api/team/{victim}/{what}", headers=adm(tid)).status_code == 404
    r = c.post(f"/api/team/{victim}/roles", json={"roles": ["read-only"]}, headers=adm(tid))
    assert r.status_code == 404
    assert kc.users[victim]["enabled"] and kc.roles[victim] == {"admin"}
    assert not [x for x in kc.log if x.startswith(("PUT", "DELETE"))]


def test_no_way_up_to_platform_operator(ctl: Any) -> None:
    c, tid, kc, _ = ctl
    boss = kc.add(tid, "oper", "admin", "platform-admin")  # an operator inside the same tenant
    assert c.post(f"/api/team/{boss}/reset-password", headers=adm(tid)).status_code == 403
    bad = {**PERSON, "roles": ["platform-admin"]}
    assert c.post("/api/team", json=bad, headers=adm(tid)).status_code == 422
    mate = kc.add(tid, "mate", "analyst")
    r = c.post(f"/api/team/{mate}/roles", json={"roles": ["platform-admin"]}, headers=adm(tid))
    assert r.status_code == 422 and kc.roles[mate] == {"analyst"}
    for path in ("tenants", "health", "failed-alerts"):
        assert c.get(f"/api/platform/{path}", headers=adm(tid)).status_code == 403
    assert c.post("/api/platform/backup", headers=adm(tid)).status_code == 403


def test_only_admins_with_a_real_session_manage_people(ctl: Any) -> None:
    c, tid, *_ = ctl
    for role in ("analyst", "approver", "auditor", "read-only", "platform-admin"):
        assert c.get("/api/team", headers=h(token(tid, [role]))).status_code == 403
    assert c.get("/api/team").status_code == 401
    assert c.get("/api/team", headers={"Authorization": "ApiKey sk.a.b.c"}).status_code == 401
    assert c.get("/api/team", headers=h(token(tid, ["admin"], aud="x"))).status_code == 401
    assert c.get("/api/team", headers=h(token(uuid4(), ["admin"]))).status_code == 403


def test_roles_disable_and_not_yourself(ctl: Any) -> None:
    c, tid, kc, _ = ctl
    me, mate = kc.add(tid, "me", "admin"), kc.add(tid, "mate", "analyst")
    r = c.post(f"/api/team/{mate}/roles", json={"roles": ["auditor"]}, headers=adm(tid, me))
    assert r.status_code == 200 and kc.roles[mate] == {"auditor"}
    assert c.post(f"/api/team/{mate}/disable", headers=adm(tid, me)).status_code == 200
    assert kc.users[mate]["enabled"] is False and f"POST /users/{mate}/logout" in kc.log
    assert kc.users[mate]["attributes"]["tenant_id"] == [str(tid)]  # the update kept the tenant
    for what in ("disable", "reset-password"):
        assert c.post(f"/api/team/{me}/{what}", headers=adm(tid, me)).status_code == 409


def test_operator_creates_and_retires_a_customer(ctl: Any) -> None:
    c, tid, kc, own = ctl
    name = f"Globex {uuid4().hex[:5]}"
    body = {"name": name, "admin": {**PERSON, "username": "gadmin", "roles": ["admin"]}}
    r = c.post("/api/platform/tenants", json=body, headers=op(tid))
    assert r.status_code == 201
    new = r.json()["id"]
    assert [u["username"] for u in c.get("/api/team", headers=adm(new)).json()] == ["gadmin"]
    assert c.post("/api/platform/tenants", json=body, headers=op(tid)).status_code == 409
    url = f"/api/platform/tenants/{new}/status"
    wrong = {"status": "suspended", "confirm_name": "nope"}
    assert c.post(url, json=wrong, headers=op(tid)).status_code == 422
    right = {"status": "suspended", "confirm_name": name}
    assert c.post(url, json=right, headers=op(tid)).status_code == 200
    assert c.get("/api/team", headers=adm(new)).status_code == 403  # suspended
    rows = {t["name"]: t for t in c.get("/api/platform/tenants", headers=op(tid)).json()}
    assert rows[name]["status"] == "suspended" and rows[name]["alerts_30d"] == 0
    with create_engine(own).connect() as x:
        mine = x.execute(text("SELECT name FROM tenants WHERE id=:i"), {"i": tid}).scalar()
    r = c.post(
        f"/api/platform/tenants/{tid}/status",
        json={"status": "deleted", "confirm_name": mine},
        headers=op(tid),
    )
    assert r.status_code == 409


def test_a_taken_username_creates_no_customer(ctl: Any) -> None:
    c, tid, kc, _ = ctl
    kc.add(tid, "ravi")
    before = len(c.get("/api/platform/tenants", headers=op(tid)).json())
    r = c.post(
        "/api/platform/tenants",
        json={"name": f"N {uuid4().hex[:5]}", "admin": {**PERSON, "roles": ["admin"]}},
        headers=op(tid),
    )
    assert r.status_code == 409
    assert len(c.get("/api/platform/tenants", headers=op(tid)).json()) == before


def test_backup_request_and_status(ctl: Any, tmp_path: Any, monkeypatch: Any) -> None:
    c, tid, *_ = ctl
    monkeypatch.setattr(platform_app, "OPS", tmp_path / "missing")
    assert c.post("/api/platform/backup", headers=op(tid)).status_code == 503
    monkeypatch.setattr(platform_app, "OPS", tmp_path)
    assert c.post("/api/platform/backup", headers=op(tid)).status_code == 202
    assert (tmp_path / "request").exists() and platform_app._backup()["running"]


def test_audit_verification_finds_a_tampered_row(ctl: Any) -> None:
    c, tid, kc, own = ctl
    c.post("/api/team", json=PERSON, headers=adm(tid))
    r = c.post("/api/platform/verify-audit", headers=op(tid)).json()
    assert r["rows"] >= 1 and not [b for b in r["broken"] if str(tid) in b]
    with create_engine(own).begin() as x:
        x.execute(
            text(
                "UPDATE audit_log SET detail=jsonb_build_object('x',1) WHERE tenant_id=:t AND action='user.created'"
            ),
            {"t": tid},
        )
    broken = c.post("/api/platform/verify-audit", headers=op(tid)).json()["broken"]
    assert [b for b in broken if str(tid) in b]
    with create_engine(own).begin() as x:  # leave no broken chain for other tests
        x.execute(text("DELETE FROM audit_log WHERE tenant_id=:t"), {"t": tid})
