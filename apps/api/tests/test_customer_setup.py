"""What a customer sets up themselves, and what must stay impossible while they do it."""

import hashlib
import hmac
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import text
from test_api import h, token
from test_workbench import wb  # noqa: F401 - fixture

from secops_api import settings
from secops_api.connectors import registry
from secops_api.db import tenant_session
from secops_api.errors import ApiError

HOOK = {"url": "https://soar.example.com/hook", "signing_key": "s3cret-key"}


@pytest.fixture
def env(wb: Any, monkeypatch: pytest.MonkeyPatch) -> Any:  # noqa: F811
    monkeypatch.setenv("SECOPS_SECRET_KEY", "unit-test-key")
    settings.get_settings.cache_clear()
    real = registry.socket.getaddrinfo
    monkeypatch.setattr(
        registry.socket,
        "getaddrinfo",
        lambda host, *a, **k: real(FAKE_DNS.get(host, host), *a, **k),
    )
    yield wb
    settings.get_settings.cache_clear()


FAKE_DNS = {"soar.example.com": "93.184.216.34", "inside.example.com": "10.0.0.5"}


@pytest.fixture
def receiver(monkeypatch: pytest.MonkeyPatch) -> Any:
    """A real HTTP endpoint standing where the customer's SOAR would be."""

    class H(BaseHTTPRequestHandler):
        seen: list[tuple[dict[str, str], bytes]] = []
        code = 200

        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers["Content-Length"]))
            H.seen.append((dict(self.headers), body))
            self.send_response(H.code)
            self.end_headers()

        def log_message(self, *_: Any) -> None: ...

    H.seen, H.code = [], 200
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setattr(registry, "check_url", lambda _: None)  # loopback is refused otherwise
    yield H, f"http://127.0.0.1:{srv.server_port}/hook"
    srv.shutdown()


def adm(tid: Any) -> dict[str, str]:
    return h(token(tid, ["admin"]))


def save(c: Any, tid: Any, kind: str, vendor: str, values: dict[str, Any]) -> Any:
    return c.post(
        f"/api/v1/setup/connectors/{kind}",
        json={"vendor": vendor, "values": values},
        headers=adm(tid),
    )


def test_secrets_are_encrypted_and_never_come_back(env: Any) -> None:
    c, tid, *_ = env
    assert save(c, tid, "response", "webhook", HOOK).status_code == 200
    page = c.get("/api/v1/setup", headers=adm(tid))
    assert "soar.example.com" in page.text and "s3cret-key" not in page.text
    with tenant_session(tid) as s:
        row = s.execute(text("SELECT config::text, secret_enc FROM connectors")).one()
        assert "s3cret-key" not in row[0] + row[1]
        assert registry.load(s, "response").key == "s3cret-key"
    log = c.get("/api/v1/audit", headers=adm(tid)).text
    assert "connector.saved" in log and "s3cret-key" not in log


def test_blank_secret_is_kept_only_for_the_same_destination(env: Any) -> None:
    c, tid, *_ = env
    save(c, tid, "response", "webhook", HOOK)
    assert save(c, tid, "response", "webhook", {"url": HOOK["url"]}).status_code == 200
    # Pointing the stored secret at another server would leak it, so it must be typed again.
    moved = save(c, tid, "response", "webhook", {"url": "https://93.184.216.34/x"})
    assert moved.status_code == 422 and "required" in moved.json()["detail"]


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:8000/x",
        "http://169.254.169.254/latest/meta-data",
        "http://[::1]/x",
        "http://[::ffff:127.0.0.1]/x",
        "http://0.0.0.0/x",
        "http://postgres:5432/",
        "http://opa:8181/v1/policies",
        "https://inside.example.com/hook",
        "file:///etc/passwd",
        "https://user:pw@soar.example.com/",
    ],
)
def test_connectors_cannot_reach_this_server_or_its_network(env: Any, url: str) -> None:
    c, tid, *_ = env
    r = save(c, tid, "response", "webhook", {**HOOK, "url": url})
    assert r.status_code == 422, url


def test_private_addresses_need_the_operator_to_allow_them(
    env: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SECOPS_ALLOW_PRIVATE_CONNECTORS", "true")
    settings.get_settings.cache_clear()
    registry.check_url("https://inside.example.com/hook")
    with pytest.raises(ApiError):
        registry.check_url("http://127.0.0.1/")  # loopback stays refused


def test_only_a_signed_in_admin_can_change_setup(env: Any) -> None:
    c, tid, *_ = env
    for role in ("analyst", "approver", "auditor", "read-only"):
        assert c.get("/api/v1/setup", headers=h(token(tid, [role]))).status_code == 403
    made = c.post("/api/v1/setup/keys", json={"name": "k", "scope": "ingest"}, headers=adm(tid))
    key = {"Authorization": f"ApiKey {made.json()['key']}"}
    assert c.get("/api/v1/setup", headers=key).status_code == 403
    bad = c.post("/api/v1/setup/keys", json={"name": "k", "scope": "admin"}, headers=adm(tid))
    assert bad.status_code == 422


def test_ingest_key_can_send_alerts_and_nothing_else_then_dies_when_revoked(env: Any) -> None:
    c, tid, _, aid, _ = env
    made = c.post(
        "/api/v1/setup/keys", json={"name": "fw", "scope": "ingest"}, headers=adm(tid)
    ).json()
    key = {"Authorization": f"ApiKey {made['key']}"}
    alert = {"alerts": [{"title": "x", "severity": "high"}]}
    # 503: past the gate, and this test has no event bus.
    assert c.post("/api/v1/alerts", json=alert, headers=key).status_code == 503
    for path in ("/api/v1/cases", "/api/v1/metrics", "/api/v1/audit"):
        assert c.get(path, headers=key).status_code == 403
    assert c.post(f"/api/v1/approvals/{aid}/approve", headers=key).status_code == 403
    assert c.post(f"/api/v1/setup/keys/{made['id']}/revoke", headers=adm(tid)).status_code == 200
    assert c.post("/api/v1/alerts", json=alert, headers=key).status_code == 401
    assert made["key"].split(".")[-1] not in c.get("/api/v1/setup/keys", headers=adm(tid)).text


def test_an_api_key_can_never_approve(env: Any, pg_urls: Any) -> None:
    from secops_api import admin

    c, tid, _, aid, envm = env
    k = admin.issue_key(tid, "bot", ["approver", "admin"], 90, pg_urls[0])
    r = c.post(f"/api/v1/approvals/{aid}/approve", headers={"Authorization": f"ApiKey {k}"})
    assert r.status_code == 403 and envm.rebooted == []


@pytest.mark.parametrize(
    "bad",
    [
        {"title": "", "severity": 3},
        {"title": "x", "severity": 9},
        {"title": "x", "severity": 3, "source": "a.b>"},
        {"title": "x", "severity": 3, "iocs": {"hashes": ["not-a-hash"]}},
        {"title": "x", "severity": 3, "iocs": {"domains": ["http://evil.example/x"]}},
        {"title": "x", "severity": 3, "tenant": str(uuid4())},
    ],
)
def test_bad_alerts_are_refused_with_a_reason(env: Any, bad: dict[str, Any]) -> None:
    c, tid, *_ = env
    assert c.post("/api/v1/alerts", json={"alerts": [bad]}, headers=adm(tid)).status_code == 422


CSV = "name,kind,tier,depends_on\nweb-9,host,2,db-9\ndb-9,host,0,\n"


def test_asset_import_replaces_the_inventory_and_drives_policy(env: Any) -> None:
    c, tid, *_ = env
    r = c.post("/api/v1/setup/assets", json={"csv": CSV}, headers=adm(tid))
    assert r.json() == {"imported": 2}
    g = c.app.state.orch.graph
    assert g.tier(str(tid), "db-9") == 0 and g.neighbours(str(tid), "web-9") == ["db-9"]
    assert g.tier(str(tid), "web-1") is None  # not in the file, so it is unknown now
    rows = c.get("/api/v1/setup/assets", headers=h(token(tid, ["read-only"]))).json()
    assert [a["name"] for a in rows] == ["db-9", "web-9"]


@pytest.mark.parametrize(
    "csv,why",
    [
        ("host,tier\na,1\n", "first line"),
        ("name,tier\na,7\n", "Line 2"),
        ("name,tier\na,1\na,2\n", "twice"),
        ("name,tier,depends_on\na,1,ghost\n", "ghost"),
        ("name,tier\n", "No assets"),
        ('name,tier\n"<script>",1\n', "Line 2"),
    ],
)
def test_bad_inventory_changes_nothing_and_names_the_line(env: Any, csv: str, why: str) -> None:
    c, tid, *_ = env
    c.post("/api/v1/setup/assets", json={"csv": CSV}, headers=adm(tid))
    r = c.post("/api/v1/setup/assets", json={"csv": csv}, headers=adm(tid))
    assert r.status_code == 422 and why in r.json()["detail"]
    assert len(c.get("/api/v1/setup/assets", headers=adm(tid)).json()) == 2


def test_policy_settings_apply_and_are_audited(env: Any) -> None:
    c, tid, cid, *_ = env
    act = {"type": "isolate_host", "target": "web-1", "reason": "looks bad"}
    an = h(token(tid, ["analyst"]))
    body = {"require_approval": True, "blast_threshold": 3}
    assert c.post("/api/v1/setup/policy", json=body, headers=adm(tid)).status_code == 200
    r = c.post(f"/api/v1/cases/{cid}/actions", json=act, headers=an).json()
    assert r["status"] == "pending_approval" and "tenant_requires_approval" in r["reasons"]
    c.post("/api/v1/setup/policy", json={"require_approval": False}, headers=adm(tid))
    assert (
        c.post(f"/api/v1/cases/{cid}/actions", json=act, headers=an).json()["status"] == "executed"
    )
    assert "settings.policy_changed" in c.get("/api/v1/audit", headers=adm(tid)).text


def test_setup_is_tenant_scoped(env: Any, pg_urls: Any) -> None:
    from secops_api import admin

    c, tid, *_ = env
    save(c, tid, "response", "webhook", HOOK)
    c.post("/api/v1/setup/assets", json={"csv": CSV}, headers=adm(tid))
    other = admin.create_tenant(f"o-{uuid4().hex[:6]}", None, pg_urls[0])
    page = c.get("/api/v1/setup", headers=adm(other)).json()
    assert page["connectors"] == {} and page["assets"] == 0
    assert page["policy"]["require_approval"] is True  # new customers start careful
    c.post("/api/v1/setup/policy", json={"blast_threshold": 99}, headers=adm(other))
    assert c.get("/api/v1/setup", headers=adm(tid)).json()["policy"]["blast_threshold"] == 5


# --- response actions ---------------------------------------------------------------------------


def ask(c: Any, tid: Any, cid: Any, kind: str, target: str) -> Any:
    return c.post(
        f"/api/v1/cases/{cid}/actions",
        json={"type": kind, "target": target, "reason": "test"},
        headers=h(token(tid, ["analyst"])),
    ).json()


def test_nothing_connected_means_failed_never_executed(env: Any) -> None:
    c, tid, cid, *_ = env
    c.app.state.executor = None  # what a real customer has before connecting anything
    for kind, target in (("isolate_host", "web-1"), ("block_domain", "evil.example")):
        r = ask(c, tid, cid, kind, target)
        assert r["status"] == "failed", kind
    d = c.get(f"/api/v1/cases/{cid}", headers=adm(tid)).json()
    errs = [a["error"] for a in d["actions"] if a["status"] == "failed"]
    assert "no EDR is connected" in errs and any("no response connector" in e for e in errs)
    modes = {i["name"]: i["mode"] for i in c.get("/api/v1/integrations", headers=adm(tid)).json()}
    assert modes["EDR / containment"] == "off"


def test_signed_webhook_runs_and_undoes_an_action(env: Any, receiver: Any) -> None:
    c, tid, cid, *_ = env
    H, url = receiver
    save(c, tid, "response", "webhook", {**HOOK, "url": url})
    r = ask(c, tid, cid, "block_domain", "evil.example")
    assert r["status"] == "executed"
    head, body = H.seen[-1]
    want = hmac.new(
        b"s3cret-key", f"{head['X-SecOps-Timestamp']}.".encode() + body, hashlib.sha256
    ).hexdigest()
    assert head["X-SecOps-Signature"] == want
    sent = json.loads(body)
    assert (sent["op"], sent["type"], sent["target"]) == ("do", "block_domain", "evil.example")

    ap = h(token(tid, ["approver"], sub="boss"))
    H.code = 500  # their system refuses the undo: we must not claim it worked
    bad = c.post(f"/api/v1/approvals/{r['id']}/rollback", headers=ap)
    assert bad.status_code == 502 and "500" in bad.json()["detail"]
    H.code = 200
    assert c.post(f"/api/v1/approvals/{r['id']}/rollback", headers=ap).status_code == 200
    assert json.loads(H.seen[-1][1])["op"] == "undo"
    assert c.post(f"/api/v1/approvals/{r['id']}/rollback", headers=ap).status_code == 409


def test_webhook_refusal_and_redirect_are_failures(env: Any, receiver: Any) -> None:
    c, tid, cid, *_ = env
    H, url = receiver
    save(c, tid, "response", "webhook", {**HOOK, "url": url})
    for code in (302, 403):
        H.code = code
        assert ask(c, tid, cid, "block_domain", f"e{code}.example")["status"] == "failed"


def test_connection_test_reports_the_real_state(env: Any, receiver: Any) -> None:
    c, tid, *_ = env
    H, url = receiver
    save(c, tid, "response", "webhook", {**HOOK, "url": url})
    t = "/api/v1/setup/connectors/response/test"
    assert c.post(t, headers=adm(tid)).json() == {"ok": True, "error": None}
    H.code = 401
    assert "401" in c.post(t, headers=adm(tid)).json()["error"]
    modes = {i["name"]: i["mode"] for i in c.get("/api/v1/integrations", headers=adm(tid)).json()}
    assert modes["Response actions (block, revoke, patch)"] == "down"


def test_release_refused_by_the_edr_is_not_a_rollback(env: Any) -> None:
    c, tid, cid, *_ = env
    r = ask(c, tid, cid, "isolate_host", "web-1")
    assert r["status"] == "executed"
    c.app.state.executor.edr.release_host = lambda _: False
    ap = h(token(tid, ["approver"], sub="boss"))
    assert c.post(f"/api/v1/approvals/{r['id']}/rollback", headers=ap).status_code == 502
    d = c.get(f"/api/v1/cases/{cid}", headers=adm(tid)).json()
    assert [a["status"] for a in d["actions"] if a["id"] == r["id"]] == ["executed"]


# --- working a case -----------------------------------------------------------------------------


def test_analyst_takes_comments_and_closes_a_case(env: Any) -> None:
    c, tid, cid, aid, _ = env
    an = h(token(tid, ["analyst"], name="Asha R"))
    base = f"/api/v1/cases/{cid}"
    assert c.post(f"{base}/assign", headers=an).json() == {"assignee": "Asha R"}
    assert c.post(f"{base}/comments", json={"text": "called the user"}, headers=an).is_success
    done = {"outcome": "resolved", "note": "reimaged"}
    # A waiting action must be decided first, or it would be orphaned.
    assert c.post(f"{base}/close", json=done, headers=an).status_code == 409
    c.post(f"/api/v1/approvals/{aid}/reject", headers=h(token(tid, ["approver"])))
    assert c.post(f"{base}/close", json=done, headers=an).json() == {"status": "closed"}
    assert c.post(f"{base}/close", json=done, headers=an).status_code == 409
    assert (
        c.post(
            f"{base}/actions",
            json={"type": "patch", "target": "web-1", "reason": "x"},
            headers=an,
        ).status_code
        == 409
    )
    d = c.get(base, headers=an).json()
    assert d["case"]["assignee"] == "Asha R" and d["case"]["status"] == "closed"
    notes = [t["detail"].get("text") for t in d["timeline"]]
    assert "called the user" in notes and "reimaged" in notes
    ro = h(token(tid, ["read-only"]))
    assert c.post(f"{base}/comments", json={"text": "x"}, headers=ro).status_code == 403


def test_requester_cannot_approve_their_own_action(env: Any) -> None:
    c, tid, cid, _, envm = env
    both = h(token(tid, ["analyst", "approver"], sub="same-person"))
    r = c.post(
        f"/api/v1/cases/{cid}/actions",
        json={"type": "reboot", "target": "web-1", "reason": "x"},
        headers=both,
    ).json()
    assert r["status"] == "pending_approval"
    again = c.post(f"/api/v1/approvals/{r['id']}/approve", headers=both).json()
    assert again["status"] == "pending_approval" and envm.rebooted == []


def test_queue_filters_and_escapes_wildcards(env: Any) -> None:
    c, tid, cid, *_ = env
    a = adm(tid)

    def ids(q: str) -> list[str]:
        return [x["id"] for x in c.get(f"/api/v1/cases?{q}", headers=a).json()]

    assert ids("q=powershell") == [str(cid)] and ids("q=web-1&view=open") == [str(cid)]
    assert ids("q=%25") == [] and ids("q=_") == [] and ids("q=%5C") == []
    assert ids("view=closed") == [] and ids("severity=4") == [] and ids("offset=1") == []
    assert c.get("/api/v1/cases?limit=9999", headers=a).status_code == 422


def test_audit_page_shows_the_newest_entries(env: Any) -> None:
    from secops_api import audit

    c, tid, *_ = env
    with tenant_session(tid) as s:
        for i in range(205):
            audit.record(s, tid, "t", "filler", {"n": i})
        audit.record(s, tid, "t", "newest")
    page = c.get("/api/v1/audit", headers=adm(tid)).json()
    assert len(page) == 200 and page[-1]["action"] == "newest"
    older = c.get(f"/api/v1/audit?before={page[0]['seq']}", headers=adm(tid)).json()
    assert older and older[-1]["hash"] == page[0]["prev_hash"]


def test_an_administrator_without_the_approver_role_can_reject_but_not_approve(env: Any) -> None:
    c, tid, _, aid, envm = env
    boss = adm(tid)
    r = c.post(f"/api/v1/approvals/{aid}/approve", headers=boss)
    assert r.status_code == 403 and "Approver role" in r.json()["detail"]
    with tenant_session(tid) as s:  # no approval was recorded
        assert s.execute(text("SELECT count(*) FROM approvals")).scalar() == 0
    assert c.post(f"/api/v1/approvals/{aid}/reject", headers=boss).status_code == 200
    assert envm.rebooted == []
