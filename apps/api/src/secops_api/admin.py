"""Tenant lifecycle and API keys. A CLI on purpose, not an HTTP API: it needs a database role that
can write across tenants, and the running API deliberately has no such role.

  python -m secops_api.admin create-tenant NAME [--config JSON]
  python -m secops_api.admin suspend|resume|delete TENANT_ID
  python -m secops_api.admin issue-key TENANT_ID NAME SCOPE[,SCOPE] [--days 90]
  python -m secops_api.admin rotate-key TENANT_ID KEY_ID   |   revoke-key TENANT_ID KEY_ID
  python -m secops_api.admin usage
  python -m secops_api.admin maintenance          daily: drop raw events past each tenant's retention
  python -m secops_api.admin purge-deleted --yes  erase tenants whose purge date has passed
  python -m secops_api.admin rebuild-graph        reload Neo4j from the assets table (after a restore)
Env: SECOPS_ADMIN_DATABASE_URL (owner role)."""

import argparse
import hashlib
import json
import os
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import create_engine, text

ROLES = {"admin", "analyst", "approver", "auditor", "read-only", "ingest"}
# New customers start careful: a person confirms every action until they decide otherwise.
NEW_TENANT = {"require_approval": True, "correlation_minutes": 30, "monthly_llm_budget_usd": 50}
DEFAULT_RETENTION_DAYS = 365


def _eng(url: str | None = None) -> Any:
    return create_engine(url or os.environ["SECOPS_ADMIN_DATABASE_URL"])


def _audit(c: Any, tid: UUID, actor: str, action: str, detail: dict[str, Any]) -> None:
    """Same hash chain as audit.record, written with the admin role."""
    c.execute(text("SELECT pg_advisory_xact_lock(hashtext(:t))"), {"t": str(tid)})
    prev = (
        c.execute(
            text("SELECT hash FROM audit_log WHERE tenant_id=:t ORDER BY seq DESC LIMIT 1"),
            {"t": tid},
        ).scalar()
        or "0" * 64
    )
    payload = json.dumps([prev, str(tid), actor, action, detail], sort_keys=True)
    c.execute(
        text(
            "INSERT INTO audit_log (id,tenant_id,actor,action,detail,prev_hash,hash) "
            "VALUES (:i,:t,:a,:ac,CAST(:d AS jsonb),:p,:h)"
        ),
        {
            "i": uuid4(), "t": tid, "a": actor, "ac": action, "d": json.dumps(detail),
            "p": prev, "h": hashlib.sha256(payload.encode()).hexdigest(),
        },
    )  # fmt: skip


def create_tenant(
    name: str,
    config: dict[str, Any] | None = None,
    url: str | None = None,
    tid: UUID | None = None,
    actor: str = "admin-cli",
    eng: Any = None,
) -> UUID:
    tid = tid or uuid4()
    with (eng or _eng(url)).begin() as c:
        c.execute(
            text("INSERT INTO tenants (id,name,config) VALUES (:i,:n,CAST(:c AS jsonb))"),
            {"i": tid, "n": name, "c": json.dumps({**NEW_TENANT, **(config or {})})},
        )
        _audit(c, tid, actor, "tenant.created", {"name": name})
    return tid


def set_status(
    tid: UUID, status: str, url: str | None = None, actor: str = "admin-cli", eng: Any = None
) -> None:
    if status not in ("active", "suspended", "deleted"):
        raise ValueError(status)
    with (eng or _eng(url)).begin() as c:
        # Deleting never removes audit or evidence: it stops access and schedules the purge.
        days = c.execute(
            text("SELECT coalesce((config->>'retention_days')::int, :d) FROM tenants WHERE id=:i"),
            {"i": tid, "d": DEFAULT_RETENTION_DAYS},
        ).scalar()
        purge = datetime.now(UTC) + timedelta(days=days) if status == "deleted" else None
        n = c.execute(
            text("UPDATE tenants SET status=:s, purge_after=:p WHERE id=:i"),
            {"s": status, "p": purge, "i": tid},
        ).rowcount
        if n != 1:
            raise KeyError(f"no tenant {tid}")
        _audit(c, tid, actor, f"tenant.{status}", {"purge_after": str(purge) if purge else None})


def issue_key(
    tid: UUID, name: str, scopes: list[str], days: int = 90, url: str | None = None
) -> str:
    """Returns the key once; only its hash is stored. Format: sk.<tenant>.<key id>.<secret>."""
    if not scopes or not set(scopes) <= ROLES:
        raise ValueError(f"scopes must be a non-empty subset of {sorted(ROLES)}")
    kid, secret = uuid4(), secrets.token_urlsafe(32)
    with _eng(url).begin() as c:
        c.execute(
            text(
                "INSERT INTO api_keys (id,tenant_id,name,key_hash,scopes,expires_at) "
                "VALUES (:i,:t,:n,:h,CAST(:s AS jsonb),:e)"
            ),
            {
                "i": kid, "t": tid, "n": name, "h": hashlib.sha256(secret.encode()).hexdigest(),
                "s": json.dumps(scopes), "e": datetime.now(UTC) + timedelta(days=days),
            },
        )  # fmt: skip
        _audit(
            c, tid, "admin-cli", "apikey.issued", {"key": str(kid), "name": name, "scopes": scopes}
        )
    return f"sk.{tid}.{kid}.{secret}"


def revoke_key(tid: UUID, kid: UUID, url: str | None = None) -> None:
    with _eng(url).begin() as c:
        n = c.execute(
            text(
                "UPDATE api_keys SET revoked_at=now() WHERE id=:k AND tenant_id=:t AND revoked_at IS NULL"
            ),
            {"k": kid, "t": tid},
        ).rowcount
        if n != 1:
            raise KeyError("no active key")
        _audit(c, tid, "admin-cli", "apikey.revoked", {"key": str(kid)})


def rotate_key(tid: UUID, kid: UUID, days: int = 90, url: str | None = None) -> str:
    """New key with the same scopes, old key revoked in the same step. shortcut: no overlap window;
    issue the new key first and revoke the old one later if a client needs time to switch."""
    with _eng(url).begin() as c:
        row = c.execute(
            text(
                "SELECT name,scopes FROM api_keys WHERE id=:k AND tenant_id=:t AND revoked_at IS NULL"
            ),
            {"k": kid, "t": tid},
        ).one()
    new = issue_key(tid, row[0], row[1], days, url)
    revoke_key(tid, kid, url)
    return new


def usage(url: str | None = None) -> list[dict[str, Any]]:
    with _eng(url).connect() as c:
        rows = c.execute(
            text(
                "SELECT t.id, t.name, t.status, "
                "(SELECT count(*) FROM cases x WHERE x.tenant_id=t.id) cases, "
                "(SELECT coalesce(sum(llm_cost_usd),0) FROM cases x WHERE x.tenant_id=t.id) llm_usd, "
                "(SELECT count(*) FROM audit_log a WHERE a.tenant_id=t.id) audit_events "
                "FROM tenants t ORDER BY t.name"
            )
        ).mappings()
        return [{**r, "id": str(r["id"]), "llm_usd": float(r["llm_usd"])} for r in rows]


def maintenance(url: str | None = None) -> int:
    """Raw events are the only table that grows without bound. Cases, evidence and audit stay."""
    with _eng(url).begin() as c:
        return int(
            c.execute(
                text(
                    "DELETE FROM events e USING tenants t WHERE t.id=e.tenant_id AND e.time < "
                    "now() - make_interval(days => coalesce((t.config->>'retention_days')::int, :d))"
                ),
                {"d": DEFAULT_RETENTION_DAYS},
            ).rowcount
        )


def purge_deleted(url: str | None = None) -> list[str]:
    """Erases everything a deleted tenant had, audit included, once its purge date has passed."""
    done = []
    with _eng(url).begin() as c:
        due = c.scalars(
            text("SELECT id FROM tenants WHERE status='deleted' AND purge_after < now() FOR UPDATE")
        ).all()
        tables = c.scalars(
            text(
                "SELECT table_name FROM information_schema.columns "
                "WHERE table_schema='public' AND column_name='tenant_id'"
            )
        ).all()
        for tid in due:
            # case_timeline and approvals point at cases and actions, so they go first.
            order = ["case_timeline", "approvals", "actions"]
            for t in [*order, *(x for x in tables if x not in order)]:
                c.execute(text(f'DELETE FROM "{t}" WHERE tenant_id=:t'), {"t": tid})  # noqa: S608
            c.execute(text("DELETE FROM tenants WHERE id=:t"), {"t": tid})
            done.append(str(tid))
    return done


def rebuild_graph(url: str | None = None) -> int:
    from .graph.store import Neo4jGraph

    g = Neo4jGraph(os.environ["NEO4J_URL"], "neo4j", os.environ["NEO4J_PASSWORD"])
    by_tenant: dict[str, list[dict[str, Any]]] = {}
    with _eng(url).connect() as c:
        for r in c.execute(
            text("SELECT tenant_id,name,kind,tier,depends_on FROM assets")
        ).mappings():
            row = {k: r[k] for k in ("name", "kind", "tier", "depends_on")}
            by_tenant.setdefault(str(r["tenant_id"]), []).append(row)
    for t, rows in by_tenant.items():
        g.replace(t, rows)
    return sum(map(len, by_tenant.values()))


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("create-tenant")
    s.add_argument("name")
    s.add_argument("--config", default="{}")  # noqa: E702
    for c in ("suspend", "resume", "delete"):
        sub.add_parser(c).add_argument("tenant")
    s = sub.add_parser("issue-key")
    [s.add_argument(a) for a in ("tenant", "name", "scopes")]
    s.add_argument("--days", type=int, default=90)  # noqa: E702
    for c in ("rotate-key", "revoke-key"):
        s = sub.add_parser(c)
        s.add_argument("tenant")
        s.add_argument("key")  # noqa: E702
    for c in ("usage", "maintenance", "rebuild-graph"):
        sub.add_parser(c)
    sub.add_parser("purge-deleted").add_argument("--yes", action="store_true", required=True)
    a = ap.parse_args()
    if a.cmd == "create-tenant":
        print(create_tenant(a.name, json.loads(a.config)))
    elif a.cmd in ("suspend", "resume", "delete"):
        set_status(
            UUID(a.tenant), {"suspend": "suspended", "resume": "active", "delete": "deleted"}[a.cmd]
        )
    elif a.cmd == "issue-key":
        print(issue_key(UUID(a.tenant), a.name, a.scopes.split(","), a.days))
    elif a.cmd == "rotate-key":
        print(rotate_key(UUID(a.tenant), UUID(a.key)))
    elif a.cmd == "revoke-key":
        revoke_key(UUID(a.tenant), UUID(a.key))
    elif a.cmd == "maintenance":
        print(f"removed {maintenance()} expired events")
    elif a.cmd == "purge-deleted":
        print(json.dumps({"purged": purge_deleted()}))
    elif a.cmd == "rebuild-graph":
        print(f"loaded {rebuild_graph()} assets")
    else:
        print(json.dumps(usage(), indent=2))


if __name__ == "__main__":
    main()
