from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError, ProgrammingError

from secops_api import audit
from secops_api.db import tenant_session


@pytest.fixture
def tenants(pg_urls: tuple[str, str]) -> tuple[object, object, object]:
    owner, app = pg_urls
    a, b = uuid4(), uuid4()
    oe = create_engine(owner)
    with oe.begin() as c:
        for t in (a, b):
            c.execute(
                text("INSERT INTO tenants (id, name) VALUES (:i, :n)"), {"i": t, "n": f"t-{t}"}
            )
    return a, b, create_engine(app)


def test_tenant_a_cannot_read_tenant_b(tenants):  # type: ignore[no-untyped-def]
    a, b, eng = tenants
    with tenant_session(a, eng) as s:
        audit.record(s, a, "alice", "secret.a")
    with tenant_session(b, eng) as s:
        audit.record(s, b, "bob", "secret.b")
    with tenant_session(a, eng) as s:
        rows = s.execute(text("SELECT action FROM audit_log")).scalars().all()
        assert rows == ["secret.a"]
        # Raw SQL asking for B explicitly still returns nothing.
        assert (
            s.execute(text("SELECT 1 FROM audit_log WHERE tenant_id = :b"), {"b": b}).first()
            is None
        )
        assert s.execute(text("SELECT count(*) FROM tenants")).scalar() == 1


def test_tenant_a_cannot_write_into_b(tenants):  # type: ignore[no-untyped-def]
    a, b, eng = tenants
    with pytest.raises((DBAPIError, ProgrammingError)), tenant_session(a, eng) as s:
        audit.record(s, b, "mallory", "forged")


def test_no_tenant_context_sees_nothing(tenants):  # type: ignore[no-untyped-def]
    a, _, eng = tenants
    with tenant_session(a, eng) as s:
        audit.record(s, a, "alice", "x")
    with eng.begin() as c:
        assert c.execute(text("SELECT count(*) FROM audit_log")).scalar() == 0
        assert c.execute(text("SELECT count(*) FROM tenants")).scalar() == 0


def test_audit_log_is_append_only(tenants):  # type: ignore[no-untyped-def]
    a, _, eng = tenants
    with tenant_session(a, eng) as s:
        audit.record(s, a, "alice", "x")
    for sql in ("UPDATE audit_log SET actor='x'", "DELETE FROM audit_log"):
        with pytest.raises(DBAPIError), tenant_session(a, eng) as s:
            s.execute(text(sql))


def test_audit_chain_links(tenants):  # type: ignore[no-untyped-def]
    a, _, eng = tenants
    with tenant_session(a, eng) as s:
        e1 = audit.record(s, a, "alice", "one")
        e2 = audit.record(s, a, "alice", "two")
        assert e1.prev_hash == audit.GENESIS and e2.prev_hash == e1.hash
