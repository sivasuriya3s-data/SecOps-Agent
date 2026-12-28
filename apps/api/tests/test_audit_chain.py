from concurrent.futures import ThreadPoolExecutor
from typing import Any

from secops_api import audit
from secops_api.db import tenant_session
from secops_api.verify_audit import verify


def test_concurrent_writers_do_not_fork_the_chain(pg_urls: tuple[str, str], tenant: Any) -> None:
    tid, eng = tenant

    def w(i: int) -> None:
        with tenant_session(tid, eng) as s:
            audit.record(s, tid, "u", "concurrent", {"i": i})

    with ThreadPoolExecutor(8) as ex:
        list(ex.map(w, range(40)))
    n, bad = verify(pg_urls[0])
    assert n >= 40 and bad == []


def test_batched_entries_form_the_same_valid_chain_in_the_same_order(tenant):  # type: ignore[no-untyped-def]
    from sqlalchemy import text

    from secops_api import audit
    from secops_api.db import tenant_session
    from secops_api.verify_audit import _check

    tid, eng = tenant
    with tenant_session(tid, eng) as s:
        audit.record(s, tid, "a", "first")
        with audit.deferred(s, tid):
            audit.record(s, tid, "b", "second", {"n": 1})
            audit.record(s, tid, "c", "third")
        audit.record(s, tid, "d", "fourth")
        rows = s.execute(
            text(
                "SELECT tenant_id, seq, actor, action, detail, prev_hash, hash "
                "FROM audit_log ORDER BY seq"
            )
        ).all()
    assert [r[3] for r in rows] == ["first", "second", "third", "fourth"]
    assert _check(rows) == (4, [])  # every prev_hash and hash recomputes


def test_a_failed_batched_block_writes_no_audit_entries(tenant):  # type: ignore[no-untyped-def]
    import pytest
    from sqlalchemy import text

    from secops_api import audit
    from secops_api.db import tenant_session

    tid, eng = tenant
    with pytest.raises(RuntimeError), tenant_session(tid, eng) as s, audit.deferred(s, tid):
        audit.record(s, tid, "a", "never written")
        raise RuntimeError("the work failed")
    with tenant_session(tid, eng) as s:
        assert s.execute(text("SELECT count(*) FROM audit_log")).scalar() == 0
