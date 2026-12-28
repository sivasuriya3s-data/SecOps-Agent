"""Verify every tenant's audit hash chain. Usage: python -m secops_api.verify_audit <admin-db-url>
Needs a role that can read all tenants (the app role is RLS-scoped, so it cannot)."""

import hashlib
import json
import sys
from collections.abc import Iterable
from typing import Any

from sqlalchemy import Engine, create_engine, text

GENESIS = "0" * 64


def verify(url: str = "", eng: Engine | None = None) -> tuple[int, list[str]]:
    with (eng or create_engine(url)).connect() as c:
        rows = c.execution_options(stream_results=True, yield_per=2000).execute(
            text(
                "SELECT tenant_id, seq, actor, action, detail, prev_hash, hash "
                "FROM audit_log ORDER BY tenant_id, seq"
            )
        )
        return _check(rows)


def _check(rows: Iterable[Any]) -> tuple[int, list[str]]:
    n = 0
    bad: list[str] = []
    last: dict[object, str] = {}
    for t, seq, actor, action, detail, prev, h in rows:
        n += 1
        want_prev = last.get(t, GENESIS)
        payload = json.dumps([prev, str(t), actor, action, detail], sort_keys=True)
        if prev != want_prev or hashlib.sha256(payload.encode()).hexdigest() != h:
            bad.append(f"tenant {t} seq {seq}")
        last[t] = h
    return n, bad


if __name__ == "__main__":
    n, bad = verify(sys.argv[1])
    print(f"audit rows={n} broken={len(bad)} {bad[:5]}")
    sys.exit(1 if bad else 0)
