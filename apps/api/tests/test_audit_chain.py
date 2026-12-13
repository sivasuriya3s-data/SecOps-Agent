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
