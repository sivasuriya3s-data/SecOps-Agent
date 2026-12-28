"""Prometheus metrics, hand-written so there is no new dependency.

Served at /metrics on the API's private port only; the proxy never routes it, so it is reachable
from the monitoring containers and nowhere else. Counters are per process (one API replica).
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict

from fastapi import FastAPI, Request, Response

BUCKETS = (0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5)
_lock = threading.Lock()
_count: dict[tuple[str, str, str], int] = defaultdict(int)
_hist: dict[tuple[str, str], list[int]] = defaultdict(lambda: [0] * (len(BUCKETS) + 1))
_sum: dict[tuple[str, str], float] = defaultdict(float)
_started = time.time()


def _record(method: str, route: str, status: int, seconds: float) -> None:
    key = (method, route)
    with _lock:
        _count[(method, route, f"{status // 100}xx")] += 1
        _sum[key] += seconds
        h = _hist[key]
        for i, b in enumerate(BUCKETS):
            if seconds <= b:
                h[i] += 1
        h[-1] += 1  # +Inf


def render(extra: dict[str, int] | None = None) -> str:
    out = [
        "# TYPE secops_http_requests_total counter",
    ]
    with _lock:
        for (m, r, c), n in sorted(_count.items()):
            out.append(f'secops_http_requests_total{{method="{m}",route="{r}",code="{c}"}} {n}')
        out.append("# TYPE secops_http_request_seconds histogram")
        for (m, r), h in sorted(_hist.items()):
            lab = f'method="{m}",route="{r}"'
            for i, b in enumerate(BUCKETS):
                out.append(f'secops_http_request_seconds_bucket{{{lab},le="{b}"}} {h[i]}')
            out.append(f'secops_http_request_seconds_bucket{{{lab},le="+Inf"}} {h[-1]}')
            out.append(f"secops_http_request_seconds_sum{{{lab}}} {_sum[(m, r)]:.6f}")
            out.append(f"secops_http_request_seconds_count{{{lab}}} {h[-1]}")
    out.append("# TYPE secops_uptime_seconds gauge")
    out.append(f"secops_uptime_seconds {time.time() - _started:.0f}")
    for name, value in (extra or {}).items():
        out.append(f"# TYPE secops_queue_{name} gauge")
        out.append(f"secops_queue_{name} {value}")
    return "\n".join(out) + "\n"


def install(app: FastAPI) -> None:
    @app.middleware("http")
    async def measure(request: Request, call_next):  # type: ignore[no-untyped-def]
        t0 = time.perf_counter()
        response = await call_next(request)
        route = request.scope.get("route")
        # The route template, never the raw path: ids in paths would make unbounded labels.
        path = getattr(route, "path", "unmatched")
        if path != "/metrics":
            _record(request.method, path, response.status_code, time.perf_counter() - t0)
        return response

    @app.get("/metrics", include_in_schema=False)
    async def metrics(request: Request) -> Response:
        stats: dict[str, int] = {}
        bus = getattr(request.app.state, "bus", None)
        if bus is not None and hasattr(bus, "stats"):
            try:
                stats = await bus.stats()
            except Exception:  # the queue being down must not hide the other numbers
                stats = {}
        return Response(render(stats), media_type="text/plain; version=0.0.4")
