"""Tiny load test: N concurrent GET /healthz; prints p50/p95 and error count.
Usage: python scripts/loadtest.py http://localhost:8000/healthz 500 20
shortcut: unauthenticated health path only; point it at an authenticated route with a token for real numbers."""

import statistics
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import httpx

url, n, workers = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])


def one(_: int) -> tuple[float, bool]:
    t = time.perf_counter()
    try:
        ok = httpx.get(url, timeout=10).status_code < 500
    except httpx.HTTPError:
        ok = False
    return time.perf_counter() - t, ok


with ThreadPoolExecutor(workers) as ex:
    res = list(ex.map(one, range(n)))
lat = sorted(r[0] for r in res)
print(f"n={n} errors={sum(not r[1] for r in res)} p50={statistics.median(lat)*1000:.0f}ms p95={lat[int(n*.95)-1]*1000:.0f}ms")
