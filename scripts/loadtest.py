"""Load test against the running stack. Gets a real Keycloak token (dev realm), then hammers
GET /api/v1/cases (auth + RLS + DB) with N requests over W threads.
Usage: python scripts/loadtest.py [N=1000] [W=20]  -> prints p50/p95/p99, req/s, error rate (also JSON)."""

import json
import statistics
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import httpx

N = int(sys.argv[1]) if len(sys.argv) > 1 else 1000
W = int(sys.argv[2]) if len(sys.argv) > 2 else 20
KC, API = "http://localhost:8180", "http://localhost:8000"
tok = httpx.post(
    f"{KC}/realms/secops/protocol/openid-connect/token",
    data={"grant_type": "password", "client_id": "secops-web", "username": "analyst", "password": "analyst"},
).json()["access_token"]
H = {"Authorization": f"Bearer {tok}"}


def one(_: int) -> tuple[float, int]:
    t = time.perf_counter()
    try:
        code = httpx.get(f"{API}/api/v1/cases", headers=H, timeout=15).status_code
    except httpx.HTTPError:
        code = 0
    return time.perf_counter() - t, code


t0 = time.perf_counter()
with ThreadPoolExecutor(W) as ex:
    res = list(ex.map(one, range(N)))
wall = time.perf_counter() - t0
lat = sorted(r[0] * 1000 for r in res)
codes: dict[int, int] = {}
for _, c in res:
    codes[c] = codes.get(c, 0) + 1
pick = lambda q: lat[min(N - 1, int(N * q))]  # noqa: E731
out = {
    "requests": N, "workers": W, "wall_s": round(wall, 2), "rps": round(N / wall, 1),
    "p50_ms": round(statistics.median(lat), 1), "p95_ms": round(pick(0.95), 1), "p99_ms": round(pick(0.99), 1),
    "status_counts": codes,
}
print(json.dumps(out))
