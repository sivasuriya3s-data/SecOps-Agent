"""End-to-end engine throughput: post alerts over HTTPS, wait until every one is a triaged case.
Creates its own throwaway customer. Run on the server, from deploy/production:

  docker compose run --rm -T -v "$PWD/../../scripts:/s:ro" --network secops-prod_front \
    --entrypoint python admin /s/bench_alerts.py 2000

Reports what one server did with rule-based triage. A language model adds its own response time."""

import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import uuid4

from secops_api import admin

N, BATCH, API = int(sys.argv[1]) if len(sys.argv) > 1 else 2000, 50, "http://api:8000/api/v1"
tid = admin.create_tenant(f"bench-{uuid4().hex[:8]}", {"correlation_minutes": 0})
send, read = (admin.issue_key(tid, n, [n], 1) for n in ("ingest", "read-only"))


def call(path: str, key: str, body: object = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    req = Request(API + path, data, {"Authorization": f"ApiKey {key}", "Content-Type": "application/json"})
    while True:
        try:
            return json.load(urlopen(req, timeout=30))
        except HTTPError as e:
            if e.code != 429:
                raise
            time.sleep(0.2)


def batch(i: int) -> None:
    call("/alerts", send, {"alerts": [
        {"title": f"Bench {i + j}", "severity": 1 + j % 4, "host": f"bench-{i + j}", "external_id": str(i + j),
         "events": ["powershell -enc SQBFAFgA" if j % 2 else "veeam backup-agent job"]}
        for j in range(min(BATCH, N - i))]})


t0 = time.perf_counter()
with ThreadPoolExecutor(4) as ex:
    list(ex.map(batch, range(0, N, BATCH)))
accepted = time.perf_counter() - t0
done, last_change = 0, time.perf_counter()
while done < N:
    time.sleep(0.5)
    now = call("/metrics", read)["stages"]["triaged"]
    if now != done:
        done, last_change = now, time.perf_counter()
    if time.perf_counter() - last_change > 30:
        print(f"STALLED at {done} of {N}")
        break
total = time.perf_counter() - t0
print(json.dumps({"alerts": N, "accepted_per_s": round(N / accepted), "processed": done, "end_to_end_s": round(total, 1), "processed_per_s": round(done / total)}))
admin.set_status(tid, "deleted")
sys.exit(done != N)
