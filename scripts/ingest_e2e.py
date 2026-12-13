"""Real path check: API -> NATS -> worker -> Postgres. Needs the compose stack."""
import time

import httpx

tok = httpx.post("http://localhost:8180/realms/secops/protocol/openid-connect/token", data={"grant_type": "password", "client_id": "secops-web", "username": "analyst", "password": "analyst"}).json()["access_token"]
H = {"Authorization": f"Bearer {tok}"}
raw = {"ts": 1700000000, "host": "web-1", "user": "alice", "src_ip": "10.0.0.5", "msg": "login ok"}
u = "http://localhost:8000/api/v1/ingest/siem"
print("good ->", httpx.post(u, json={"raw": raw}, headers=H).status_code)
print("bad  ->", httpx.post(u, json={"raw": {"weird": 1}}, headers=H).status_code)
print("no token ->", httpx.post(u, json={"raw": raw}).status_code)
time.sleep(12)
