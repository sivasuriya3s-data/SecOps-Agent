# Reality ledger

Rule: "real" means it ran against a real backend and the command below reproduces it. Last updated: start of Phase 9 (branch `phase-9-reality`).

Real-service tests need WSL Docker. Start services, then export the env vars shown.

| Module | Status | How proven (re-run) | Evidence |
|---|---|---|---|
| Postgres RLS, tenant isolation | real | `cd apps/api && python -m uv run pytest -q tests/test_api.py` (embedded Postgres) | test output |
| Keycloak login + RBAC | real (manual run) | compose stack, curl with real tokens; not in CI | none saved yet |
| Audit hash chain | real (in-DB), no verifier tool, restore not yet proven | `pytest tests/test_api.py` | - |
| OPA decisions | real | `docker run openpolicyagent/opa test /policy`; `pytest tests/test_control.py` | - |
| Temporal workflow (approve, saga rollback) | real | `pytest tests/test_response.py` (starts Temporal in WSL) | - |
| Neo4j graph adapter | **real (Phase 9)** | `docker run -d -p 7687:7687 -e NEO4J_AUTH=neo4j/dev-neo4j-pass neo4j:5`; `NEO4J_URL=bolt://localhost:7687 NEO4J_PASSWORD=dev-neo4j-pass pytest tests/test_graph.py` | 3 passed 2026-12-13 |
| NATS JetStream publish + consume | **real (Phase 9)**, adapter only | `docker run -d -p 4222:4222 nats:2 -js`; `NATS_URL=nats://localhost:4222 pytest tests/test_nats_real.py` | passed |
| Pipeline using NATS / Neo4j in the live API path | mock | API still wires InMemoryBus and InMemoryGraph (`main.py _wire_services`) | not done |
| Evidence manifests + custody chain | real (Postgres) | `pytest tests/test_response.py` | - |
| Object Lock (WORM) | **mock** | FakeObjectStore only. MinIO images cannot be pulled here (Docker Hub denies, quay 401) | blocked, see below |
| AI model | **mock** | HeuristicBackend. No API key present | - |
| Eval metrics (P 0.786 / R 1.0 / FPR 0.191) | mock backend, 40-ish synthetic cases | `python -m secops_api.agents.eval` | not evidence of model quality |
| Langfuse | mock (env vars only) | image `ghcr.io/langfuse/langfuse:3` pulls; not wired | - |
| SIEM / EDR / ticketing / intel connectors | mock | FakeSiem, FakeEdr, FakeTicketing, FakeOpenCTI; HTTP clients tested with MockTransport only | - |
| Velociraptor | mock (stub) | - | - |
| Workbench UI + a11y | real | `cd apps/web && pnpm test:e2e` against compose stack | 8/8 earlier run |
| Web in Compose | real | `docker compose --profile demo up -d --build` | pages 200 |
| Rate limit | unit-tested only | `pytest tests/test_quota.py` | - |
| Backup drill, load test, pip-audit | unverified (never run) | `scripts/backup_restore_drill.sh`, `scripts/loadtest.py` | - |
| GitHub Actions | unverified | not seen green | - |
| Helm / Terraform | lint/validate only, never deployed | - | - |
