# Reality ledger

Rule: "real" means it ran against a real backend and the command below reproduces it. Last updated: end of Phase 9 (branch `phase-9-reality`).

Real-service tests need WSL Docker. Start services, then export the env vars shown.

| Module | Status | How proven (re-run) | Evidence |
|---|---|---|---|
| Postgres RLS, tenant isolation | real | `cd apps/api && python -m uv run pytest -q tests/test_api.py` | test output |
| Keycloak login + RBAC | real | compose stack; `scripts/loadtest.py` and `scripts/ingest_e2e.py` use real tokens; 401 without token | docs/evidence/ingest-e2e.txt |
| Audit hash chain | real: writers serialised by advisory lock (a 40-writer test reproduced the fork before the fix), verifier shipped, survives backup/restore | `pytest tests/test_audit_chain.py`; `python -m secops_api.verify_audit <admin-url>` | docs/evidence/backup-drill.txt |
| Backup, destroy, restore drill | **real** | `wsl bash scripts/backup_restore_drill.sh` (compose up) | docs/evidence/backup-drill.txt: counts equal, 43 audit rows, 0 broken |
| Load test | **real**, one API worker, WSL VM | `python scripts/loadtest.py 2000 20` | docs/evidence/loadtest-raised-limits.json: 55.7 rps, p50 343 ms, p95 530, p99 675, 0 errors. Default limits: docs/evidence/loadtest-default-limits.json (394 of 600 got 429, as designed) |
| Dependency audit | real, clean | pip-audit, pnpm audit | docs/evidence/pip-audit.txt, npm-audit.txt |
| OPA decisions | real | `pytest tests/test_control.py`; opa test | - |
| Temporal workflow | real | `pytest tests/test_response.py` | - |
| Neo4j | **real and in the live path**: API graph (blast radius, tiers) is served from Neo4j in compose | `NEO4J_URL=bolt://localhost:7687 NEO4J_PASSWORD=dev-neo4j-pass pytest tests/test_graph.py`; API runs with SECOPS_NEO4J_URL | - |
| NATS JetStream | **real and in the live path**: `POST /api/v1/ingest/{source}` -> NATS -> worker -> OCSF -> Postgres; failures retry 3x then park in DLQ stream; DLQ replay | `NATS_URL=nats://localhost:4222 pytest tests/test_nats_real.py`; `python scripts/ingest_e2e.py` | docs/evidence/ingest-e2e.txt |
| Object Lock | **real, but on SeaweedFS, not MinIO** (MinIO images cannot be pulled here). Delete of a locked object is refused by the server | `S3_ENDPOINT=http://localhost:8333 pytest tests/test_response.py -k object_lock` | passed |
| Langfuse | **real sink** (v2, in compose). A generation sent through `LangfuseTrace` is found via its API. NOT yet in a live LLM path because no model call runs in the API yet (Phase 10) | `LANGFUSE_HOST=http://localhost:3100 LANGFUSE_PK=pk-lf-dev-secops LANGFUSE_SK=sk-lf-dev-secops pytest tests/test_langfuse_real.py` | passed |
| AI model | **mock** (needs an API key, Phase 10). The triage gateway is not called by the API yet | - | - |
| Eval metrics | mock backend; not a statement about model quality | `python -m secops_api.agents.eval` | - |
| SIEM / EDR / ticketing / intel connectors | mock | - | - |
| Velociraptor | mock (stub) | - | - |
| Workbench UI + a11y | real | `cd apps/web && pnpm test:e2e` | 8/8 earlier run |
| Rate limit | real, configurable, observed under load | `pytest tests/test_quota.py`; default-limits load test | see load test |
| GitHub Actions | **real, green** (api, fs-scan, infra) with real OPA, Temporal, Neo4j, NATS, SeaweedFS, gitleaks, Trivy, pip-audit | https://github.com/sivasuriya3s-data/SecOps-Agent/actions/runs/49124578644 | CI had never run before; it failed 4 times on real config bugs (bad trivy tag, no Temporal service, OPA bound to localhost) and each was fixed, no gate weakened |
| Helm / Terraform | lint/validate only | - | - |
