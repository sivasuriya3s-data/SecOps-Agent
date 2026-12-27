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
| AI model path | **code ready, never run against a real model.** LiteLLM backend has timeout, one retry, fallback to the small model, models and prefix from env, key from `ANTHROPIC_API_KEY` only. Fallback logic tested with a fake litellm. No key available here | `python -m secops_api.agents.eval --real` (exits with an error if the key is missing; never falls back to the stand-in) | none: `docs/evidence/eval-real-model.md` does not exist |
| Eval set | 120 seeded synthetic alerts incl. injections hidden in event text, command line, user field and rule title. Building it exposed two real bugs, fixed: the guard ignored user/title/host, and the `net user ... /add` rule never matched when a password was present | `python -m secops_api.agents.eval` (stand-in backend: P 0.786 R 1.0 FPR 0.231, 0 injections missed; thresholds unchanged) | - |
| Real-model targets | defined (P>=0.9, R>=0.95, FPR<=0.1, 0 injections missed), unmeasured | scheduled workflow `eval-real.yml` (needs repo secret ANTHROPIC_API_KEY) | - |
| Investigator grounding | real: cited evidence ids must exist in the alert or the output is rejected; MITRE ids limited to retrieved docs | `pytest tests/test_agents.py` | - |
| Prompt versions | recorded in `prompts.VERSIONS`; scores are written to the real-model report when it runs | - | - |
| Per-tenant budgets / cost per incident | real logic, measured only on the stand-in | `pytest tests/test_agents.py` | - |
| SIEM + EDR = Wazuh (real manager 4.12 + real agent on a Debian lab host) | **real** | `deploy/lab` up; `WAZUH_API_URL=https://localhost:55000 LAB_EXEC="wsl docker exec" pytest tests/test_wazuh_real.py` | passed: real FIM alert read and converted; real isolate/release (egress blocked, manager link kept, then restored) |
| Attack -> incident, no mock in the path | **real** | `python scripts/lab_attack_to_case.py` (lab + compose profiles demo,lab up) | docs/evidence/attack-to-case.txt. The "attack" is a hand-run emulation of cron persistence (T1053.003) plus a staged downloader, NOT Atomic Red Team or Caldera |
| Containment through approval, verified, rolled back | **real**, 21 s | `python scripts/lab_full_flow.py` | docs/evidence/full-flow.txt: case opened, OPA said needs_approval (blast radius), approver approved, firewall rule present and egress blocked, rollback, egress restored. The proposal is made for every level>=5 alert; **triage, investigation and evidence collection are not in this flow yet** |
| Ticketing connector (Jira/ServiceNow/Fake) | mock / MockTransport only | - | no real ticketing system stood up (GLPI/Zammad not done) |
| Threat-intel (OpenCTI) | mock | - | not stood up: OpenCTI needs Elasticsearch + RabbitMQ + MinIO, more than this 7.8 GB VM holds beside Wazuh |
| Velociraptor / forensics | mock (stub) | - | not stood up; no official image pullable here, only an unofficial one |
| Workbench UI + a11y | real | `cd apps/web && pnpm test:e2e` | 8/8 earlier run |
| Rate limit | real, configurable, observed under load | `pytest tests/test_quota.py`; default-limits load test | see load test |
| GitHub Actions | **real, green** (api, fs-scan, infra) with real OPA, Temporal, Neo4j, NATS, SeaweedFS, gitleaks, Trivy, pip-audit | https://github.com/sivasuriya3s-data/SecOps-Agent/actions/runs/49124578644 | CI had never run before; it failed 4 times on real config bugs (bad trivy tag, no Temporal service, OPA bound to localhost) and each was fixed, no gate weakened |
| Helm / Terraform | lint/validate only | - | - |
| Triage in the live flow | real code, **stand-in model** (heuristic) unless ANTHROPIC_API_KEY is set; backend named in the case timeline. A model failure escalates, never closes | `pytest tests/test_failure_paths.py` | 3 runs of `lab_full_flow.py`, docs/evidence/full-flow.txt |
| Failure paths | tested: approver rejects (nothing runs, audited, second reject 409); policy engine down = deny; EDR unreachable = action marked failed; model outage = escalate; benign alert closed with no proposal; duplicate alert = one case | `pytest tests/test_failure_paths.py` (real OPA) | passed. **Not tested:** Temporal worker restart mid-workflow on the live path; connector-down for the shipper; proactive hunt (needs OpenCTI) |
| Role matrix | real: 13 routes x 5 roles + no token, plus tenant A cannot read tenant B | `pytest tests/test_rbac_matrix.py` | 15 passed |
| Signed audit export | real: chain re-verified on export, HMAC-SHA256 over the body (shared-secret signature, not a public-key one) | `pytest tests/test_rbac_matrix.py -k signed` | passed |
| SAST | bandit medium+: one high finding (TLS verification off in the Wazuh client), fixed; clean after | `uv run --with bandit bandit -r src -ll` | docs/evidence/sast-bandit.txt |
| DAST (OWASP ZAP api-scan, unauthenticated, 118 passive/active rules) | 0 FAIL, 2 WARN (missing X-Content-Type-Options and Cross-Origin-Resource-Policy headers) -> fixed with a middleware and a test; **not rescanned after the fix**. Unauthenticated, so protected routes only answered 401: no authenticated fuzzing | `docker run ghcr.io/zaproxy/zaproxy:stable zap-api-scan.py -t http://localhost:8000/openapi.json -f openapi` | docs/evidence/dast-zap.md |
| Tenant lifecycle (create/suspend/resume/delete via admin CLI, audit kept, purge date scheduled) | **real** (purge job not built; owner-DB CLI, no API) | `uv run pytest tests/test_tenant_lifecycle.py` | test output |
| API keys (scoped, rotate, revoke, expiry, cross-tenant replay refused, suspended tenant refused) | **real** (rotation has no overlap window) | `uv run pytest tests/test_tenant_lifecycle.py` | test output |
| Per-tenant feature flag `auto_propose`, usage report | **real** (usage not billed or exported) | `uv run pytest tests/test_tenant_flags.py` | test output |
| SBOM (anchore/sbom-action in CI, uploaded artifact) | **unverified** until CI runs; Cosign signing not configured | CI run on `phase-13-enterprise` | - |
| Workbench UI v2: overview with live pipeline counts and agent activity feed, incident queue with filters, incident page with reasoning path, rollback and approve/reject, audit trail with signed export, integrations status, Ctrl+K palette | **real** against the live stack (13/13 e2e incl. axe WCAG 2.2 AA scans) | `make workbench`, then the Playwright container run in `docs/evidence/e2e-workbench.txt` | `docs/evidence/e2e-workbench.txt`, `docs/screenshots/` |
| `/metrics` stages, `/activity`, `/integrations` (connector mode reported as real / stand-in / off), audit list with time and detail | **real** | `uv run pytest tests/test_workbench.py` | test output |
| Integrations in `make workbench` mode: SIEM search, ticketing, EDR and the language model are stand-ins | **mock** (labelled in the UI); Wazuh EDR is real only with `make stack` (sets `WAZUH_URL`) | - | - |
| SSO per tenant, Grafana dashboards/alerts, Helm on k3d, rolling upgrade, pod kill | **not built / not run** | - | - |
| `make demo`, DEMO.md | parts run (flow script 3/3); the single command was NOT run from a clean machine | `make demo` | docs/DEMO.md |
| Measured results vs manual baseline | **not done**: no manual baseline exists. Only platform timings (2 to 3 s alert to case) are published | - | docs/DEMO.md |
| Video, deck, diagram set, one-pager | **not made** | - | - |
