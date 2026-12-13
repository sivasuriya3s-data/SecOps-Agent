# Progress

## 2026-12-13 Phase 0 (planning)
- Done: skill check, task_plan.md, findings.md, docs/ARCHITECTURE.md, docs/DECISIONS.md, docs/ROADMAP.md.
- Not started: any code, git init, Docker.
- Next: wait for "go" on Phase 1 and answers to open questions in findings.md.
- Risks: stack weight on a Windows dev box; scope of 8 phases; Phase 4 eval thresholds unagreed.

## 2026-12-13 Phase 1 (branch phase-1-foundation)
- Built: apps/api (FastAPI, RLS migration, JWT auth + 5 roles, hash-chained audit log, problem+json errors, OTel + JSON logs with tenant_id, /healthz /readyz, /api/v1), Compose stack, Keycloak realm, Terraform/Helm skeletons, CI workflow.
- Verified here: 13 pytest tests pass (tenant isolation on real Postgres, RBAC matrix, token rejection), ruff and mypy clean.
- Verified in WSL Docker (2026-12-13): compose up healthy; Keycloak login for real users; RBAC over HTTP (auditor read 200 / write 403, analyst write 201, no token 401); traces in Tempo carry tenant_id; JSON log line carries tenant_id + trace_id; audit chain persists across restart; Trivy clean after apt upgrade in Dockerfile; terraform validate OK; helm lint OK; gitleaks clean.
- Ports remapped to avoid another project on this box: Keycloak 8180, Grafana 3300.
- Fixes found by running: Keycloak 26 needs firstName/lastName on demo users; base image had 9 fixable HIGH CVEs (apt upgrade).
- NOT verified: the GitHub Actions run itself (needs push to a PR); Grafana UI by eye.
- Note: WSL VM idles out between commands and stops containers; run the stack and checks in one wsl call.
- Skipped / shortcuts: no apps/web login shell (Phase 6); packages/core folded into apps/api; OpenBao is in Compose but the API does not read secrets from it yet; audit chain has no writer lock; architecture diagram not yet drawn with diagram-design.

## Phases 2-8 (autonomous run, branch `develop`)
- P2 ingest/OCSF/connectors/graph, P3 OPA policy + orchestrator, P4 agents + eval, P5 evidence/forensics/Temporal response, P6 Next.js workbench (8/8 Playwright + axe), P7 hunting/intel/narrator/learning loop, P8 hardening docs, tenant rate limit, CI additions, drill + load scripts.
- Last full backend run: 70 passed, 2 skipped (Neo4j, MinIO Object Lock). ruff + mypy clean.

## Not real / not verified
- Model accuracy (heuristic backend only), MinIO Object Lock, Neo4j, NATS, Velociraptor (stub), OpenCTI (mock transport), GitHub Actions run, Langfuse, OpenBao reads, backup drill and load test never executed, Cosign/Falco/Semgrep not set up.
- Skipped: marketing site, demo video, diagrams/anatomy figures, several optional skills.
