# Findings

## Skill check (2026-12-13)
Available: superpowers:*, ponytail, planning-with-files, understand-anything, diagram-design, anatomy, obsidian:obsidian-markdown, prompt-master, unslop, copywriting, taste-skill, impeccable, hallmark, ui-ux-pro-max, gsap-skills, img2threejs, playwright-cli, hyperframes, claude-hud, skill-creator (anthropic-skills:skill-creator), awesome-design-md reference folder (~/.claude/reference/awesome-design-md/design-md/).

Missing: i-have-adhd (status reports use plain "answer first, short numbered steps" by hand), REA MCP (skip), brag and mem-search (progress.md + docs/ACHIEVEMENTS.md), securityaudit (threat model + SAST/DAST in CI + requesting-code-review), graphify (understand-anything).

## Open questions (blocking Phase 1 unless defaulted)
1. Dev machine is Windows 11 with PowerShell. Is Docker Desktop (WSL2) installed with ~16 GB RAM free? The full stack (Keycloak, Postgres, Neo4j, NATS, Temporal, OPA, MinIO, OpenBao, Redis, Langfuse) is heavy. Default: Phase 1 Compose starts only what Phase 1 needs (Keycloak, Postgres, Redis, OpenBao, OTel collector, Grafana); other services are added in the phase that uses them.
2. Git: folder is not a repo. Default: `git init`, work on feature branches via worktrees, one commit per phase end. Remote on GitHub? (CI is GitHub Actions.)
3. Package tooling. Default: `uv` (Python), `pnpm` (Node), Make/just not required (use a `Makefile` plus PowerShell-free scripts run in containers).
4. Cloud target for Terraform skeleton. Default: cloud-neutral modules with an AWS example; RBI work implies India-region residency, confirm.
5. Keycloak roles: admin, analyst, approver, auditor, read-only. Are these per tenant (Keycloak realm per tenant) or global roles plus tenant claim? Default: single realm, `tenant_id` claim, roles per tenant via groups. Realm-per-tenant does not scale past a few hundred tenants.
6. Tenant isolation test needs Postgres RLS; default is `SET LOCAL app.tenant_id` per transaction, app DB role without BYPASSRLS.
7. LLM access for Phase 4: is there an Anthropic API key to use for evals, or mock-only until then? Default: mock-only plus recorded fixtures; live calls opt-in.
8. Agreed eval thresholds for Phase 4 (precision/recall/FPR). Default proposal: precision >= 0.90, recall >= 0.85, FPR <= 5% on the synthetic set. Ask later, not now.
9. Naming: product/repo name? Default package namespace `secops`.

## Phase 1 proposed repo layout
```
secops-platform/
  apps/
    api/            FastAPI service (src/secops_api, alembic/, tests/)
    web/            Next.js Workbench (empty placeholder until Phase 6, login shell only)
  packages/
    core/           shared Python: tenant context, errors, logging, otel, settings
    contracts/      OpenAPI + JSON Schemas (generated, versioned)
  policy/           Rego + tests (empty until Phase 3, dir reserved)
  deploy/
    compose/        docker-compose.yml, keycloak realm export, otel + grafana config
    helm/secops/    chart skeleton
    terraform/      modules + envs skeletons
  docs/             ARCHITECTURE, DECISIONS, ROADMAP, diagrams/, runbooks/
  .github/workflows/ ci.yml (lint, types, test, build, trivy, gitleaks, pip-audit/npm audit)
  task_plan.md findings.md progress.md
```

## Phase 1 definition of done
1. `docker compose up` brings the stack healthy (`/healthz`, `/readyz` green, Compose healthchecks pass).
2. Login through Keycloak (OIDC code flow) returns a token; API validates JWT; five roles enforced by a RBAC dependency with a test per role.
3. Tenant model + Alembic migration; RLS on every tenant table; test proves tenant A cannot read or write tenant B (including via raw SQL with the app role) and that a missing tenant context returns zero rows.
4. Secrets read from OpenBao in dev; no secrets in repo (gitleaks clean).
5. OTel traces + structured JSON logs carry `tenant_id` and trace id; visible in Grafana.
6. API versioned under `/api/v1`; one error model (RFC 9457 problem+json) with tests.
7. CI green: ruff, mypy, pytest, eslint/tsc, build, Trivy (deps + image), gitleaks.
8. Terraform `validate` and `helm lint` pass on skeletons.
9. Architecture diagram in docs/diagrams; docs updated; commit; report.
