# SecOps-Agent

Autonomous SecOps Platform: governed AI agents that triage, investigate and contain security incidents. Humans govern, machines execute.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/DECISIONS.md](docs/DECISIONS.md), [docs/ROADMAP.md](docs/ROADMAP.md).

## Run locally (Phase 1)

```
cd apps/api && uv sync && uv run pytest          # tests use an embedded Postgres, no Docker needed
docker compose -f deploy/compose/docker-compose.yml up --build   # full stack; Keycloak on :8180, API :8000, Grafana :3300
```

Demo logins (dev only): users `admin`, `analyst`, `approver`, `auditor`, `readonly` with the username as password, realm `secops`, client `secops-web`.
