# Operations runbook

## Tenant onboarding
1. Create tenant row and Keycloak group; set `tenant_id` claim mapper.
2. Seed templates (`hunt.core.seed_templates`) and detections (candidate, then approve by a second person).
3. Import CMDB with tiers (Tier 0 assets must be present, unknown assets are treated as Tier 0).
4. Run the demo alert and confirm audit, case and approval flow.

## Upgrade and migration
1. Back up (see drill). 2. `alembic upgrade head` runs as the `migrate` job before API rollout. 3. Roll API. 4. Check `/readyz`. Migrations are forward-only; rollback = restore.

## Backup / restore / DR
Run `scripts/backup_restore_drill.sh` against the compose stack. It dumps, restores into a scratch DB and compares row counts. Targets (proposed): RPO 15 min with WAL archiving, RTO 1 h. WAL archiving is not configured in this repo.

## Secrets rotation
Rotate DB role passwords, the Keycloak client secret and any connector tokens in OpenBao, then restart pods. The API does not read OpenBao yet, so today these are environment variables.

## Incident: OPA down
Agents fail closed (deny). Humans can still approve only if OPA answers. Restore OPA; no data is lost.

## Chaos notes (not executed)
Kill OPA, kill Redis, delay Postgres. Expected: deny-by-default, 503 on `/readyz`, no partial actions (each action has its own transaction and a recorded outcome).
