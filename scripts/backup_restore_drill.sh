#!/usr/bin/env bash
# Real drill against the compose stack (run from WSL): dump -> destroy -> restore -> verify.
# Verifies row counts and every tenant's audit hash chain. Prints one result line per check.
set -euo pipefail
PG=${PG:-secops-postgres-1}; NET=${NET:-secops_default}; IMG=${IMG:-secops-api}
q() { docker exec "$PG" psql -U postgres -d "${2:-secops}" -tAc "$1"; }
chain() { docker run --rm --network "$NET" "$IMG" python -m secops_api.verify_audit \
  "postgresql+psycopg://postgres:dev-postgres-superuser@postgres:5432/secops"; }
T="audit_log cases evidence_custody events"
declare -A before
for t in $T; do before[$t]=$(q "SELECT count(*) FROM $t"); done
echo "before: $(for t in $T; do echo -n "$t=${before[$t]} "; done)"
chain
docker exec "$PG" pg_dump -U postgres -Fc secops -f /tmp/drill.dump
echo "BACKUP ok"
docker stop "${API:-secops-api-1}" "${WORKER:-secops-worker-1}" >/dev/null  # writers off during the drill
q "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='secops' AND pid<>pg_backend_pid()" postgres >/dev/null
q "DROP DATABASE secops" postgres; echo "DESTROYED"
q "CREATE DATABASE secops" postgres
docker exec "$PG" pg_restore -U postgres --no-owner -d secops /tmp/drill.dump
echo "RESTORED"
for t in $T; do
  a=$(q "SELECT count(*) FROM $t"); [ "$a" = "${before[$t]}" ] && echo "OK   $t $a" || { echo "FAIL $t ${before[$t]} != $a"; exit 1; }
done
chain
docker start "${API:-secops-api-1}" "${WORKER:-secops-worker-1}" >/dev/null
echo "DRILL PASSED"
