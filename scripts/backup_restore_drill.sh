#!/usr/bin/env bash
# Backup/restore drill: dump, restore into a scratch DB, compare row counts. Needs psql tools and PGURL.
set -euo pipefail
: "${PGURL:?set PGURL to an admin connection string, e.g. postgresql://postgres:pw@localhost:5432/secops}"
BASE="${PGURL%/*}"; DB="${PGURL##*/}"; SCRATCH="${DB}_drill"
pg_dump -Fc "$PGURL" -f /tmp/drill.dump
psql "$BASE/postgres" -c "DROP DATABASE IF EXISTS $SCRATCH" -c "CREATE DATABASE $SCRATCH"
pg_restore --no-owner -d "$BASE/$SCRATCH" /tmp/drill.dump
for t in audit_log cases evidence_custody; do
  a=$(psql -tA "$PGURL" -c "SELECT count(*) FROM $t" 2>/dev/null || echo n/a)
  b=$(psql -tA "$BASE/$SCRATCH" -c "SELECT count(*) FROM $t" 2>/dev/null || echo n/a)
  [ "$a" = "$b" ] && echo "OK   $t $a" || { echo "FAIL $t $a != $b"; exit 1; }
done
psql "$BASE/postgres" -c "DROP DATABASE $SCRATCH"
