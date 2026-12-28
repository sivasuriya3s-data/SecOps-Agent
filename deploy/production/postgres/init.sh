#!/bin/bash
# Runs once, on an empty data volume. The app role has no BYPASSRLS, so tenant isolation holds.
set -euo pipefail
psql -v ON_ERROR_STOP=1 -U postgres -d postgres -v app="$APP_DB_PASSWORD" -v kc="$KEYCLOAK_DB_PASSWORD" <<'SQL'
CREATE ROLE secops_app LOGIN PASSWORD :'app';
CREATE ROLE keycloak LOGIN PASSWORD :'kc';
CREATE DATABASE keycloak OWNER keycloak;
REVOKE CONNECT ON DATABASE keycloak, secops FROM PUBLIC;
GRANT CONNECT ON DATABASE secops TO secops_app;
SQL
