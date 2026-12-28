"""per-tenant connectors, asset inventory, case ownership, self-service settings and API keys

Revision ID: 0008
"""

from alembic import op

revision = "0008"
down_revision = "0007"
TENANT = "NULLIF(current_setting('app.tenant_id', true), '')::uuid"
INDEXES = {
    "ix_cases_queue": "cases (tenant_id, status, severity DESC, created_at DESC)",
    "ix_cases_host": "cases (tenant_id, host, created_at DESC)",
    "ix_cases_external": "cases (tenant_id, (coalesce(alert->>'external_id', alert->>'wazuh_id')))",
    "ix_timeline_case": "case_timeline (case_id, id)",
    "ix_actions_case": "actions (case_id, created_at)",
    "ix_actions_status": "actions (tenant_id, status)",
    "ix_audit_tenant_seq": "audit_log (tenant_id, seq DESC)",
}


def upgrade() -> None:
    op.execute("""CREATE TABLE connectors (
        tenant_id uuid NOT NULL REFERENCES tenants(id), kind text NOT NULL, vendor text NOT NULL,
        config jsonb NOT NULL DEFAULT '{}', secret_enc text NOT NULL DEFAULT '',
        last_ok boolean, last_error text, last_test_at timestamptz,
        updated_by text NOT NULL, updated_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, kind))""")
    # Source of truth for the inventory; the graph is a projection that can be rebuilt from it.
    op.execute("""CREATE TABLE assets (
        tenant_id uuid NOT NULL REFERENCES tenants(id), name text NOT NULL,
        kind text NOT NULL DEFAULT 'host', tier int NOT NULL CHECK (tier BETWEEN 0 AND 3),
        depends_on jsonb NOT NULL DEFAULT '[]', PRIMARY KEY (tenant_id, name))""")
    for t in ("connectors", "assets"):
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY tenant_rows ON {t} USING (tenant_id = {TENANT}) "
            f"WITH CHECK (tenant_id = {TENANT})"
        )
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {t} TO secops_app")
    op.execute("ALTER TABLE cases ADD COLUMN assignee text")
    op.execute("ALTER TABLE cases ADD COLUMN alert_count int NOT NULL DEFAULT 1")
    # A tenant admin manages their own settings and keys. Status, name and purge stay owner-only.
    op.execute(
        f"CREATE POLICY tenant_config ON tenants FOR UPDATE USING (id = {TENANT}) "
        f"WITH CHECK (id = {TENANT})"
    )
    op.execute("GRANT UPDATE (config) ON tenants TO secops_app")
    op.execute("GRANT INSERT, UPDATE (revoked_at) ON api_keys TO secops_app")
    for name, on in INDEXES.items():
        op.execute(f"CREATE INDEX {name} ON {on}")


def downgrade() -> None:
    for name in INDEXES:
        op.execute(f"DROP INDEX {name}")
    op.execute("REVOKE INSERT, UPDATE (revoked_at) ON api_keys FROM secops_app")
    op.execute("REVOKE UPDATE (config) ON tenants FROM secops_app")
    op.execute("DROP POLICY tenant_config ON tenants")
    op.execute("ALTER TABLE cases DROP COLUMN alert_count")
    op.execute("ALTER TABLE cases DROP COLUMN assignee")
    op.execute("DROP TABLE assets")
    op.execute("DROP TABLE connectors")
