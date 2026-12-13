"""tenants, audit_log, row-level security

Revision ID: 0001
"""

from alembic import op

revision = "0001"
down_revision = None

TENANT = "NULLIF(current_setting('app.tenant_id', true), '')::uuid"


def upgrade() -> None:
    op.execute("""
        CREATE TABLE tenants (
            id uuid PRIMARY KEY,
            name varchar(200) NOT NULL UNIQUE
        )""")
    op.execute("""
        CREATE TABLE audit_log (
            id uuid PRIMARY KEY,
            seq bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
            tenant_id uuid NOT NULL REFERENCES tenants(id),
            actor varchar(200) NOT NULL,
            action varchar(200) NOT NULL,
            detail jsonb NOT NULL DEFAULT '{}',
            prev_hash varchar(64) NOT NULL,
            hash varchar(64) NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now()
        )""")
    op.execute("CREATE INDEX ix_audit_log_tenant_id ON audit_log (tenant_id)")
    for t in ("tenants", "audit_log"):
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY tenant_self ON tenants FOR SELECT USING (id = {TENANT})")
    op.execute(f"""CREATE POLICY tenant_rows ON audit_log
                   USING (tenant_id = {TENANT}) WITH CHECK (tenant_id = {TENANT})""")
    # Append-only for the app role: no UPDATE or DELETE.
    op.execute("GRANT SELECT ON tenants TO secops_app")
    op.execute("GRANT SELECT, INSERT ON audit_log TO secops_app")


def downgrade() -> None:
    op.execute("DROP TABLE audit_log")
    op.execute("DROP TABLE tenants")
