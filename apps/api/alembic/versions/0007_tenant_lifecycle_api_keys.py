"""tenant status/config/retention and scoped API keys (RLS)

Revision ID: 0007
"""

from alembic import op

revision = "0007"
down_revision = "0006"
TENANT = "NULLIF(current_setting('app.tenant_id', true), '')::uuid"


def upgrade() -> None:
    op.execute("ALTER TABLE tenants ADD COLUMN status text NOT NULL DEFAULT 'active'")
    op.execute("ALTER TABLE tenants ADD COLUMN config jsonb NOT NULL DEFAULT '{}'")
    op.execute("ALTER TABLE tenants ADD COLUMN purge_after timestamptz")
    op.execute("""CREATE TABLE api_keys (
        id uuid PRIMARY KEY, tenant_id uuid NOT NULL REFERENCES tenants(id),
        name text NOT NULL, key_hash text NOT NULL, scopes jsonb NOT NULL,
        expires_at timestamptz NOT NULL, revoked_at timestamptz,
        created_at timestamptz NOT NULL DEFAULT now())""")
    op.execute("ALTER TABLE api_keys ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE api_keys FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_rows ON api_keys USING (tenant_id = {TENANT}) "
        f"WITH CHECK (tenant_id = {TENANT})"
    )
    # The API can only read keys. Issuing, rotating and revoking happen in the admin CLI.
    op.execute("GRANT SELECT ON api_keys TO secops_app")


def downgrade() -> None:
    op.execute("DROP TABLE api_keys")
    for c in ("status", "config", "purge_after"):
        op.execute(f"ALTER TABLE tenants DROP COLUMN {c}")
