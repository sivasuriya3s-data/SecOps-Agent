"""hunts and hunt templates (RLS)

Revision ID: 0006
"""

from alembic import op

revision = "0006"
down_revision = "0005"
TENANT = "NULLIF(current_setting('app.tenant_id', true), '')::uuid"


def upgrade() -> None:
    op.execute("""CREATE TABLE hunt_templates (
        id uuid PRIMARY KEY, tenant_id uuid NOT NULL REFERENCES tenants(id),
        name text NOT NULL, ioc_type text NOT NULL, sigma text NOT NULL, query text NOT NULL,
        status text NOT NULL, author text NOT NULL, approved_by text,
        updated_at timestamptz NOT NULL DEFAULT now())""")
    op.execute("""CREATE TABLE hunts (
        id uuid PRIMARY KEY, tenant_id uuid NOT NULL REFERENCES tenants(id),
        trigger text NOT NULL, indicator jsonb NOT NULL, status text NOT NULL,
        queries jsonb NOT NULL DEFAULT '[]', hits int NOT NULL DEFAULT 0,
        case_ids jsonb NOT NULL DEFAULT '[]', note text,
        created_at timestamptz NOT NULL DEFAULT now())""")
    for t, grants in (("hunt_templates", "SELECT, INSERT, UPDATE"), ("hunts", "SELECT, INSERT")):
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY tenant_rows ON {t} USING (tenant_id = {TENANT}) "
            f"WITH CHECK (tenant_id = {TENANT})"
        )
        op.execute(f"GRANT {grants} ON {t} TO secops_app")


def downgrade() -> None:
    op.execute("DROP TABLE hunts")
    op.execute("DROP TABLE hunt_templates")
