"""events table with RLS

Revision ID: 0002
"""

from alembic import op

revision = "0002"
down_revision = "0001"
TENANT = "NULLIF(current_setting('app.tenant_id', true), '')::uuid"


def upgrade() -> None:
    op.execute("""CREATE TABLE events (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        tenant_id uuid NOT NULL REFERENCES tenants(id),
        class_name text NOT NULL, time timestamptz NOT NULL,
        host text, usr text, severity_id int NOT NULL DEFAULT 1, body jsonb NOT NULL)""")
    op.execute("CREATE INDEX ix_events_tenant_time ON events (tenant_id, time DESC)")
    op.execute("ALTER TABLE events ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE events FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_rows ON events USING (tenant_id = {TENANT}) "
        f"WITH CHECK (tenant_id = {TENANT})"
    )
    op.execute("GRANT SELECT, INSERT ON events TO secops_app")


def downgrade() -> None:
    op.execute("DROP TABLE events")
