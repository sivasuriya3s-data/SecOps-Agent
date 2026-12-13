"""evidence chain of custody (append-only, RLS)

Revision ID: 0005
"""

from alembic import op

revision = "0005"
down_revision = "0004"
TENANT = "NULLIF(current_setting('app.tenant_id', true), '')::uuid"


def upgrade() -> None:
    op.execute("""CREATE TABLE evidence_custody (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        tenant_id uuid NOT NULL REFERENCES tenants(id), case_id text NOT NULL,
        item_key text NOT NULL, sha256 varchar(64) NOT NULL, event text NOT NULL,
        actor text NOT NULL, prev_hash varchar(64) NOT NULL, hash varchar(64) NOT NULL,
        at timestamptz NOT NULL DEFAULT now())""")
    op.execute("ALTER TABLE evidence_custody ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE evidence_custody FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_rows ON evidence_custody USING (tenant_id = {TENANT}) "
        f"WITH CHECK (tenant_id = {TENANT})"
    )
    op.execute("GRANT SELECT, INSERT ON evidence_custody TO secops_app")


def downgrade() -> None:
    op.execute("DROP TABLE evidence_custody")
