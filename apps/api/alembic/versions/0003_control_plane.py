"""cases, timeline, detections, actions, approvals (all RLS)

Revision ID: 0003
"""

from alembic import op

revision = "0003"
down_revision = "0002"
TENANT = "NULLIF(current_setting('app.tenant_id', true), '')::uuid"
TABLES = {
    "cases": "SELECT, INSERT, UPDATE",
    "case_timeline": "SELECT, INSERT",
    "detections": "SELECT, INSERT, UPDATE",
    "actions": "SELECT, INSERT, UPDATE",
    "approvals": "SELECT, INSERT",
}


def upgrade() -> None:
    op.execute("""CREATE TABLE cases (
        id uuid PRIMARY KEY, tenant_id uuid NOT NULL REFERENCES tenants(id),
        title text NOT NULL, severity int NOT NULL, status text NOT NULL,
        confidence text NOT NULL, score real NOT NULL, host text,
        alert jsonb NOT NULL DEFAULT '{}', verdict jsonb,
        sla_due timestamptz NOT NULL, llm_cost_usd numeric NOT NULL DEFAULT 0,
        created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now())""")
    op.execute("""CREATE TABLE case_timeline (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        tenant_id uuid NOT NULL REFERENCES tenants(id), case_id uuid NOT NULL REFERENCES cases(id),
        at timestamptz NOT NULL DEFAULT now(), actor text NOT NULL, kind text NOT NULL,
        detail jsonb NOT NULL DEFAULT '{}')""")
    op.execute("""CREATE TABLE detections (
        id uuid PRIMARY KEY, tenant_id uuid NOT NULL REFERENCES tenants(id),
        name text NOT NULL, sigma text NOT NULL, status text NOT NULL, author text NOT NULL,
        approved_by text, hits int NOT NULL DEFAULT 0, false_positives int NOT NULL DEFAULT 0,
        updated_at timestamptz NOT NULL DEFAULT now())""")
    op.execute("""CREATE TABLE actions (
        id uuid PRIMARY KEY, tenant_id uuid NOT NULL REFERENCES tenants(id),
        case_id uuid REFERENCES cases(id), type text NOT NULL, target text NOT NULL,
        params jsonb NOT NULL DEFAULT '{}', requester text NOT NULL, status text NOT NULL,
        decision jsonb NOT NULL, rollback_of uuid,
        created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now())""")
    op.execute("""CREATE TABLE approvals (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        tenant_id uuid NOT NULL REFERENCES tenants(id), action_id uuid NOT NULL REFERENCES actions(id),
        approver text NOT NULL, roles jsonb NOT NULL, expires_at bigint NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now())""")
    for t, grants in TABLES.items():
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY tenant_rows ON {t} USING (tenant_id = {TENANT}) "
            f"WITH CHECK (tenant_id = {TENANT})"
        )
        op.execute(f"GRANT {grants} ON {t} TO secops_app")


def downgrade() -> None:
    for t in reversed(list(TABLES)):
        op.execute(f"DROP TABLE {t}")
