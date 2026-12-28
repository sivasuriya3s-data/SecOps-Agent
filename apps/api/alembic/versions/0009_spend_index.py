"""index for the monthly spend total, read before every paid triage

Revision ID: 0009
"""

from alembic import op

revision = "0009"
down_revision = "0008"


def upgrade() -> None:
    op.execute("CREATE INDEX ix_cases_updated ON cases (tenant_id, updated_at)")


def downgrade() -> None:
    op.execute("DROP INDEX ix_cases_updated")
