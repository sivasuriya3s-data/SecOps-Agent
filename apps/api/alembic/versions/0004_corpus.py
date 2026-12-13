"""RAG corpus (pgvector). tenant_id NULL = shared approved corpus (Sigma, ATT&CK).

Revision ID: 0004
"""

from alembic import op

revision = "0004"
down_revision = "0003"
TENANT = "NULLIF(current_setting('app.tenant_id', true), '')::uuid"


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS vector")
    op.execute("""CREATE TABLE corpus_docs (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        tenant_id uuid REFERENCES tenants(id), corpus text NOT NULL, doc_id text NOT NULL,
        body text NOT NULL, approved boolean NOT NULL DEFAULT false, embedding vector(256) NOT NULL)""")
    op.execute("ALTER TABLE corpus_docs ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE corpus_docs FORCE ROW LEVEL SECURITY")
    # Shared docs are readable by all tenants; tenant docs (SOPs) only by their tenant.
    op.execute(
        f"CREATE POLICY read_rows ON corpus_docs FOR SELECT "
        f"USING (tenant_id IS NULL OR tenant_id = {TENANT})"
    )
    op.execute(
        f"CREATE POLICY write_rows ON corpus_docs FOR INSERT WITH CHECK (tenant_id = {TENANT})"
    )
    op.execute("GRANT SELECT, INSERT ON corpus_docs TO secops_app")


def downgrade() -> None:
    op.execute("DROP TABLE corpus_docs")
