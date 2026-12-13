import os

from sqlalchemy import create_engine

from alembic import context

# Migrations run as the table owner (not secops_app) so they can create tables and policies.
url = os.environ["SECOPS_MIGRATION_URL"]
with create_engine(url).connect() as conn:
    context.configure(connection=conn)
    with context.begin_transaction():
        context.run_migrations()
