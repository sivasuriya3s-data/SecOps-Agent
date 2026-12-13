"""Dev-only: create the demo tenant that the Keycloak demo users belong to."""

import os

from sqlalchemy import create_engine, text

with create_engine(os.environ["SECOPS_MIGRATION_URL"]).begin() as c:
    c.execute(
        text(
            "INSERT INTO tenants (id, name) VALUES "
            "('11111111-1111-1111-1111-111111111111', 'demo') ON CONFLICT DO NOTHING"
        )
    )
