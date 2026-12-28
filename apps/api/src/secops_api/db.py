from collections.abc import Iterator
from contextlib import contextmanager
from functools import lru_cache
from uuid import UUID

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.orm import Session

from .settings import get_settings


@lru_cache
def engine() -> Engine:
    return create_engine(
        get_settings().database_url, pool_pre_ping=True, pool_size=10, max_overflow=20
    )


@contextmanager
def tenant_session(tenant_id: UUID, eng: Engine | None = None) -> Iterator[Session]:
    """Every DB access goes through here. set_config(..., true) is transaction-local,
    so a pooled connection never carries one tenant's context into another request."""
    with Session(eng or engine()) as s, s.begin():
        s.execute(text("SELECT set_config('app.tenant_id', :t, true)"), {"t": str(tenant_id)})
        yield s
