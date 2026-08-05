"""
PhishGuard – Synchronous DB helper for background tasks
=========================================================
Celery workers are synchronous; the FastAPI app uses async sessions. This
helper creates a short-lived synchronous engine + session per task from the
same ``PHISHGUARD_DATABASE_URL_SYNC`` used by Alembic (psycopg2 for
PostgreSQL, sqlite3 for local dev).

Every call site must use it as a context manager so the connection is always
returned to the pool:

    from app.tasks._db import sync_session
    with sync_session() as session:
        alert = session.get(Alert, alert_id)
"""

from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings

_settings = get_settings()

_engine = create_engine(
    _settings.DATABASE_URL_SYNC,
    pool_pre_ping=True,
    pool_recycle=3600,
    # Small pool: workers already cap concurrency via --concurrency.
    pool_size=4,
    max_overflow=4,
)

_SessionLocal = sessionmaker(bind=_engine, expire_on_commit=False, autoflush=False)


@contextmanager
def sync_session() -> Iterator[Session]:
    """Yield a synchronous ORM session, committing on success and always closing."""
    session = _SessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
