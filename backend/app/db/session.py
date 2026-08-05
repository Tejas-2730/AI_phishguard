"""
PhishGuard – Database Session Factory
=======================================
Creates the async SQLAlchemy engine and session factory.
Provides get_async_session() as a FastAPI dependency generator.

Architecture decisions:
  - asyncpg driver: native async PostgreSQL driver, fastest available.
  - pool_pre_ping=True: sends a lightweight "SELECT 1" before each
    connection checkout to detect stale connections. Adds ~0.1 ms
    overhead per request but prevents "connection closed" errors after
    database restarts or cloud provider connection timeouts.
  - pool_recycle=3600: recycles connections older than 1 hour.
    AWS RDS/Aurora silently closes idle connections at the 30-minute
    mark; recycling prevents "server closed the connection" errors.
  - expire_on_commit=False: keeps ORM attributes accessible after
    session.commit(). Without this, accessing user.id after commit
    triggers a lazy-load, which fails in async context.
  - autoflush=False: explicit flushes give better control in tests
    and prevent unintended DB writes inside query loops.
"""

from __future__ import annotations

from collections.abc import AsyncGenerator

from sqlalchemy import event
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.core.config import get_settings

settings = get_settings()

# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------

is_sqlite = settings.database_url_str.startswith("sqlite")

engine_kwargs = {
    "pool_pre_ping": True,
    "echo": settings.DATABASE_ECHO,
}
if not is_sqlite:
    engine_kwargs["pool_size"] = settings.DATABASE_POOL_SIZE
    engine_kwargs["max_overflow"] = settings.DATABASE_MAX_OVERFLOW
    engine_kwargs["pool_recycle"] = 3600

engine = create_async_engine(
    settings.database_url_str,
    **engine_kwargs
)

# ---------------------------------------------------------------------------
# SQLite compatibility shims
# ---------------------------------------------------------------------------
# The ORM models use PostgreSQL-oriented server defaults (text("now()"),
# text("gen_random_uuid()")). SQLite does not ship these functions, so every
# INSERT would fail with "unknown function: now()". We register portable
# implementations on each connection so the same models work on SQLite (dev)
# and PostgreSQL (production).

if is_sqlite:
    import uuid
    from datetime import datetime, timezone

    @event.listens_for(engine.sync_engine, "connect")
    def _register_sqlite_functions(dbapi_connection, _connection_record):
        # NOTE: sqlite3 UDFs must return one of (int, float, str, bytes, None).
        # Returning a datetime object raises "user-defined function raised
        # exception", so we return the ISO-8601 string SQLAlchemy expects.
        try:
            # Return a naive UTC string so SQLAlchemy's SQLite DATETIME type
            # parses it identically to how PostgreSQL round-trips timestamps.
            dbapi_connection.create_function(
                "now", 0, lambda: datetime.now(timezone.utc).replace(tzinfo=None).isoformat(sep=" ")
            )
        except Exception:
            pass  # already registered or non-sqlite driver
        try:
            # CRITICAL: return uuid4().hex (32 chars, NO dashes). SQLAlchemy's
            # postgresql.UUID(as_uuid=True) type binds and compares UUID values
            # on SQLite as hex-without-dashes (CHAR(32)). If the server default
            # returns a dashed string, a row created via server_default can
            # never be found again by ORM lookups (which bind hex) — the
            # pipeline then re-creates the row with an explicit id, leaving
            # zombie 'processing' duplicates behind. Hex keeps every INSERT,
            # SELECT and UPDATE consistent on SQLite.
            dbapi_connection.create_function(
                "gen_random_uuid", 0, lambda: uuid.uuid4().hex
            )
        except Exception:
            pass  # already registered or non-sqlite driver

# ---------------------------------------------------------------------------
# Session factory
# ---------------------------------------------------------------------------

AsyncSessionFactory = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autoflush=False,
    autocommit=False,
)


# ---------------------------------------------------------------------------
# FastAPI dependency
# ---------------------------------------------------------------------------

async def get_async_session() -> AsyncGenerator[AsyncSession, None]:
    """
    Yield one AsyncSession per request.

    The session is committed if no exception was raised, then closed.
    On exception the transaction is rolled back before closing.

    Usage in endpoints:
        async def endpoint(db: Annotated[AsyncSession, Depends(get_async_session)]):
            result = await db.execute(select(User))
    """
    async with AsyncSessionFactory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()
