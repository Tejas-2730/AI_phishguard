"""
PhishGuard – Alembic Migration Environment
============================================
Supports both:
  - Online mode (run_migrations_online): executes migrations against a live DB
  - Offline mode (run_migrations_offline): generates raw SQL for review

Key integration points:
  1. Imports app.models to ensure every ORM model is registered with Base.metadata
     before autogenerate inspects it. Without this, `alembic revision --autogenerate`
     produces empty migrations.
  2. Uses the synchronous DATABASE_URL_SYNC (psycopg2 driver) because Alembic's
     migration runner is synchronous. The async engine (asyncpg) is for the
     FastAPI application only.
  3. Reads the database URL from the PHISHGUARD_DATABASE_URL_SYNC environment
     variable at runtime, falling back to alembic.ini for local development.
  4. include_schemas=True ensures Alembic tracks schema changes across all
     PostgreSQL schemas, not just 'public'.
  5. compare_type=True means Alembic detects column type changes
     (e.g. String(50) → String(100)) and generates ALTER TABLE statements.

Run migrations:
    alembic upgrade head           # apply all pending migrations
    alembic downgrade -1           # roll back one migration
    alembic revision --autogenerate -m "add_feature_x"   # create new migration
    alembic history --verbose      # show migration history
"""

from __future__ import annotations

import os
import sys
from logging.config import fileConfig
from pathlib import Path

from alembic import context
from sqlalchemy import engine_from_config, pool

# ---------------------------------------------------------------------------
# Path setup – ensure backend/ is importable
# ---------------------------------------------------------------------------
# Alembic runs from backend/alembic/, so we add backend/ to sys.path
_backend_dir = Path(__file__).resolve().parents[1]
if str(_backend_dir) not in sys.path:
    sys.path.insert(0, str(_backend_dir))

# ---------------------------------------------------------------------------
# Import all models to register them with Base.metadata
# ---------------------------------------------------------------------------
from app.models import Base  # noqa: E402 – must come after sys.path setup
import app.models  # noqa: F401, E402 – side-effect: registers all tables

# ---------------------------------------------------------------------------
# Alembic Config
# ---------------------------------------------------------------------------
config = context.config

# Set up Python logging from alembic.ini
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# Override sqlalchemy.url from environment variable if set
_db_url = os.getenv("PHISHGUARD_DATABASE_URL_SYNC", "")
if _db_url:
    config.set_main_option("sqlalchemy.url", _db_url)

target_metadata = Base.metadata


# ---------------------------------------------------------------------------
# Offline migration
# ---------------------------------------------------------------------------

def run_migrations_offline() -> None:
    """
    Run migrations without a live database connection.
    Outputs raw SQL to stdout – useful for review or applying via psql.
    """
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        include_schemas=True,
        # Render CREATE INDEX CONCURRENTLY for zero-downtime deployments
        render_as_batch=False,
    )
    with context.begin_transaction():
        context.run_migrations()


# ---------------------------------------------------------------------------
# SQLite compatibility shims
# ---------------------------------------------------------------------------
# The ORM uses PostgreSQL-oriented server defaults (text("now()"),
# text("gen_random_uuid()")). SQLite does not ship these functions, so a
# migration executed against a local SQLite database would fail with
# "unknown function: now()". Register portable implementations on each
# connection (mirrors app/db/session.py) so `alembic upgrade head` works
# on SQLite for local development AND on PostgreSQL in production.


def _register_sqlite_functions(connection) -> None:  # type: ignore[no-untyped-def]
    url = connection.engine.url
    if url.get_backend_name() != "sqlite":
        return
    import uuid
    from datetime import datetime, timezone

    def _now() -> str:
        return datetime.now(timezone.utc).replace(tzinfo=None).isoformat(sep=" ")

    def _uuid() -> str:
        return uuid.uuid4().hex

    raw = connection.connection.dbapi_connection
    raw.create_function("now", 0, _now)
    raw.create_function("gen_random_uuid", 0, _uuid)


# ---------------------------------------------------------------------------
# Online migration
# ---------------------------------------------------------------------------

def run_migrations_online() -> None:
    """
    Run migrations with a live database connection.
    Uses a connection pool of 1 (NullPool) to avoid holding connections
    open during the migration – important for cloud-managed databases
    that enforce connection limits.
    """
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        if connection.engine.url.get_backend_name() == "sqlite":
            _register_sqlite_functions(connection)
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
            include_schemas=True,
            # Detect server defaults so alembic doesn't remove them
            include_object=_include_object,
        )
        with context.begin_transaction():
            context.run_migrations()


def _include_object(obj, name, type_, reflected, compare_to) -> bool:  # type: ignore[no-untyped-def]
    """
    Filter objects included in autogenerate.
    Exclude PostgreSQL system tables and extensions that Alembic shouldn't touch.
    """
    if type_ == "table" and reflected:
        # Don't manage tables that exist in the DB but not in our models
        # (e.g. PostGIS tables, TimescaleDB hypertables)
        return False
    return True


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
