from __future__ import annotations

import os
from collections.abc import Generator
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker


class Base(DeclarativeBase):
    pass


# Overridable via PHISHGUARD_SOC_DB so a demo deployment can point the
# enterprise SOC at a separate database file (see scripts/seed_demo.py).
# The `or` guard treats an empty env var the same as unset (Path("") would
# otherwise resolve to the current directory).
DATABASE_PATH = Path(
    os.environ.get("PHISHGUARD_SOC_DB")
    or str(Path(__file__).resolve().parents[2] / "phishguard.db")
)
DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
DATABASE_URL = f"sqlite+pysqlite:///{DATABASE_PATH.as_posix()}"

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False},
    future=True,
)

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    import src.database.models  # noqa: F401
    import src.database.models_soc  # noqa: F401

    Base.metadata.create_all(bind=engine)