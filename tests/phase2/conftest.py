"""
PhishGuard Phase 2 — pytest fixtures
=====================================
Isolated throwaway SQLite database (never touches the dev DB), a FastAPI
TestClient, seeded RBAC roles, and authenticated-header helpers.

The Phase 2 suite focuses on the enterprise features: security (MFA, API
keys, JWT blacklist, password policy), SOC endpoints, reports, and advanced
feature extraction — without triggering full network-bound analysis scans.
"""

from __future__ import annotations

import asyncio
import os
import sys
import time
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = PROJECT_ROOT / "backend"
for p in (PROJECT_ROOT, BACKEND_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

_TEST_DB = BACKEND_DIR / "test_phase2.db"
os.environ["PHISHGUARD_DATABASE_URL"] = f"sqlite+aiosqlite:///{_TEST_DB.as_posix()}"
os.environ["PHISHGUARD_DATABASE_URL_SYNC"] = f"sqlite:///{_TEST_DB.as_posix()}"
os.environ["PHISHGUARD_ENVIRONMENT"] = "development"
os.environ["PHISHGUARD_RATE_LIMIT_PER_MINUTE"] = "100000"
os.environ["PHISHGUARD_LOG_LEVEL"] = "WARNING"
os.environ["PHISHGUARD_SECRET_KEY"] = "phase2-test-secret-key-not-for-production"

_TEST_DB.unlink(missing_ok=True)

VALID_PASSWORD = "Phase2Test!Passw0rd"  # satisfies the enterprise policy


@pytest.fixture(scope="session")
def client():
    """FastAPI TestClient against an isolated DB with seeded roles."""
    from fastapi.testclient import TestClient

    from app.db.base import Base
    from app.db.session import AsyncSessionFactory, engine
    from app.models.user import Role

    async def _init() -> None:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        # Seed default RBAC roles (mirrors the alembic migration)
        async with AsyncSessionFactory() as db:
            for name, desc in (
                ("admin", "Full administrative access"),
                ("analyst", "Can scan URLs and view all results"),
                ("viewer", "Read-only access to own scan results"),
            ):
                existing = await db.execute(
                    __import__("sqlalchemy").select(Role).where(Role.name == name)
                )
                if existing.scalar_one_or_none() is None:
                    db.add(Role(name=name, description=desc))
            await db.commit()

    asyncio.run(_init())

    from main import app

    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


def _register_and_login(client, prefix: str = "p2") -> tuple[str, dict]:
    """Register a fresh user, login, return (email, headers)."""
    email = f"{prefix}.{int(time.time() * 1000)}@{prefix}.example.com"
    r = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": VALID_PASSWORD, "full_name": "Phase 2 Tester"},
    )
    assert r.status_code == 201, f"register failed: {r.text}"
    r = client.post("/api/v1/auth/login", json={"email": email, "password": VALID_PASSWORD})
    assert r.status_code == 200, f"login failed: {r.text}"
    body = r.json()
    return email, {"Authorization": f"Bearer {body['access_token']}"}


@pytest.fixture(scope="module")
def user_headers(client):
    """A normal (viewer) user's auth headers."""
    _, headers = _register_and_login(client, "p2user")
    return headers


@pytest.fixture(scope="module")
def admin_headers(client):
    """Promote a user to admin and return their auth headers."""
    from app.db.session import AsyncSessionFactory
    from app.models.user import Role, User, UserRole
    from sqlalchemy import select

    email, headers = _register_and_login(client, "p2admin")

    async def _promote() -> None:
        async with AsyncSessionFactory() as db:
            user = (await db.execute(select(User).where(User.email == email))).scalar_one()
            admin_role = (await db.execute(select(Role).where(Role.name == "admin"))).scalar_one()
            db.add(UserRole(user_id=user.id, role_id=admin_role.id))
            await db.commit()

    asyncio.run(_promote())
    return headers
