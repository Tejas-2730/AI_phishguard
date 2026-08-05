"""
PhishGuard Phase 1 — pytest fixtures
=====================================
Provides an isolated throwaway SQLite database (never touches the dev DB),
a FastAPI TestClient, authenticated headers, and a session-scoped scanned
analysis so the whole suite shares one expensive real scan.

IMPORTANT: the PHISHGUARD_* env overrides MUST happen before any app
module import. The host shell exports these variables, so we hard-assign
(not setdefault) to guarantee isolation.
"""
from __future__ import annotations

import asyncio
import os
import sys
import time
from pathlib import Path

import pytest

# ── Path setup ───────────────────────────────────────────────────────────
PROJECT_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = PROJECT_ROOT / "backend"
for p in (PROJECT_ROOT, BACKEND_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

# ── Environment isolation (BEFORE importing app modules) ─────────────────
_TEST_DB = BACKEND_DIR / "test_phase1.db"
os.environ["PHISHGUARD_DATABASE_URL"] = f"sqlite+aiosqlite:///{_TEST_DB.as_posix()}"
os.environ["PHISHGUARD_DATABASE_URL_SYNC"] = f"sqlite:///{_TEST_DB.as_posix()}"
os.environ["PHISHGUARD_ENVIRONMENT"] = "development"
os.environ["PHISHGUARD_RATE_LIMIT_PER_MINUTE"] = "100000"
os.environ["PHISHGUARD_LOG_LEVEL"] = "WARNING"
os.environ["ENABLE_METRICS"] = "true"

# Remove any stale throwaway DB so every session starts clean.
_TEST_DB.unlink(missing_ok=True)


@pytest.fixture(scope="session")
def client():
    """FastAPI TestClient against an isolated DB. Runs lifespan once."""
    from fastapi.testclient import TestClient

    from app.db.base import Base
    from app.db.session import engine

    async def _create_all() -> None:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    asyncio.run(_create_all())

    from main import app

    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


@pytest.fixture(scope="session")
def auth_headers(client):
    """Register + login a unique test user; return bearer headers."""
    email = f"p1.{int(time.time())}@example.com"
    password = "Phase1Test!Passw0rd"
    r = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": password, "full_name": "Phase 1 Tester"},
    )
    assert r.status_code == 201, f"register failed: {r.text}"
    r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, f"login failed: {r.text}"
    token = r.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(scope="session")
def scanned_analysis(client, auth_headers):
    """Run ONE real end-to-end scan (safe URL) for the whole test session.

    The full pipeline (feature extraction → ML → risk → trust enrichment)
    can take 30–90 s, so we only scan once and share the result.
    """
    r = client.post(
        "/api/v1/analysis",
        json={"url": "https://github.com", "include_threat_intel": False, "include_content": False},
        headers=auth_headers,
    )
    assert r.status_code == 200, f"scan failed: {r.text}"
    body = r.json()
    assert body.get("status") == "completed", f"scan not completed: {body.get('status')}"
    return body
