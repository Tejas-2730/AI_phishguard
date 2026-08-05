"""
PhishGuard AI – Health & Readiness Endpoints
===============================================
Production-grade liveness, readiness, and health check endpoints.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import Any, Dict

from fastapi import APIRouter
from sqlalchemy import text

from src.database.database import SessionLocal

logger = logging.getLogger(__name__)

router = APIRouter(tags=["Health"])

_start_time = datetime.now(timezone.utc)


@router.get("/healthz")
async def liveness() -> Dict[str, Any]:
    """Kubernetes liveness probe — is the process alive?"""
    return {"status": "alive", "timestamp": datetime.now(timezone.utc).isoformat()}


@router.get("/readyz")
async def readiness() -> Dict[str, Any]:
    """Kubernetes readiness probe — can the service accept traffic?"""
    checks = {
        "database": False,
        "uptime_seconds": round((datetime.now(timezone.utc) - _start_time).total_seconds()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    try:
        db = SessionLocal()
        try:
            db.execute(text("SELECT 1"))
            checks["database"] = True
        finally:
            db.close()
    except Exception as e:
        checks["database_error"] = str(e)

    overall = all(checks.get(k) for k in ("database",))
    return {"status": "ready" if overall else "not_ready", **checks}


@router.get("/health")
async def health() -> Dict[str, Any]:
    """Comprehensive health check with component status."""
    start = time.time()
    checks: Dict[str, Any] = {
        "database": {"status": "unknown"},
        "api": {"status": "ok"},
    }

    # Database check
    try:
        db = SessionLocal()
        try:
            db.execute(text("SELECT 1"))
            checks["database"] = {"status": "ok"}
        finally:
            db.close()
    except Exception as e:
        checks["database"] = {"status": "error", "message": str(e)}

    checks["uptime_seconds"] = round((datetime.now(timezone.utc) - _start_time).total_seconds())
    checks["timestamp"] = datetime.now(timezone.utc).isoformat()
    checks["duration_ms"] = round((time.time() - start) * 1000, 1)

    overall = all(v.get("status") == "ok" for v in checks.values() if isinstance(v, dict) and "status" in v)
    return {"status": "healthy" if overall else "degraded", **checks}
