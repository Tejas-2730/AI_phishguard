"""
PhishGuard – Background Analysis Task
=======================================
Runs the full URL analysis pipeline off the request path. Long scans
(WHOIS/SSL/threat-intel + trust enrichment) no longer block API workers.

Implementation notes:
  - The AnalysisService is async and owns its DB session, so the task runs it
    inside a dedicated event loop with a fresh AsyncSessionFactory session.
  - Failures are returned as a structured error dict, never raised, so the
    worker does not crash-loop and Celery can record the failure cleanly.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from typing import Any

from app.celery_app import celery_app

logger = logging.getLogger(__name__)


async def _run(url: str, user_id: str | None) -> dict[str, Any]:
    from app.db.session import AsyncSessionFactory
    from app.services.analysis_service import AnalysisService

    service = AnalysisService()
    async with AsyncSessionFactory() as session:
        response = await service.analyze(
            url=url,
            db=session,
            user_id=uuid.UUID(user_id) if user_id else None,
            include_threat_intel=True,
            include_content=False,
        )
        return {
            "status": "completed",
            "analysis_id": str(getattr(response, "analysis_id", "")),
            "verdict": getattr(response, "final_verdict", None),
        }


@celery_app.task(name="phishguard.run_analysis")
def run_analysis_task(url: str, user_id: str | None = None) -> dict[str, Any]:
    """Celery entry point for background URL analysis."""
    try:
        return asyncio.run(_run(url, user_id))
    except Exception as exc:
        logger.exception("Background analysis failed for %s", url[:80])
        return {"status": "failed", "url": url, "error": str(exc)[:500]}
