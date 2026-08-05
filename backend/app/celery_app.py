"""
PhishGuard – Celery Application
=================================
Celery instance shared by all background workers.

Configured from the same Pydantic settings as the FastAPI app so there is a
single source of truth for broker/result URLs. The worker is started with:

    celery -A app.celery_app worker --loglevel=info --concurrency=4

Task registry (each lives in a dedicated module and is registered on import):
  - app.tasks.analysis      → full website analysis in the background
  - app.tasks.reports       → PDF/CSV/JSON report generation
  - app.tasks.notifications → alert fan-out + WebSocket publish
  - app.tasks.escalation    → incident escalation + automated response
"""

from __future__ import annotations

import logging

from celery import Celery

from app.core.config import get_settings

settings = get_settings()
logger = logging.getLogger(__name__)

celery_app = Celery(
    "phishguard",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
    include=[
        "app.tasks.analysis",
        "app.tasks.reports",
        "app.tasks.notifications",
        "app.tasks.escalation",
    ],
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    task_acks_late=True,            # at-least-once delivery
    worker_prefetch_multiplier=1,   # fair queueing across workers
    task_track_started=True,
    result_expires=86400,
    broker_connection_retry_on_startup=True,
)


@celery_app.task(name="phishguard.ping")
def ping() -> dict[str, str]:
    """Connectivity/liveness task for the worker."""
    return {"status": "pong", "app": "phishguard-celery"}


def task(name: str):
    """Shorthand decorator so task modules read naturally."""
    return celery_app.task(name=f"phishguard.{name}", bind=True)
