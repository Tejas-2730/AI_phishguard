"""
PhishGuard – Background Task Modules
======================================
Celery tasks registered by ``app.celery_app``:

  analysis      → full URL analysis in the background
  reports       → PDF/CSV/JSON report generation off the request path
  notifications → WebSocket/Redis notification fan-out
  escalation    → incident escalation + automated response actions

Importing this package registers every task with the shared Celery app.
"""

from __future__ import annotations

# Import task modules so their @task decorators run against the shared app.
from app.tasks import analysis, escalation, notifications, reports  # noqa: F401
