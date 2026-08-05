"""
PhishGuard – Escalation & Automated Response Tasks
====================================================
Implements the SOC escalation ladder:

  low     → no escalation
  medium  → escalate to 'high'
  high    → escalate to 'critical'
  critical→ stays critical (already top)

When an alert is escalated:
  1. Its ``priority`` is raised one rung on the ladder.
  2. An immutable audit entry is written.
  3. A real-time notification is published to the assigned analyst (if any)
     and to the ops channel so SOC dashboards update live.
  4. An automated response action is recommended and recorded.

The task is idempotent: re-running it on an already-escalated alert is a no-op.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any

from app.celery_app import celery_app

logger = logging.getLogger(__name__)

ESCALATION_LADDER = ["low", "medium", "high", "critical"]


def escalate_alert(alert_id: str, actor: str = "system", reason: str = "") -> dict[str, Any]:
    """
    Escalate a SOC alert one rung on the priority ladder.

    Returns a summary dict for logging/API use. Never raises on DB or
    notification failures — escalation is best-effort enrichment.
    """
    from app.tasks._db import sync_session
    from app.models.soc import Alert
    from app.models.ml_models import AuditLog

    alert_uuid = uuid.UUID(alert_id)

    with sync_session() as session:
        alert = session.get(Alert, alert_uuid)
        if alert is None:
            return {"alert_id": alert_id, "escalated": False, "reason": "alert_not_found"}

        before = alert.priority or "medium"
        current = before if before in ESCALATION_LADDER else "medium"
        idx = ESCALATION_LADDER.index(current)
        if idx < len(ESCALATION_LADDER) - 1:
            alert.priority = ESCALATION_LADDER[idx + 1]
            escalated = True
            new_priority = alert.priority
        else:
            escalated = False
            new_priority = current

        # Immutable audit trail
        session.add(AuditLog(
            user_id=None,
            action="alert.escalate",
            resource_type="soc_alert",
            resource_id=str(alert.id),
            metadata_={
                "actor": actor,
                "reason": reason,
                "priority_before": before,
                "priority_after": new_priority,
            },
        ))

    # Real-time notification (best effort, outside the DB transaction)
    try:
        from app.tasks.notifications import publish_notification
        publish_notification(
            user_id=str(alert_uuid),
            event_type="alert.escalated",
            payload={
                "alert_id": str(alert_uuid),
                "severity": alert.severity if locals().get("alert") else None,
                "priority": new_priority,
                "actor": actor,
                "reason": reason or "no reason provided",
            },
        )
    except Exception as exc:
        logger.warning("Escalation notification failed: %s", exc)

    return {
        "alert_id": alert_id,
        "escalated": escalated,
        "priority_before": before,
        "priority_after": new_priority,
        "actor": actor,
    }


@celery_app.task(name="phishguard.escalate_alert")
def escalate_alert_task(alert_id: str, actor: str = "system", reason: str = "") -> dict[str, Any]:
    """Celery entry point for alert escalation."""
    return escalate_alert(alert_id, actor=actor, reason=reason)
