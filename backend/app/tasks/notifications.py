"""
PhishGuard – Notification Tasks
=================================
Fans notifications out to connected SOC analysts.

Delivery path:
  1. Persist an immutable audit entry (action='notification').
  2. Publish a JSON payload to the Redis channel ``phishguard:ws:{user_id}``.
     The WebSocket hub (Step 12) subscribes per connected user and forwards
     the payload to the browser in real time.

Failure handling: a broken Redis connection must never fail the caller's
transaction — the publish is best-effort and logged.
"""

from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any

from app.celery_app import celery_app

logger = logging.getLogger(__name__)

try:
    import redis as redis_sync
    _REDIS_AVAILABLE = True
except ImportError:  # pragma: no cover - redis is in requirements
    _REDIS_AVAILABLE = False


def _redis_client():
    from app.core.config import get_settings
    settings = get_settings()
    return redis_sync.Redis.from_url(
        str(settings.REDIS_URL),
        socket_connect_timeout=1.0,
        socket_timeout=1.0,
        decode_responses=True,
    )


def publish_notification(
    user_id: str | uuid.UUID,
    event_type: str,
    payload: dict[str, Any],
) -> None:
    """
    Publish a real-time notification for a user.

    Args:
        user_id:   Target user (UUID or string).
        event_type: e.g. 'alert.new', 'case.updated', 'escalation'.
        payload:   JSON-serialisable event body.
    """
    message = {
        "type": event_type,
        "payload": payload,
        "sent_at": datetime.now(timezone.utc).isoformat(),
    }
    user_key = str(user_id)
    channel = f"phishguard:ws:{user_key}"

    # 1. Audit entry (immutable) — best effort
    try:
        from app.tasks._db import sync_session
        from app.models.ml_models import AuditLog

        with sync_session() as session:
            session.add(AuditLog(
                user_id=uuid.UUID(user_key) if _is_uuid(user_key) else None,
                action="notification",
                resource_type="websocket",
                resource_id=f"{event_type}:{user_key}",
                metadata_={"event_type": event_type, **payload},
            ))
    except Exception as exc:
        logger.warning("Notification audit write failed: %s", exc)

    # 2. Redis publish — best effort
    if _REDIS_AVAILABLE:
        client = None
        try:
            client = _redis_client()
            subs = client.publish(channel, json.dumps(message, default=str))
            logger.debug(
                "Notification published to %s (%d subscriber(s))",
                channel, subs,
            )
        except Exception as exc:
            logger.warning("Redis publish failed for %s: %s", channel, exc)
        finally:
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass
    else:
        logger.warning("redis package unavailable — notification not published")

    logger.info("Notification queued: user=%s event=%s", user_key, event_type)


def _is_uuid(value: str) -> bool:
    try:
        uuid.UUID(value)
        return True
    except (ValueError, AttributeError):
        return False


@celery_app.task(name="phishguard.publish_notification")
def publish_notification_task(
    user_id: str,
    event_type: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Celery entry point for fire-and-forget notifications."""
    publish_notification(user_id, event_type, payload)
    return {"user_id": str(user_id), "event_type": event_type, "queued": True}
