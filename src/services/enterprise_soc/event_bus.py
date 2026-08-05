"""
PhishGuard AI – SOC Event Bus
===============================
Phase 11: Event-driven architecture for SOC operations.

Supports publisher/subscriber pattern with typed events:
  - IOC events (created, updated, correlated, matched)
  - Alert events (generated, acknowledged, resolved, escalated)
  - Case events (created, updated, assigned, escalated, closed)
  - Incident events (created, action_added, completed)

Enables loose coupling between SOC engines, connectors, and the AI assistant.
"""

from __future__ import annotations

import json
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Dict, List, Optional

logger = logging.getLogger(__name__)


class EventType(str, Enum):
    """All supported SOC event types."""
    # IOC events
    IOC_CREATED = "ioc.created"
    IOC_UPDATED = "ioc.updated"
    IOC_CORRELATED = "ioc.correlated"
    IOC_MATCHED = "ioc.matched"

    # Alert events
    ALERT_GENERATED = "alert.generated"
    ALERT_ACKNOWLEDGED = "alert.acknowledged"
    ALERT_RESOLVED = "alert.resolved"
    ALERT_DISMISSED = "alert.dismissed"
    ALERT_ESCALATED = "alert.escalated"

    # Case events
    CASE_CREATED = "case.created"
    CASE_UPDATED = "case.updated"
    CASE_ASSIGNED = "case.assigned"
    CASE_ESCALATED = "case.escalated"
    CASE_CLOSED = "case.closed"
    CASE_NOTE_ADDED = "case.note_added"
    CASE_EVIDENCE_ADDED = "case.evidence_added"

    # Incident events
    INCIDENT_CREATED = "incident.created"
    INCIDENT_ACTION_ADDED = "incident.action_added"
    INCIDENT_COMPLETED = "incident.completed"

    # Incident Response Workflow events (Phase 12.4)
    IR_CREATED = "incident_response.created"
    IR_UPDATED = "incident_response.updated"

    # Scan events
    SCAN_PROCESSED = "scan.processed"
    SCAN_CORRELATED = "scan.correlated"

    # System events
    MAINTENANCE_RAN = "system.maintenance"
    CONNECTOR_STATUS = "connector.status"
    PLAYBOOK_EXECUTED = "playbook.executed"

    # Response/SOAR events (Phase 12.4)
    ACTION_CREATED = "response.action_created"
    ACTION_APPROVED = "response.action_approved"
    ACTION_REJECTED = "response.action_rejected"
    ACTION_EXECUTED = "response.action_executed"
    ACTION_FAILED = "response.action_failed"
    ACTION_ROLLED_BACK = "response.action_rolled_back"
    RESPONSE_PLAN_CREATED = "response.plan_created"
    RESPONSE_PLAN_COMPLETED = "response.plan_completed"

    # Playbook events (Phase 12.4)
    PLAYBOOK_STARTED = "playbook.started"
    PLAYBOOK_COMPLETED = "playbook.completed"
    PLAYBOOK_FAILED = "playbook.failed"

    # Security Connector events (Phase 12.5)
    CONNECTOR_STARTED = "connector.started"
    CONNECTOR_AUTH_SUCCESS = "connector.auth_success"
    CONNECTOR_AUTH_FAILED = "connector.auth_failed"
    CONNECTOR_ACTION_SENT = "connector.action_sent"
    CONNECTOR_ACTION_COMPLETED = "connector.action_completed"
    CONNECTOR_ACTION_FAILED = "connector.action_failed"
    CONNECTOR_ROLLBACK_STARTED = "connector.rollback_started"
    CONNECTOR_ROLLBACK_COMPLETED = "connector.rollback_completed"
    CONNECTOR_ROLLBACK_FAILED = "connector.rollback_failed"
    CONNECTOR_REGISTERED = "connector.registered"
    CONNECTOR_UNREGISTERED = "connector.unregistered"
    CONNECTOR_HEALTH_CHECK = "connector.health_check"




@dataclass
class Event:
    """A single event on the SOC event bus."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    event_type: EventType = EventType.IOC_CREATED
    source: str = ""
    data: Dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    correlation_id: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "event_type": self.event_type.value,
            "source": self.source,
            "data": self.data,
            "timestamp": self.timestamp,
            "correlation_id": self.correlation_id,
        }


class EventBus:
    """
    SOC Event Bus — pub/sub event system for loose coupling.

    Components publish events (e.g., "ioc.created") and subscribers
    receive notifications. Enables the AI assistant, connectors, and
    playbooks to react to intelligence changes.
    """

    _instance: Optional["EventBus"] = None

    def __new__(cls) -> "EventBus":
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self) -> None:
        if self._initialized:
            return
        self._initialized = True
        self._subscribers: Dict[str, List[Callable]] = {}
        self._history: List[Event] = []
        self._max_history: int = 1000
        logger.info("SOC EventBus initialized")

    def publish(self, event_type: EventType, source: str = "",
                data: Optional[Dict[str, Any]] = None,
                correlation_id: str = "") -> Event:
        """Publish an event to all subscribers."""
        event = Event(
            event_type=event_type,
            source=source,
            data=data or {},
            correlation_id=correlation_id or str(uuid.uuid4()),
        )

        # Store in history
        self._history.append(event)
        if len(self._history) > self._max_history:
            self._history = self._history[-self._max_history:]

        # Notify subscribers
        subscribers = self._subscribers.get(event_type.value, [])
        for subscriber in subscribers:
            try:
                subscriber(event)
            except Exception as e:
                logger.error("Event subscriber error for %s: %s", event_type.value, e)

        # Also notify wildcard subscribers ("*")
        wildcard_subscribers = self._subscribers.get("*", [])
        for subscriber in wildcard_subscribers:
            try:
                subscriber(event)
            except Exception as e:
                logger.error("Wildcard subscriber error: %s", e)

        logger.debug("Event published: %s from %s", event_type.value, source)
        return event

    def subscribe(self, event_type: str, handler: Callable) -> None:
        """Subscribe to an event type. Use '*' for all events."""
        if event_type not in self._subscribers:
            self._subscribers[event_type] = []
        self._subscribers[event_type].append(handler)
        logger.debug("Subscriber added for: %s", event_type)

    def unsubscribe(self, event_type: str, handler: Callable) -> bool:
        """Remove a subscriber."""
        handlers = self._subscribers.get(event_type, [])
        if handler in handlers:
            handlers.remove(handler)
            return True
        return False

    def get_history(self, event_type: Optional[str] = None,
                    limit: int = 50) -> List[Event]:
        """Get event history, optionally filtered by type."""
        if event_type:
            return [e for e in self._history[-limit:]
                    if e.event_type.value == event_type]
        return list(self._history[-limit:])

    def get_stats(self) -> Dict[str, Any]:
        """Get event bus statistics."""
        counts: Dict[str, int] = {}
        for event in self._history:
            et = event.event_type.value
            counts[et] = counts.get(et, 0) + 1
        return {
            "total_events": len(self._history),
            "subscriber_count": sum(len(s) for s in self._subscribers.values()),
            "unique_event_types": len(counts),
            "event_counts": counts,
        }

    def clear_history(self) -> None:
        """Clear event history."""
        self._history.clear()


# Module-level singleton
event_bus = EventBus()
