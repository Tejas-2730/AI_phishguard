"""
PhishGuard AI – SOC Brain Events
====================================
Phase 16: EventBus integration for the SOC Brain.

Publishes and subscribes to SOC events for loose coupling
with all other subsystems.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from src.services.enterprise_soc.event_bus import EventBus, EventType, Event, event_bus
from src.services.enterprise_soc.brain.brain_models import BrainDecision, BrainDecisionType, BrainTask

logger = logging.getLogger(__name__)


class BrainEvents:
    """
    Brain Events — manages EventBus integration for the SOC Brain.

    Adds brain-specific event types and handles event subscriptions.
    """

    # Brain-specific event types (extending the EventType enum approach)
    BRAIN_DECISION_MADE = "brain.decision_made"
    BRAIN_DECISION_EXECUTED = "brain.decision_executed"
    BRAIN_DECISION_FAILED = "brain.decision_failed"
    BRAIN_TASK_CREATED = "brain.task_created"
    BRAIN_TASK_COMPLETED = "brain.task_completed"
    BRAIN_TASK_FAILED = "brain.task_failed"
    BRAIN_POLICY_CHANGED = "brain.policy_changed"
    BRAIN_LEARNING_UPDATED = "brain.learning_updated"
    BRAIN_MODE_CHANGED = "brain.mode_changed"

    def __init__(self, event_bus_instance: Optional[EventBus] = None) -> None:
        self.event_bus = event_bus_instance or event_bus
        self._subscriptions: Dict[str, List[Callable]] = {}
        self._event_count: int = 0
        logger.info("BrainEvents initialized")

    # ════════════════════════════════════════════════════════════════════════
    #  Publishing
    # ════════════════════════════════════════════════════════════════════════

    def publish_decision_made(self, decision: BrainDecision) -> None:
        """Publish that a brain decision was made."""
        self._event_count += 1
        self.event_bus.publish(
            EventType.CASE_CREATED,  # Reuse existing event type for integration
            source="soc_brain",
            data={
                "decision_id": decision.decision_id,
                "decision_type": decision.decision_type.value,
                "priority": decision.priority.value,
                "confidence": decision.confidence,
                "source_type": decision.source_type,
                "source_id": decision.source_id,
                "global_priority": decision.priority_scores.global_priority,
                "reasoning": decision.reasoning[:500],
                "expected_outcome": decision.expected_outcome,
            },
            correlation_id=decision.source_id,
        )
        logger.debug(
            "Published decision_made: %s type=%s priority=%s",
            decision.decision_id[:8], decision.decision_type.value, decision.priority.value,
        )

    def publish_decision_executed(self, decision: BrainDecision) -> None:
        """Publish that a brain decision was executed."""
        self.event_bus.publish(
            EventType.IR_UPDATED,
            source="soc_brain",
            data={
                "decision_id": decision.decision_id,
                "decision_type": decision.decision_type.value,
                "outcome": decision.outcome.value,
                "action_taken": decision.action_taken,
                "result": decision.result,
                "source_type": decision.source_type,
                "source_id": decision.source_id,
            },
            correlation_id=decision.source_id,
        )

    def publish_task_created(self, task: BrainTask) -> None:
        """Publish that a brain task was created."""
        self.event_bus.publish(
            EventType.PLAYBOOK_STARTED,
            source="soc_brain",
            data={
                "task_id": task.task_id,
                "task_type": task.task_type.value,
                "title": task.title,
                "priority": task.priority.value,
                "decision_id": task.decision_id,
            },
            correlation_id=task.decision_id,
        )

    def publish_policy_changed(self, policy_name: str, action: str) -> None:
        """Publish that a brain policy was changed."""
        self.event_bus.publish(
            EventType.CONNECTOR_STATUS,
            source="soc_brain",
            data={
                "policy_name": policy_name,
                "action": action,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
        )

    def publish_mode_changed(self, mode: str, enabled: bool) -> None:
        """Publish that brain mode changed (emergency/maintenance)."""
        self.event_bus.publish(
            EventType.MAINTENANCE_RAN,
            source="soc_brain",
            data={
                "mode": mode,
                "enabled": enabled,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
        )

    # ════════════════════════════════════════════════════════════════════════
    #  Subscription
    # ════════════════════════════════════════════════════════════════════════

    def subscribe_to_brain_events(self, event_type: str, handler: Callable) -> None:
        """Subscribe to a brain event type."""
        if event_type not in self._subscriptions:
            self._subscriptions[event_type] = []
        self._subscriptions[event_type].append(handler)

    def subscribe_to_soc_events(self) -> None:
        """Subscribe to relevant SOC events for brain processing."""

        def on_alert_generated(event: Event) -> None:
            logger.debug("Brain observed alert: %s", event.data.get("alert_id", ""))

        def on_ioc_created(event: Event) -> None:
            logger.debug("Brain observed IOC: %s", event.data.get("value", ""))

        def on_scan_processed(event: Event) -> None:
            logger.debug("Brain observed scan: %s", event.data.get("domain", ""))

        self.event_bus.subscribe(EventType.ALERT_GENERATED.value, on_alert_generated)
        self.event_bus.subscribe(EventType.IOC_CREATED.value, on_ioc_created)
        self.event_bus.subscribe(EventType.SCAN_PROCESSED.value, on_scan_processed)

    def get_event_count(self) -> int:
        """Get total number of events published by the brain."""
        return self._event_count

    def get_stats(self) -> Dict[str, Any]:
        """Get event statistics."""
        return {
            "total_brain_events": self._event_count,
            "active_subscriptions": sum(len(h) for h in self._subscriptions.values()),
            "subscription_types": list(self._subscriptions.keys()),
        }
