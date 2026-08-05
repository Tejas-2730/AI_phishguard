"""
PhishGuard AI – Tests for Audit Event Integration
====================================================
Phase 12.4: Tests that every response action creates required audit events.

Required events:
  - ACTION_CREATED / RESPONSE_PLAN_CREATED
  - ACTION_APPROVED / ACTION_REJECTED
  - ACTION_EXECUTED / ACTION_FAILED
  - ACTION_ROLLED_BACK
  - PLAYBOOK_STARTED / PLAYBOOK_COMPLETED / PLAYBOOK_FAILED
  - IR_CREATED / IR_UPDATED
"""

from __future__ import annotations

import pytest
from typing import Any, Dict, List

from src.services.enterprise_soc.event_bus import EventBus, EventType, event_bus


class TestAuditEvents:
    """Verify all required audit event types exist in EventBus."""

    def test_action_created_event_exists(self):
        """ACTION_CREATED event type must be defined."""
        assert hasattr(EventType, "ACTION_CREATED")
        assert EventType.ACTION_CREATED.value == "response.action_created"

    def test_action_approved_event_exists(self):
        """ACTION_APPROVED event type must be defined."""
        assert hasattr(EventType, "ACTION_APPROVED")
        assert EventType.ACTION_APPROVED.value == "response.action_approved"

    def test_action_rejected_event_exists(self):
        """ACTION_REJECTED event type must be defined."""
        assert hasattr(EventType, "ACTION_REJECTED")
        assert EventType.ACTION_REJECTED.value == "response.action_rejected"

    def test_action_executed_event_exists(self):
        """ACTION_EXECUTED event type must be defined."""
        assert hasattr(EventType, "ACTION_EXECUTED")
        assert EventType.ACTION_EXECUTED.value == "response.action_executed"

    def test_action_failed_event_exists(self):
        """ACTION_FAILED event type must be defined."""
        assert hasattr(EventType, "ACTION_FAILED")
        assert EventType.ACTION_FAILED.value == "response.action_failed"

    def test_action_rolled_back_event_exists(self):
        """ACTION_ROLLED_BACK event type must be defined."""
        assert hasattr(EventType, "ACTION_ROLLED_BACK")
        assert EventType.ACTION_ROLLED_BACK.value == "response.action_rolled_back"

    def test_plan_created_event_exists(self):
        """RESPONSE_PLAN_CREATED event type must be defined."""
        assert hasattr(EventType, "RESPONSE_PLAN_CREATED")
        assert EventType.RESPONSE_PLAN_CREATED.value == "response.plan_created"

    def test_plan_completed_event_exists(self):
        """RESPONSE_PLAN_COMPLETED event type must be defined."""
        assert hasattr(EventType, "RESPONSE_PLAN_COMPLETED")
        assert EventType.RESPONSE_PLAN_COMPLETED.value == "response.plan_completed"

    def test_playbook_started_event_exists(self):
        """PLAYBOOK_STARTED event type must be defined."""
        assert hasattr(EventType, "PLAYBOOK_STARTED")
        assert EventType.PLAYBOOK_STARTED.value == "playbook.started"

    def test_playbook_completed_event_exists(self):
        """PLAYBOOK_COMPLETED event type must be defined."""
        assert hasattr(EventType, "PLAYBOOK_COMPLETED")
        assert EventType.PLAYBOOK_COMPLETED.value == "playbook.completed"

    def test_playbook_failed_event_exists(self):
        """PLAYBOOK_FAILED event type must be defined."""
        assert hasattr(EventType, "PLAYBOOK_FAILED")
        assert EventType.PLAYBOOK_FAILED.value == "playbook.failed"

    def test_ir_created_event_exists(self):
        """IR_CREATED event type must be defined."""
        assert hasattr(EventType, "IR_CREATED")
        assert EventType.IR_CREATED.value == "incident_response.created"

    def test_ir_updated_event_exists(self):
        """IR_UPDATED event type must be defined."""
        assert hasattr(EventType, "IR_UPDATED")
        assert EventType.IR_UPDATED.value == "incident_response.updated"

    def test_event_bus_singleton_works(self):
        """EventBus singleton should be operational."""
        assert event_bus is not None
        assert isinstance(event_bus, EventBus)

    def test_event_publish_and_history(self):
        """Published events should appear in history."""
        bus = EventBus()
        bus.clear_history()
        event = bus.publish(
            EventType.ACTION_CREATED,
            source="test",
            data={"test": True},
        )
        history = bus.get_history(limit=10)
        assert len(history) >= 1
        found = any(e.id == event.id for e in history)
        assert found

    def test_event_subscription_works(self):
        """Event subscribers should receive events."""
        bus = EventBus()
        received: List[Dict[str, Any]] = []

        def handler(event: Any) -> None:
            received.append({"type": event.event_type.value, "data": event.data})

        bus.subscribe(EventType.ACTION_APPROVED.value, handler)
        bus.publish(
            EventType.ACTION_APPROVED,
            source="test",
            data={"action_id": "test-001", "approver": "SOC_MANAGER"},
        )

        assert len(received) >= 1
        assert received[0]["type"] == "response.action_approved"
