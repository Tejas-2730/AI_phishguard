"""
Tests for Enterprise SOC – Event Bus (Phase 11).
"""

from __future__ import annotations

import pytest
from typing import List

from src.services.enterprise_soc.event_bus import EventBus, EventType, Event


class TestEventBus:
    """Tests for the SOC Event Bus."""

    @pytest.fixture
    def bus(self) -> EventBus:
        """Create a fresh EventBus for each test."""
        bus = EventBus.__new__(EventBus)
        bus._initialized = False
        bus.__init__()
        return bus

    def test_singleton(self) -> None:
        bus1 = EventBus()
        bus2 = EventBus()
        assert bus1 is bus2

    def test_publish_event(self, bus: EventBus) -> None:
        event = bus.publish(
            EventType.IOC_CREATED,
            source="test",
            data={"ioc_id": "123"},
        )
        assert event is not None
        assert event.event_type == EventType.IOC_CREATED
        assert event.source == "test"
        assert event.data == {"ioc_id": "123"}

    def test_subscribe_and_receive(self, bus: EventBus) -> None:
        received: List[Event] = []

        def handler(event: Event) -> None:
            received.append(event)

        bus.subscribe(EventType.IOC_CREATED.value, handler)
        bus.publish(EventType.IOC_CREATED, source="test")

        assert len(received) == 1
        assert received[0].event_type == EventType.IOC_CREATED

    def test_subscribe_wildcard(self, bus: EventBus) -> None:
        received: List[Event] = []

        def handler(event: Event) -> None:
            received.append(event)

        bus.subscribe("*", handler)
        bus.publish(EventType.IOC_CREATED, source="test")
        bus.publish(EventType.ALERT_GENERATED, source="test")

        assert len(received) == 2

    def test_unsubscribe(self, bus: EventBus) -> None:
        received: List[Event] = []

        def handler(event: Event) -> None:
            received.append(event)

        bus.subscribe(EventType.IOC_CREATED.value, handler)
        bus.unsubscribe(EventType.IOC_CREATED.value, handler)
        bus.publish(EventType.IOC_CREATED, source="test")

        assert len(received) == 0

    def test_get_history(self, bus: EventBus) -> None:
        bus.publish(EventType.IOC_CREATED, source="s1")
        bus.publish(EventType.ALERT_GENERATED, source="s2")

        history = bus.get_history()
        assert len(history) == 2

    def test_get_history_filtered(self, bus: EventBus) -> None:
        bus.publish(EventType.IOC_CREATED, source="s1")
        bus.publish(EventType.ALERT_GENERATED, source="s2")

        filtered = bus.get_history(event_type=EventType.IOC_CREATED.value)
        assert len(filtered) == 1
        assert filtered[0].event_type == EventType.IOC_CREATED

    def test_get_stats(self, bus: EventBus) -> None:
        bus.publish(EventType.IOC_CREATED, source="s1")
        bus.publish(EventType.IOC_CREATED, source="s2")
        bus.publish(EventType.ALERT_GENERATED, source="s3")

        stats = bus.get_stats()
        assert stats["total_events"] == 3
        assert stats["event_counts"].get("ioc.created", 0) == 2
        assert stats["event_counts"].get("alert.generated", 0) == 1

    def test_clear_history(self, bus: EventBus) -> None:
        bus.publish(EventType.IOC_CREATED, source="test")
        bus.clear_history()
        assert len(bus.get_history()) == 0

    def test_event_to_dict(self, bus: EventBus) -> None:
        event = bus.publish(EventType.IOC_CREATED, source="test", data={"key": "value"})
        d = event.to_dict()
        assert d["event_type"] == "ioc.created"
        assert d["source"] == "test"
        assert d["data"] == {"key": "value"}

    def test_subscriber_error_handling(self, bus: EventBus) -> None:
        """Event bus should handle subscriber errors gracefully."""

        def failing_handler(event: Event) -> None:
            raise ValueError("Handler failed")

        bus.subscribe(EventType.IOC_CREATED.value, failing_handler)
        # Should not raise
        event = bus.publish(EventType.IOC_CREATED, source="test")
        assert event is not None

    def test_history_limit(self, bus: EventBus) -> None:
        bus._max_history = 5
        for i in range(10):
            bus.publish(EventType.IOC_CREATED, source=f"s{i}")
        assert len(bus.get_history()) == 5
