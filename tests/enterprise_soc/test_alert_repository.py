"""
Tests for Enterprise SOC – Alert Engine (Phase 10/11).
"""

from __future__ import annotations

import pytest

from src.services.enterprise_soc.alert_engine import (
    AlertEngine, Alert, AlertPriority, AlertSeverity, AlertSource,
)


class TestAlertEngine:
    """Tests for the Alert Engine."""

    @pytest.fixture
    def engine(self) -> AlertEngine:
        return AlertEngine()

    def test_generate_alert(self, engine: AlertEngine) -> None:
        alert = engine.generate_alert(
            title="Test Alert",
            description="A test alert",
            priority=AlertPriority.HIGH,
            source=AlertSource.MANUAL,
        )
        assert alert is not None
        assert alert.title == "Test Alert"
        assert alert.priority == AlertPriority.HIGH
        assert alert.status == "new"

    def test_generate_alert_with_all_params(self, engine: AlertEngine) -> None:
        alert = engine.generate_alert(
            title="All Params",
            description="Testing all parameters",
            priority=AlertPriority.CRITICAL,
            severity=AlertSeverity.CRITICAL,
            source=AlertSource.IOC_MATCH,
            confidence=0.9,
            domain="evil.com",
            tags=["phishing"],
        )
        assert alert is not None
        assert alert.title == "All Params"
        assert alert.priority == AlertPriority.CRITICAL
        assert alert.severity == AlertSeverity.CRITICAL
        assert alert.source == AlertSource.IOC_MATCH
        assert alert.confidence == 0.9
        assert alert.domain == "evil.com"

    def test_generate_alert_with_string_enums(self, engine: AlertEngine) -> None:
        alert = engine.generate_alert(
            title="String Alert",
            description="Using string values",
            priority="critical",
            severity="critical",
            source="ioc_match",
        )
        assert alert is not None
        assert alert.priority == AlertPriority.CRITICAL
        assert alert.severity == AlertSeverity.CRITICAL
        assert alert.source == AlertSource.IOC_MATCH

    def test_acknowledge_alert(self, engine: AlertEngine) -> None:
        alert = engine.generate_alert(
            title="Ack Alert", description="To be acknowledged",
        )
        assert alert is not None
        result = engine.acknowledge_alert(alert.id, "analyst1")
        assert result is not None
        assert result.status == "acknowledged"
        assert result.acknowledged_by == "analyst1"

    def test_resolve_alert(self, engine: AlertEngine) -> None:
        alert = engine.generate_alert(
            title="Resolve Alert", description="To be resolved",
        )
        assert alert is not None
        result = engine.resolve_alert(alert.id, "analyst1", "False positive")
        assert result is not None
        assert result.status == "resolved"
        assert result.resolution_notes == "False positive"

    def test_dismiss_alert(self, engine: AlertEngine) -> None:
        alert = engine.generate_alert(
            title="Dismiss Alert", description="To be dismissed",
        )
        assert alert is not None
        result = engine.dismiss_alert(alert.id, "analyst1", "Not relevant")
        assert result is not None
        assert result.status == "dismissed"

    def test_search_alerts_by_status(self, engine: AlertEngine) -> None:
        a1 = engine.generate_alert(title="Alert 1", description="test")
        a2 = engine.generate_alert(title="Alert 2", description="test")
        assert a1 is not None
        assert a2 is not None
        engine.acknowledge_alert(a1.id, "analyst")

        results = engine.search_alerts(status="new")
        assert len(results) == 1

        results = engine.search_alerts(status="acknowledged")
        assert len(results) == 1

    def test_search_alerts_by_priority(self, engine: AlertEngine) -> None:
        engine.generate_alert(title="Low Prio", description="test", priority=AlertPriority.LOW)
        engine.generate_alert(title="High Prio", description="test", priority=AlertPriority.HIGH)

        results = engine.search_alerts(priority=AlertPriority.HIGH)
        assert len(results) >= 1

    def test_search_alerts_by_domain(self, engine: AlertEngine) -> None:
        engine.generate_alert(title="Domain Alert", description="test", domain="evil.com")

        results = engine.search_alerts(domain="evil.com")
        assert len(results) >= 1

    def test_generate_ioc_match_alert(self, engine: AlertEngine) -> None:
        matched = [
            {"ioc_id": "ioc1", "severity": "high", "confidence": 0.8},
            {"ioc_id": "ioc2", "severity": "medium", "confidence": 0.6},
        ]
        alert = engine.generate_ioc_match_alert("evil.com", matched)
        assert alert is not None
        assert "IOC Match" in alert.title

    def test_generate_risk_alert(self, engine: AlertEngine) -> None:
        alert = engine.generate_risk_alert("risky.com", 85.0, threshold=70)
        assert alert is not None
        assert "Risk Threshold" in alert.title

    def test_generate_risk_alert_below_threshold(self, engine: AlertEngine) -> None:
        alert = engine.generate_risk_alert("safe.com", 50.0, threshold=70)
        assert alert is None

    def test_suppress_domain(self, engine: AlertEngine) -> None:
        engine.suppress_domain("spam.com")
        alert = engine.generate_alert(
            title="Suppressed", description="test", domain="spam.com",
        )
        assert alert is None

    def test_unsuppress_domain(self, engine: AlertEngine) -> None:
        engine.suppress_domain("spam.com")
        engine.unsuppress_domain("spam.com")
        alert = engine.generate_alert(
            title="Unsuppressed", description="test", domain="spam.com",
        )
        assert alert is not None

    def test_get_alert_counts(self, engine: AlertEngine) -> None:
        engine.generate_alert(title="A1", description="test", priority=AlertPriority.CRITICAL)
        engine.generate_alert(title="A2", description="test", priority=AlertPriority.HIGH)
        counts = engine.get_alert_counts()
        assert counts["total"] == 2
        assert counts["by_priority"].get("critical", 0) == 1
        assert counts["by_priority"].get("high", 0) == 1

    def test_get_unresolved_alerts(self, engine: AlertEngine) -> None:
        a1 = engine.generate_alert(title="Unresolved", description="test")
        a2 = engine.generate_alert(title="To Resolve", description="test")
        assert a1 is not None
        assert a2 is not None
        engine.resolve_alert(a2.id, "analyst")

        unresolved = engine.get_unresolved_alerts()
        assert len(unresolved) == 1

    def test_clear_expired_alerts(self, engine: AlertEngine) -> None:
        from datetime import datetime, timezone, timedelta
        alert = engine.generate_alert(
            title="Expired", description="test", ttl_hours=-1,
        )
        assert alert is not None
        old_time = (datetime.now(timezone.utc) - timedelta(hours=48)).isoformat()
        alert.created_at = old_time
        removed = engine.clear_expired_alerts()
        assert removed >= 1

    def test_delete_alert(self, engine: AlertEngine) -> None:
        alert = engine.generate_alert(title="Delete Me", description="test")
        assert alert is not None
        assert engine.get_alert(alert.id) is not None
        deleted = engine.delete_alert(alert.id)
        assert deleted
        assert engine.get_alert(alert.id) is None
