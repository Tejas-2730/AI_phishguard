"""
Integration tests for Enterprise SOC Orchestrator (Phase 10/11).
"""

from __future__ import annotations

import pytest
from typing import Any, Dict

from src.database.database import init_db
from src.services.enterprise_soc.orchestrator import EnterpriseSOCService
from src.services.enterprise_soc.ioc_repository import IOCType
from src.services.enterprise_soc.case_management import CasePriority
from src.services.enterprise_soc.intelligence_timeline import TimelineQuery

# Initialize DB once for all tests
_db_initialized = False


def ensure_db() -> None:
    global _db_initialized
    if not _db_initialized:
        init_db()
        _db_initialized = True


class TestOrchestratorIntegration:
    """Integration tests for the EnterpriseSOCService orchestrator."""

    @pytest.fixture(autouse=True)
    def _setup(self) -> None:
        ensure_db()

    @pytest.fixture
    def soc(self) -> EnterpriseSOCService:
        ensure_db()
        return EnterpriseSOCService()

    def test_initialization(self, soc: EnterpriseSOCService) -> None:
        """Orchestrator initializes with all engines."""
        assert soc.ioc_repo is not None
        assert soc.alert_engine is not None
        assert soc.case_engine is not None
        assert soc.event_bus is not None
        assert soc.connector_manager is not None
        assert soc.ai_assistant is not None

    def test_add_and_search_ioc(self, soc: EnterpriseSOCService) -> None:
        """Add an IOC and verify it's searchable."""
        soc.add_ioc(IOCType.DOMAIN, "evil.com", confidence=0.9, source="test")
        results = soc.search_iocs(query="evil")
        assert len(results) >= 1
        assert results[0].value == "evil.com"

    def test_create_and_get_case(self, soc: EnterpriseSOCService) -> None:
        """Create a case and retrieve it."""
        case = soc.create_case(
            title="Integration Test Case",
            description="Testing case creation",
            priority=CasePriority.HIGH,
            owner="analyst1",
        )
        assert case is not None
        assert case.title == "Integration Test Case"

        retrieved = soc.get_case(case.id)
        assert retrieved is not None
        assert retrieved.id == case.id

    def test_scan_pipeline(self, soc: EnterpriseSOCService) -> None:
        """Run a scan through the full pipeline."""
        result = soc.process_scan(
            domain="scan-test.com",
            collector_results={
                "ip_information": {"ipv4": ["10.0.0.1"]},
                "geographic_location": {"asn": "AS12345"},
                "whois": {"registrar": "TestRegistrar"},
            },
            verdict="suspicious",
            risk_score=75.0,
        )
        assert result["domain"] == "scan-test.com"
        assert result["iocs_extracted"] > 0
        assert "processed_at" in result

    def test_alert_lifecycle(self, soc: EnterpriseSOCService) -> None:
        """Generate, acknowledge, and resolve an alert."""
        from src.services.enterprise_soc.alert_engine import AlertPriority, AlertSource

        alert = soc.alert_engine.generate_alert(
            title="Integration Alert",
            description="Alert from integration test",
            priority=AlertPriority.HIGH,
            source=AlertSource.MANUAL,
            domain="test.com",
        )
        assert alert is not None

        acknowledged = soc.acknowledge_alert(alert.id, "analyst1")
        assert acknowledged is not None
        assert acknowledged.status == "acknowledged"

        resolved = soc.resolve_alert(alert.id, "analyst1", "Test complete")
        assert resolved is not None
        assert resolved.status == "resolved"

    def test_timeline_events(self, soc: EnterpriseSOCService) -> None:
        """Add and query timeline events."""
        soc.timeline_engine.add_event(
            event_type="domain_scan",
            title="Scanned: test.com",
            severity="info",
            domain="test.com",
            source="test",
        )
        soc.timeline_engine.add_event(
            event_type="alert_history",
            title="Alert: Suspicious domain",
            severity="warning",
            domain="test.com",
            source="test",
        )

        query = TimelineQuery(domain="test.com", hours_back=24)
        events = soc.get_timeline_events(query)
        assert len(events) >= 2

    def test_stats(self, soc: EnterpriseSOCService) -> None:
        """Get orchestrator statistics."""
        soc.add_ioc(IOCType.DOMAIN, "stats-test.com", source="test")
        stats = soc.get_stats()
        assert stats["iocs"] >= 1
        assert "playbooks" in stats
        assert "cases" in stats
        assert "alerts" in stats

    def test_permission_check(self, soc: EnterpriseSOCService) -> None:
        """Verify RBAC permission checks work."""
        from src.services.enterprise_soc.rbac import Permission

        assert soc.check_permission("ADMIN", Permission.IOC_READ)
        assert soc.check_permission("ANALYST", Permission.ALERT_ACKNOWLEDGE)
        assert not soc.check_permission("AUDITOR", Permission.IOC_CREATE)

    def test_ai_assistant_tools(self, soc: EnterpriseSOCService) -> None:
        """AI Assistant tools are wired and functional."""
        tools = soc.ai_assistant.get_available_tools()
        assert "search_ioc" in tools
        assert "search_alerts" in tools
        assert "search_cases" in tools
        assert "analyze_domain" in tools
        assert "get_timeline" in tools
        assert "generate_report" in tools

    def test_connector_manager(self, soc: EnterpriseSOCService) -> None:
        """Connector manager is initialized with all connectors."""
        assert soc.connector_manager is not None
        assert len(soc.connector_manager.connectors) == 6
        assert "abuse_ch" in soc.connector_manager.connectors
        assert "urlhaus" in soc.connector_manager.connectors

    def test_dashboard_metrics(self, soc: EnterpriseSOCService) -> None:
        """Dashboard generates without errors."""
        dashboard = soc.get_dashboard(period_hours=24)
        assert dashboard is not None
        assert dashboard.period_hours == 24

    def test_security_report(self, soc: EnterpriseSOCService) -> None:
        """Security report generates without errors."""
        report = soc.get_security_report()
        assert report is not None
        assert "audit_log_integrity" in report

    def test_performance_report(self, soc: EnterpriseSOCService) -> None:
        """Performance report generates without errors."""
        report = soc.get_performance()
        assert report is not None
        assert report.cache_hit_rate >= 0.0

    def test_ask_assistant_legacy(self, soc: EnterpriseSOCService) -> None:
        """Assistant handles legacy query types."""
        response = soc.ask_assistant(
            query_type="summarize",
            domain="test.com",
            ioc_matches=[{"severity": "high", "confidence": 0.8}],
        )
        assert response is not None
        assert response.response_type == "summary"
        assert response.confidence > 0.0
        assert len(response.evidence_cited) > 0
        assert response.reasoning != ""

    def test_ask_assistant_new_tools(self, soc: EnterpriseSOCService) -> None:
        """Assistant handles new tool-based query types."""
        soc.add_ioc(IOCType.DOMAIN, "tool-test.com", source="test")
        response = soc.ask_assistant(
            query_type="search_ioc",
            query="tool-test",
        )
        assert response is not None
        assert response.confidence > 0.0
        assert len(response.evidence_cited) > 0

    def test_event_bus_publishes_events(self, soc: EnterpriseSOCService) -> None:
        """Event bus receives published events."""
        from src.services.enterprise_soc.event_bus import EventType

        # Publish an event and verify it was created
        event = soc.event_bus.publish(EventType.IOC_CREATED, source="test")
        assert event is not None
        assert event.event_type == EventType.IOC_CREATED
        assert event.source == "test"
        # Verify the event is in history
        assert event in soc.event_bus._history

    def test_connector_health_check(self, soc: EnterpriseSOCService) -> None:
        """Connector health check returns results for all connectors."""
        results = soc.connector_manager.health_check_all()
        assert len(results) == 6
        for name, check in results.items():
            assert "status" in check
