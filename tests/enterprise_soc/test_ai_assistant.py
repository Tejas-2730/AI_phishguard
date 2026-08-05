"""
Tests for Enterprise SOC – AI Security Assistant (Phase 10/11).
"""

from __future__ import annotations

import pytest

from src.services.enterprise_soc.ai_security_assistant import (
    AISecurityAssistant, AssistantResponse, InvestigationSummary,
    AttackPathAnalysis, AnomalyReport,
)
from src.services.enterprise_soc.ioc_repository import IOCRepository, IOCType
from src.services.enterprise_soc.alert_engine import AlertEngine
from src.services.enterprise_soc.case_management import CaseManagementEngine
from src.services.enterprise_soc.intelligence_timeline import IntelligenceTimelineEngine
from src.services.enterprise_soc.soc_reporting import SOCReportingEngine


@pytest.fixture
def ioc_repo() -> IOCRepository:
    repo = IOCRepository()
    repo.add_ioc(IOCType.DOMAIN, "evil.com", confidence=0.9,
                 source="test", tags=["phishing"])
    repo.add_ioc(IOCType.IPV4, "192.168.1.1", confidence=0.8,
                 source="test")
    return repo


@pytest.fixture
def alert_engine() -> AlertEngine:
    engine = AlertEngine()
    engine.generate_alert(title="Test Alert", description="Test alert description",
                          domain="evil.com", priority="high", source="ioc_match")
    return engine


@pytest.fixture
def case_engine() -> CaseManagementEngine:
    engine = CaseManagementEngine()
    engine.create_case(title="Test Case", domains=["evil.com"])
    return engine


@pytest.fixture
def timeline_engine() -> IntelligenceTimelineEngine:
    engine = IntelligenceTimelineEngine()
    engine.add_event(
        event_type="domain_scan", title="Scan: evil.com",
        domain="evil.com", severity="warning",
    )
    return engine


@pytest.fixture
def reporting_engine() -> SOCReportingEngine:
    return SOCReportingEngine()


class TestAISecurityAssistant:
    """Tests for the AI Security Assistant."""

    def test_initialization(self, ioc_repo: IOCRepository) -> None:
        assistant = AISecurityAssistant(ioc_repo=ioc_repo)
        assert assistant is not None
        assert assistant.ioc_repo is ioc_repo

    def test_get_available_tools(self, ioc_repo: IOCRepository) -> None:
        assistant = AISecurityAssistant(ioc_repo=ioc_repo)
        tools = assistant.get_available_tools()
        assert "search_ioc" in tools
        assert "search_alerts" in tools
        assert "search_cases" in tools
        assert "analyze_domain" in tools
        assert "get_timeline" in tools
        assert "generate_report" in tools

    def test_execute_tool_search_ioc(self, ioc_repo: IOCRepository) -> None:
        assistant = AISecurityAssistant(ioc_repo=ioc_repo)
        response = assistant.execute_tool("search_ioc", query="evil")
        assert response is not None
        assert response.response_type == "ioc_search"
        assert response.tool_used == "search_ioc"
        assert response.structured_data is not None
        assert len(response.structured_data.get("iocs", [])) > 0

    def test_execute_tool_unknown(self, ioc_repo: IOCRepository) -> None:
        assistant = AISecurityAssistant(ioc_repo=ioc_repo)
        response = assistant.execute_tool("nonexistent_tool")
        assert response.response_type == "error"
        assert response.confidence == 0.0

    def test_execute_tool_search_alerts(self, alert_engine: AlertEngine) -> None:
        assistant = AISecurityAssistant(alert_engine=alert_engine)
        response = assistant.execute_tool("search_alerts", domain="evil.com")
        assert response.response_type == "alert_search"
        assert len(response.evidence_cited) > 0

    def test_execute_tool_search_cases(self, case_engine: CaseManagementEngine) -> None:
        assistant = AISecurityAssistant(case_engine=case_engine)
        response = assistant.execute_tool("search_cases")
        assert response.response_type == "case_search"
        assert response.structured_data is not None

    def test_execute_tool_analyze_domain(
        self, ioc_repo: IOCRepository, alert_engine: AlertEngine,
        case_engine: CaseManagementEngine,
    ) -> None:
        assistant = AISecurityAssistant(
            ioc_repo=ioc_repo, alert_engine=alert_engine, case_engine=case_engine,
        )
        response = assistant.execute_tool("analyze_domain", domain="evil.com")
        assert response.response_type == "domain_analysis"
        assert response.structured_data is not None
        assert response.confidence > 0.0

    def test_execute_tool_get_timeline(
        self, timeline_engine: IntelligenceTimelineEngine,
    ) -> None:
        assistant = AISecurityAssistant(timeline_engine=timeline_engine)
        response = assistant.execute_tool("get_timeline", hours_back=168)
        assert response.response_type == "timeline"
        assert response.structured_data is not None

    def test_execute_tool_generate_report(
        self, reporting_engine: SOCReportingEngine,
    ) -> None:
        assistant = AISecurityAssistant(reporting_engine=reporting_engine)
        response = assistant.execute_tool("generate_report", report_type="daily")
        assert response.response_type == "report"

    def test_summarize_investigation(self, ioc_repo: IOCRepository) -> None:
        assistant = AISecurityAssistant(ioc_repo=ioc_repo)
        response = assistant.summarize_investigation(
            domain="evil.com",
            ioc_matches=[{"severity": "critical", "confidence": 0.9}],
            threat_actor_info={"name": "APT-42", "confidence": "high"},
            campaign_info=["campaign-phish-1"],
        )
        assert response.response_type == "summary"
        assert response.confidence > 0.0
        assert len(response.evidence_cited) > 0

    def test_suggest_hunts(self, ioc_repo: IOCRepository) -> None:
        assistant = AISecurityAssistant(ioc_repo=ioc_repo)
        response = assistant.suggest_hunts(domain="evil.com")
        assert response.response_type == "hunt_suggestion"
        assert response.structured_data is not None
        assert len(response.structured_data.get("suggestions", [])) > 0

    def test_highlight_anomalies(self, ioc_repo: IOCRepository) -> None:
        assistant = AISecurityAssistant(ioc_repo=ioc_repo)
        collector = {
            "whois": {"domain_age_days": 3, "privacy_enabled": True,
                      "registrar_country": "US"},
            "ssl_certificate": {"days_remaining": 15, "certificate_valid": True},
            "geographic_location": {"country": "RU"},
            "http_response": {"redirect_count": 3},
        }
        response = assistant.highlight_anomalies("evil.com", collector)
        assert response.response_type == "anomaly"
        assert response.structured_data is not None
        assert response.structured_data.get("anomaly_count", 0) > 0

    def test_generate_executive_summary(self, ioc_repo: IOCRepository) -> None:
        assistant = AISecurityAssistant(ioc_repo=ioc_repo)
        response = assistant.generate_executive_summary(
            domain="evil.com",
            investigation=InvestigationSummary(
                domain="evil.com", risk_assessment="HIGH",
                key_findings=["Suspicious domain"], iocs_found=5,
            ),
        )
        assert response.response_type == "executive_summary"
        assert "HIGH" in response.content

    def test_get_history(self, ioc_repo: IOCRepository) -> None:
        assistant = AISecurityAssistant(ioc_repo=ioc_repo)
        # summarize_investigation does NOT append to _history
        # suggest_hunts does NOT append to _history
        # But execute_tool DOES append to _history
        assistant.execute_tool("search_ioc", query="evil")
        assistant.execute_tool("search_ioc", query="test")
        history = assistant.get_history(limit=5)
        assert len(history) == 2

    def test_handle_query(self, ioc_repo: IOCRepository) -> None:
        assistant = AISecurityAssistant(ioc_repo=ioc_repo)
        response = assistant.handle_query("analyze_domain", domain="evil.com")
        assert response is not None
        assert response.response_type == "domain_analysis"

    def test_handle_query_unknown(self, ioc_repo: IOCRepository) -> None:
        assistant = AISecurityAssistant(ioc_repo=ioc_repo)
        response = assistant.handle_query("unknown_type")
        assert response.response_type == "error"

    def test_no_fabricated_answers(self, ioc_repo: IOCRepository) -> None:
        """Assistant must not fabricate facts - evidence must be cited."""
        assistant = AISecurityAssistant(ioc_repo=ioc_repo)
        response = assistant.execute_tool("search_ioc", query="nonexistent-domain-xyz-123")
        assert response.evidence_cited is not None
        # Should not claim to have found IOCs when none exist
        iocs = response.structured_data.get("iocs", []) if response.structured_data else []
        assert len(iocs) == 0
