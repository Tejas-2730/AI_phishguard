"""
Tests for Autonomous Investigation Pipeline (Phase 12.2).

Tests:
  - InvestigationEngine with IOC events
  - InvestigationEngine with alert events
  - Critical event auto-investigation
  - Case creation for risk_score >= 90
  - Evidence collection integration
  - Attack path reconstruction
  - Root cause analysis
  - Failure handling
"""

from __future__ import annotations

from typing import Any, Dict, List
from unittest.mock import MagicMock, patch

import pytest
from datetime import datetime, timezone

from src.services.enterprise_soc.agent.investigation.investigation_engine import (
    InvestigationEngine,
)
from src.services.enterprise_soc.agent.investigation.evidence_collector import (
    EvidenceCollector,
)
from src.services.enterprise_soc.agent.investigation.attack_path import (
    AttackPathReconstructor,
)
from src.services.enterprise_soc.agent.investigation.root_cause import (
    RootCauseAnalyzer,
)
from src.services.enterprise_soc.agent.investigation.investigation_models import (
    EvidenceItem,
    EvidenceSource,
    InvestigationReport,
    InvestigationStatus,
    RiskLevel,
    RootCause,
    RootCauseType,
)
from src.services.enterprise_soc.agent.agent_models import (
    AgentAction,
    AgentDecision,
    AgentPriority,
)
from src.database.database import engine, Base


@pytest.fixture(autouse=True)
def init_db():
    """Ensure all database tables exist for tests requiring DB persistence."""
    import src.database.models  # noqa: F401
    import src.database.models_soc  # noqa: F401
    Base.metadata.create_all(bind=engine)
    yield


class TestInvestigationEngine:
    """Tests for InvestigationEngine."""

    @pytest.fixture
    def engine(self) -> InvestigationEngine:
        """Create InvestigationEngine with mocked dependencies."""
        ioc_repo = MagicMock()
        ioc_repo.search_iocs.return_value = []

        alert_engine = MagicMock()
        alert_engine.search_alerts.return_value = []
        alert_engine.get_alert_counts.return_value = {
            "total": 0, "unresolved": 0, "by_status": {}, "by_priority": {},
        }

        timeline_engine = MagicMock()
        timeline_engine.get_domain_timeline.return_value = []
        timeline_engine.get_timeline_stats.return_value = {
            "total_events": 0, "unique_domains": 0, "events_24h": 0, "events_7d": 0,
            "top_domains": [],
        }

        graph_explorer = MagicMock()
        graph_explorer.explore.return_value = MagicMock(
            nodes=[], edges=[], node_count=0, edge_count=0, execution_time_ms=0,
        )

        case_engine = MagicMock()
        case_engine.create_case.return_value = MagicMock(id="case-123")

        return InvestigationEngine(
            ioc_repo=ioc_repo,
            alert_engine=alert_engine,
            timeline_engine=timeline_engine,
            graph_explorer=graph_explorer,
            case_engine=case_engine,
        )

    def test_investigate_critical_event(self, engine: InvestigationEngine) -> None:
        """Investigation of a critical event should produce a complete report."""
        decision = AgentDecision(
            event_id="evt-critical",
            event_type="alert.generated",
            priority=AgentPriority.CRITICAL,
            risk_score=95.0,
            confidence=0.92,
            reasoning="Critical alert detected: malicious IOC with high confidence",
            recommended_action=AgentAction.AUTO_INVESTIGATE,
        )
        report = engine.investigate(decision, event_data={
            "domain": "evil.com",
            "severity": "critical",
            "title": "Critical IOC match",
        })

        assert report is not None
        assert report.investigation_id is not None
        assert report.decision_id == decision.decision_id
        assert report.event_id == "evt-critical"
        assert report.status == InvestigationStatus.COMPLETED
        assert report.risk_score == 95.0
        assert len(report.summary) > 0
        assert len(report.summary_short) > 0
        assert report.investigation_depth >= 0

    def test_investigate_high_risk_event(self, engine: InvestigationEngine) -> None:
        """High risk events should produce investigation reports."""
        decision = AgentDecision(
            event_id="evt-high",
            event_type="ioc.created",
            priority=AgentPriority.HIGH,
            risk_score=75.0,
            confidence=0.8,
            reasoning="High severity IOC detected",
            recommended_action=AgentAction.CREATE_INVESTIGATION,
        )
        report = engine.investigate(decision, event_data={
            "value": "suspicious.com",
            "ioc_type": "domain",
            "severity": "high",
        })

        assert report is not None
        assert report.risk_score == 75.0
        assert report.status == InvestigationStatus.COMPLETED

    def test_auto_case_creation_for_critical(self, engine: InvestigationEngine) -> None:
        """CRITICAL events with risk_score >= 90 should auto-create a SOC case."""
        decision = AgentDecision(
            event_id="evt-case-create",
            event_type="alert.generated",
            priority=AgentPriority.CRITICAL,
            risk_score=95.0,
            confidence=0.95,
            reasoning="Critical threat detected - auto case creation test",
            recommended_action=AgentAction.AUTO_INVESTIGATE,
        )
        report = engine.investigate(decision, event_data={
            "domain": "critical-threat.com",
            "severity": "critical",
        })

        assert report.case_id is not None
        assert report.case_id == "case-123"

    def test_no_case_for_non_critical(self, engine: InvestigationEngine) -> None:
        """Events with risk_score < 90 should NOT auto-create a case."""
        decision = AgentDecision(
            event_id="evt-no-case",
            event_type="ioc.created",
            priority=AgentPriority.HIGH,
            risk_score=75.0,
            confidence=0.7,
            reasoning="High risk but not critical",
            recommended_action=AgentAction.CREATE_INVESTIGATION,
        )
        report = engine.investigate(decision, event_data={
            "domain": "medium-risk.com",
        })

        assert report.case_id is None

    def test_investigation_contains_recommended_actions(
        self, engine: InvestigationEngine,
    ) -> None:
        """Investigation report should contain recommended actions."""
        decision = AgentDecision(
            event_id="evt-actions",
            event_type="alert.generated",
            priority=AgentPriority.CRITICAL,
            risk_score=92.0,
            confidence=0.9,
            reasoning="Critical event requiring actions",
            recommended_action=AgentAction.AUTO_INVESTIGATE,
        )
        report = engine.investigate(decision, event_data={
            "domain": "threat.com",
        })

        assert len(report.recommended_actions) > 0
        assert any("IMMEDIATE" in a or "URGENT" in a for a in report.recommended_actions)

    def test_investigation_handles_error_gracefully(
        self, engine: InvestigationEngine,
    ) -> None:
        """Investigation should handle errors without crashing."""
        # Create an engine with a broken evidence collector
        broken_engine = InvestigationEngine(
            ioc_repo=None,  # No IOC repo - will fail gracefully
        )
        decision = AgentDecision(
            event_id="evt-error",
            event_type="ioc.created",
            priority=AgentPriority.MEDIUM,
            risk_score=50.0,
            confidence=0.5,
            reasoning="Test event",
            recommended_action=AgentAction.MONITOR,
        )
        report = broken_engine.investigate(decision, event_data={
            "domain": "error-test.com",
        })

        assert report is not None
        assert report.status == InvestigationStatus.COMPLETED

    def test_investigation_risk_level_mapping(self, engine: InvestigationEngine) -> None:
        """Risk score should be correctly mapped to RiskLevel."""
        decision = AgentDecision(
            event_id="evt-risk-lvl",
            event_type="alert.generated",
            priority=AgentPriority.CRITICAL,
            risk_score=95.0,
            confidence=0.9,
            reasoning="Test risk level",
            recommended_action=AgentAction.AUTO_INVESTIGATE,
        )
        report = engine.investigate(decision)
        assert report.risk_level == RiskLevel.CRITICAL

    def test_investigate_with_minimal_data(self, engine: InvestigationEngine) -> None:
        """Investigation should work with minimal event data."""
        decision = AgentDecision(
            event_id="evt-minimal",
            event_type="scan.processed",
            priority=AgentPriority.HIGH,
            risk_score=80.0,
            confidence=0.75,
            reasoning="Test with minimal data",
            recommended_action=AgentAction.CREATE_INVESTIGATION,
        )
        report = engine.investigate(decision)

        assert report is not None
        assert report.status == InvestigationStatus.COMPLETED
        assert report.root_cause is not None


class TestEvidenceCollector:
    """Tests for EvidenceCollector."""

    @pytest.fixture
    def collector(self) -> EvidenceCollector:
        return EvidenceCollector()

    def test_collect_with_no_engines(self, collector: EvidenceCollector) -> None:
        """Collector should handle case with no engines available."""
        evidence = collector.collect_all(domain="test.com")
        assert evidence == []

    def test_collect_with_mocked_ioc_repo(self) -> None:
        """Collector should query IOC repo when available."""
        ioc_repo = MagicMock()
        ioc_repo.search_iocs.return_value = []

        collector = EvidenceCollector(ioc_repo=ioc_repo)
        evidence = collector.collect_all(domain="test.com")

        ioc_repo.search_iocs.assert_called_once()
        assert isinstance(evidence, list)

    def test_collect_with_mocked_alert_engine(self) -> None:
        """Collector should query alert engine when available."""
        alert_engine = MagicMock()
        alert_engine.search_alerts.return_value = []
        alert_engine.get_alert_counts.return_value = {
            "total": 0, "unresolved": 0, "by_status": {}, "by_priority": {},
        }

        collector = EvidenceCollector(alert_engine=alert_engine)
        evidence = collector.collect_all(domain="test.com")

        alert_engine.search_alerts.assert_called_once()
        assert isinstance(evidence, list)

    def test_extract_domain(self) -> None:
        """Domain extraction should work from various data keys."""
        assert EvidenceCollector.extract_domain({"domain": "evil.com"}) == "evil.com"
        assert EvidenceCollector.extract_domain({"value": "phish.net"}) == "phish.net"
        assert EvidenceCollector.extract_domain({"other": "data"}) == ""


class TestAttackPathReconstructor:
    """Tests for AttackPathReconstructor."""

    @pytest.fixture
    def reconstructor(self) -> AttackPathReconstructor:
        return AttackPathReconstructor()

    def test_reconstruct_empty(self, reconstructor: AttackPathReconstructor) -> None:
        """Empty input should return empty path."""
        path = reconstructor.reconstruct()
        assert path == []

    def test_reconstruct_with_mocked_ioc_repo(self) -> None:
        """Should build attack path from IOC data."""
        ioc_repo = MagicMock()
        ioc_repo.search_iocs.return_value = []

        reconstructor = AttackPathReconstructor(ioc_repo=ioc_repo)
        path = reconstructor.reconstruct(domain="test.com")

        ioc_repo.search_iocs.assert_called_once()
        assert isinstance(path, list)

    def test_summarize_empty_path(self) -> None:
        """Empty path should return appropriate message."""
        summary = AttackPathReconstructor.summarize_attack_path([])
        assert "No attack path" in summary

    def test_get_graph_view_without_engine(self) -> None:
        """Graph view should work even without GraphExplorer."""
        reconstructor = AttackPathReconstructor()
        result = reconstructor.get_graph_view(domain="test.com")

        assert "nodes" in result
        assert "edges" in result
        assert result["layout"] == "hierarchical"

    def test_entity_ordering(self) -> None:
        """Entities should be ordered by attack chain."""
        entities = [
            {"entity_type": "threat_actor", "entity_value": "APT29", "confidence": 0.8,
             "severity": "high", "stage": "attribution", "metadata": {}},
            {"entity_type": "domain", "entity_value": "evil.com", "confidence": 0.9,
             "severity": "critical", "stage": "command_and_control", "metadata": {}},
            {"entity_type": "ipv4", "entity_value": "1.2.3.4", "confidence": 0.7,
             "severity": "high", "stage": "infrastructure", "metadata": {}},
        ]

        reconstructor = AttackPathReconstructor()
        ordered = reconstructor._order_by_attack_chain(entities)

        assert len(ordered) == 3
        assert ordered[0]["entity_type"] == "domain"
        assert ordered[1]["entity_type"] == "ipv4"
        assert ordered[2]["entity_type"] == "threat_actor"


class TestRootCauseAnalyzer:
    """Tests for RootCauseAnalyzer."""

    @pytest.fixture
    def analyzer(self) -> RootCauseAnalyzer:
        return RootCauseAnalyzer()

    def test_analyze_empty(self, analyzer: RootCauseAnalyzer) -> None:
        """Analysis with no data should return UNKNOWN with low confidence."""
        result = analyzer.analyze()
        assert result.root_cause == RootCauseType.UNKNOWN
        assert result.confidence <= 0.5

    def test_analyze_phishing_domain(self, analyzer: RootCauseAnalyzer) -> None:
        """Domain with phishing keywords should score high for phishing."""
        result = analyzer.analyze(
            domain="secure-login-phish.com",
            ioc_type="url",
            evidence=[
                EvidenceItem(
                    source=EvidenceSource.IOC_REPOSITORY,
                    evidence_type="ioc_match",
                    confidence=0.8,
                    data={"value": "http://secure-login-phish.com/verify"},
                )
            ],
        )
        assert result.root_cause == RootCauseType.PHISHING_CAMPAIGN
        assert result.confidence > 0.3

    def test_analyze_brand_impersonation(self, analyzer: RootCauseAnalyzer) -> None:
        """Domain containing brand names should score high for impersonation."""
        result = analyzer.analyze(
            domain="google-security-login.com",
            ioc_type="domain",
            evidence=[
                EvidenceItem(
                    source=EvidenceSource.GRAPH_EXPLORER,
                    evidence_type="ioc_graph",
                    confidence=0.7,
                    data={"nodes": []},
                )
            ],
        )
        assert result.root_cause == RootCauseType.BRAND_IMPERSONATION
        assert result.confidence > 0.3

    def test_analyze_malware_hash(self, analyzer: RootCauseAnalyzer) -> None:
        """Hash IOCs should score high for malware infrastructure."""
        result = analyzer.analyze(
            ioc_value="a1b2c3d4e5f6",
            ioc_type="sha256",
            evidence=[
                EvidenceItem(
                    source=EvidenceSource.THREAT_INTELLIGENCE,
                    evidence_type="threat_actors",
                    confidence=0.9,
                    data={"actors": ["APT29"]},
                )
            ],
        )
        assert result.root_cause == RootCauseType.MALWARE_INFRASTRUCTURE
        assert result.confidence > 0.3

    def test_analyze_malicious_hosting(self, analyzer: RootCauseAnalyzer) -> None:
        """Evidence of infrastructure reuse should score high for malicious hosting."""
        result = analyzer.analyze(
            domain="hosted-malware.com",
            evidence=[
                EvidenceItem(
                    source=EvidenceSource.IOC_REPOSITORY,
                    evidence_type="related_infrastructure",
                    confidence=0.8,
                    data={"ioc_type": "hosting_provider", "severity": "critical"},
                )
            ],
        )
        assert result.root_cause == RootCauseType.MALICIOUS_HOSTING
        assert result.confidence > 0.3

    def test_root_cause_contains_indicators(self, analyzer: RootCauseAnalyzer) -> None:
        """Root cause should contain supporting indicators."""
        result = analyzer.analyze(
            domain="phishing-google.com",
            ioc_type="domain",
            evidence=[
                EvidenceItem(
                    source=EvidenceSource.IOC_REPOSITORY,
                    evidence_type="ioc_match",
                    confidence=0.9,
                    data={"value": "phishing-google.com", "ioc_type": "domain",
                          "severity": "critical"},
                ),
                EvidenceItem(
                    source=EvidenceSource.ALERT_ENGINE,
                    evidence_type="related_alert",
                    confidence=0.8,
                    data={"title": "Brand impersonation detected"},
                ),
            ],
        )
        assert len(result.indicators) > 0
        assert any("domain" in ind.lower() for ind in result.indicators)
