"""Tests for AI Analyst Business Impact Analyzer."""

from __future__ import annotations

import pytest

from src.services.enterprise_soc.agent.ai_analyst.business_impact_analyzer import (
    BusinessImpactAnalyzer,
)
from src.services.enterprise_soc.agent.ai_analyst.analyst_models import (
    ImpactSeverity,
    RecoveryComplexity,
)
from src.services.enterprise_soc.agent.investigation.investigation_models import (
    InvestigationReport,
    RootCause,
    RootCauseType,
)


class TestBusinessImpactAnalyzer:
    """Test business impact analysis."""

    @pytest.fixture
    def analyzer(self):
        return BusinessImpactAnalyzer()

    def test_analyze_data_exfiltration(self, analyzer):
        """Test business impact for data exfiltration."""
        rc = RootCause(root_cause=RootCauseType.DATA_EXFILTRATION, confidence=0.9)
        report = InvestigationReport(
            investigation_id="inv-001",
            evidence=[], root_cause=rc,
            risk_score=95.0, confidence=0.9,
        )

        bi = analyzer.analyze(report)
        assert bi.overall_severity in (ImpactSeverity.HIGH, ImpactSeverity.CRITICAL)
        assert bi.financial_impact["estimated_loss_low"] > 0
        assert len(bi.regulatory_impact["regulations"]) > 0

    def test_analyze_reconnaissance(self, analyzer):
        """Test business impact for reconnaissance."""
        rc = RootCause(root_cause=RootCauseType.RECONNAISSANCE, confidence=0.7)
        report = InvestigationReport(
            investigation_id="inv-002",
            evidence=[], root_cause=rc,
            risk_score=30.0, confidence=0.5,
        )

        bi = analyzer.analyze(report)
        assert bi.overall_severity == ImpactSeverity.LOW
        assert bi.recovery_complexity == RecoveryComplexity.LOW

    def test_analyze_phishing(self, analyzer):
        """Test business impact for phishing."""
        rc = RootCause(root_cause=RootCauseType.PHISHING_CAMPAIGN, confidence=0.85)
        report = InvestigationReport(
            investigation_id="inv-003",
            evidence=[], root_cause=rc,
            risk_score=80.0, confidence=0.8,
        )

        bi = analyzer.analyze(report)
        assert bi.overall_severity != ImpactSeverity.NONE
        assert bi.operational_impact["severity"] != "none"
        assert bi.financial_impact["estimated_loss_low"] > 0

    def test_analyze_unknown(self, analyzer):
        """Test business impact for unknown root cause."""
        rc = RootCause(root_cause=RootCauseType.UNKNOWN, confidence=0.3)
        report = InvestigationReport(
            investigation_id="inv-004",
            evidence=[], root_cause=rc,
            risk_score=50.0, confidence=0.5,
        )

        bi = analyzer.analyze(report)
        assert bi.confidence < 0.5

    def test_severity_mapping(self, analyzer):
        """Test that severity maps correctly from template."""
        rc = RootCause(root_cause=RootCauseType.DATA_EXFILTRATION, confidence=0.9)
        report = InvestigationReport(
            investigation_id="inv-005",
            evidence=[], root_cause=rc,
            risk_score=95.0, confidence=0.9,
        )

        bi = analyzer.analyze(report)
        assert bi.reputation_impact["severity"] == "critical"
        assert bi.regulatory_impact["severity"] == "critical"
