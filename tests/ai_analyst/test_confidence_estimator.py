"""Tests for AI Analyst Confidence Estimator."""

from __future__ import annotations

import pytest

from src.services.enterprise_soc.agent.ai_analyst.confidence_estimator import (
    ConfidenceEstimator,
)
from src.services.enterprise_soc.agent.investigation.investigation_models import (
    InvestigationReport,
    RootCause,
    RootCauseType,
    EvidenceItem,
    EvidenceSource,
)


class TestConfidenceEstimator:
    """Test confidence estimation."""

    @pytest.fixture
    def estimator(self):
        return ConfidenceEstimator()

    def test_estimate_with_evidence(self, estimator):
        """Test confidence estimation with good evidence."""
        evidence = [
            EvidenceItem(
                evidence_type="ioc_match", summary="Domain match",
                confidence=0.9,
                data={"ioc_type": "domain", "value": "evil.com"},
                source=EvidenceSource.IOC_REPOSITORY,
            ),
            EvidenceItem(
                evidence_type="reputation_check", summary="Malicious reputation",
                confidence=0.8,
                data={"score": 85},
                source=EvidenceSource.IOC_REPOSITORY,
            ),
        ]
        rc = RootCause(root_cause=RootCauseType.PHISHING_CAMPAIGN, confidence=0.85)
        report = InvestigationReport(
            investigation_id="inv-001",
            evidence=evidence, root_cause=rc,
            risk_score=85.0, confidence=0.8,
        )

        cr = estimator.estimate(report)
        assert cr.overall_confidence > 0.5
        assert len(cr.factors) >= 8
        assert cr.explanation != ""

    def test_estimate_no_evidence(self, estimator):
        """Test confidence estimation with no evidence."""
        rc = RootCause(root_cause=RootCauseType.UNKNOWN, confidence=0.0)
        report = InvestigationReport(
            investigation_id="inv-002",
            evidence=[], root_cause=rc,
            risk_score=0.0, confidence=0.0,
        )

        cr = estimator.estimate(report)
        assert cr.overall_confidence < 0.5
        assert len(cr.limitations) > 0
        assert len(cr.missing_evidence) > 0

    def test_evidence_quality_factor(self, estimator):
        """Test evidence quality assessment."""
        evidence = [
            EvidenceItem(
                evidence_type="ioc_match", summary="Match",
                confidence=0.9,
                data={}, source=EvidenceSource.IOC_REPOSITORY,
            ),
        ]
        factor = estimator._assess_evidence_quality(evidence)
        assert factor.score > 0.3
        assert factor.weight > 0

    def test_evidence_quantity_factor(self, estimator):
        """Test evidence quantity assessment."""
        factor = estimator._assess_evidence_quantity([])
        assert factor.score < 0.2

        evidence = [EvidenceItem(
            evidence_type="ioc_match", summary="Test",
            confidence=0.8, data={},
            source=EvidenceSource.IOC_REPOSITORY,
        ) for _ in range(5)]
        factor = estimator._assess_evidence_quantity(evidence)
        assert factor.score > 0.3

    def test_root_cause_clarity_factor(self, estimator):
        """Test root cause clarity assessment."""
        rc = RootCause(root_cause=RootCauseType.PHISHING_CAMPAIGN, confidence=0.85)
        report = InvestigationReport(
            investigation_id="inv-003",
            evidence=[], root_cause=rc,
            risk_score=70, confidence=0.7,
        )

        factor = estimator._assess_root_cause(report)
        assert factor.score > 0.5
        assert "phishing" in factor.explanation.lower()

    def test_unknown_root_cause_factor(self, estimator):
        """Test root cause clarity with unknown."""
        rc = RootCause(root_cause=RootCauseType.UNKNOWN, confidence=0.0)
        report = InvestigationReport(
            investigation_id="inv-004",
            evidence=[], root_cause=rc,
            risk_score=70, confidence=0.7,
        )
        factor = estimator._assess_root_cause(report)
        assert factor.score < 0.5

    def test_missing_evidence_gaps(self, estimator):
        """Test identification of missing evidence types."""
        report = InvestigationReport(
            investigation_id="inv-005",
            evidence=[], root_cause=None,
            risk_score=50, confidence=0.5,
        )
        missing = estimator._identify_missing_evidence(report)
        assert len(missing) >= 3
        assert "IOC correlation data" in missing
