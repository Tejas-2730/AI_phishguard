"""Tests for AI Analyst Blast Radius Estimator."""

from __future__ import annotations

import pytest

from src.services.enterprise_soc.agent.ai_analyst.blast_radius_estimator import (
    BlastRadiusEstimator,
)
from src.services.enterprise_soc.agent.investigation.investigation_models import (
    InvestigationReport,
    RootCause,
    RootCauseType,
    EvidenceItem,
    EvidenceSource,
)


class TestBlastRadiusEstimator:
    """Test blast radius estimation."""

    @pytest.fixture
    def estimator(self):
        return BlastRadiusEstimator()

    def test_estimate_phishing(self, estimator):
        """Test blast radius for phishing incident."""
        evidence = [
            EvidenceItem(
                evidence_type="ioc_match",
                summary="Phishing domain",
                confidence=0.9,
                data={"ioc_type": "domain", "value": "phish-evil.com"},
                source=EvidenceSource.IOC_REPOSITORY,
            ),
        ]
        rc = RootCause(root_cause=RootCauseType.PHISHING_CAMPAIGN, confidence=0.85)
        report = InvestigationReport(
            investigation_id="inv-001",
            evidence=evidence, root_cause=rc,
            risk_score=85.0, confidence=0.8,
        )

        br = estimator.estimate(report)
        assert br.investigation_id == "inv-001"
        assert br.exposure_score > 0
        assert len(br.data_classes_compromised) > 0
        assert "User credentials" in br.data_classes_compromised

    def test_estimate_data_exfiltration(self, estimator):
        """Test blast radius for data exfiltration."""
        rc = RootCause(root_cause=RootCauseType.DATA_EXFILTRATION, confidence=0.9)
        report = InvestigationReport(
            investigation_id="inv-002",
            evidence=[], root_cause=rc,
            risk_score=95.0, confidence=0.9,
        )

        br = estimator.estimate(report)
        assert br.exposure_score > 70
        assert len(br.regulatory_exposure) > 0
        assert "GDPR" in br.regulatory_exposure

    def test_estimate_reconnaissance(self, estimator):
        """Test blast radius for reconnaissance."""
        rc = RootCause(root_cause=RootCauseType.RECONNAISSANCE, confidence=0.7)
        report = InvestigationReport(
            investigation_id="inv-003",
            evidence=[], root_cause=rc,
            risk_score=30.0, confidence=0.5,
        )

        br = estimator.estimate(report)
        assert br.exposure_score < 50
        assert br.total_affected == 0

    def test_domain_extraction(self, estimator):
        """Test domain extraction from evidence."""
        evidence = [
            EvidenceItem(
                evidence_type="ioc_match",
                summary="Domain match",
                confidence=0.8,
                data={"ioc_type": "domain", "value": "evil.com"},
                source=EvidenceSource.IOC_REPOSITORY,
            ),
        ]
        domains = estimator._extract_domains(evidence)
        assert "evil.com" in domains

    def test_identity_extraction(self, estimator):
        """Test identity extraction from evidence."""
        evidence = [
            EvidenceItem(
                evidence_type="ioc_match",
                summary="Email IOC",
                confidence=0.8,
                data={"ioc_type": "email", "value": "user@corp.com"},
                source=EvidenceSource.IOC_REPOSITORY,
            ),
        ]
        identities = estimator._extract_identities(evidence)
        assert "user@corp.com" in identities
