"""Tests for AI Analyst Attack Narrative Generator."""

from __future__ import annotations

import pytest

from src.services.enterprise_soc.agent.ai_analyst.attack_narrative import (
    AttackNarrativeGenerator,
    ROOT_CAUSE_NARRATIVES,
)
from src.services.enterprise_soc.agent.investigation.investigation_models import (
    InvestigationReport,
    RootCause,
    RootCauseType,
    EvidenceItem,
    EvidenceSource,
)


class TestAttackNarrativeGenerator:
    """Test attack narrative generation."""

    @pytest.fixture
    def generator(self):
        return AttackNarrativeGenerator()

    def test_initialization(self, generator):
        """Test generator initializes."""
        assert RootCauseType.PHISHING_CAMPAIGN in ROOT_CAUSE_NARRATIVES
        assert len(ROOT_CAUSE_NARRATIVES[RootCauseType.PHISHING_CAMPAIGN]) >= 3

    def test_generate_phishing_narrative(self, generator):
        """Test narrative generation for phishing incident."""
        evidence = [
            EvidenceItem(
                evidence_type="ioc_match",
                summary="Phishing link detected in email",
                confidence=0.9,
                data={"ioc_type": "url", "value": "https://phish.com"},
                source=EvidenceSource.IOC_REPOSITORY,
            ),
        ]
        rc = RootCause(root_cause=RootCauseType.PHISHING_CAMPAIGN, confidence=0.85)
        report = InvestigationReport(
            investigation_id="inv-001",
            evidence=evidence, root_cause=rc,
            risk_score=85.0, confidence=0.8,
        )

        narrative = generator.generate(report)
        assert len(narrative.events) >= 3
        assert narrative.summary != ""
        assert narrative.confidence > 0

    def test_generate_unknown_narrative(self, generator):
        """Test narrative generation with unknown root cause."""
        rc = RootCause(root_cause=RootCauseType.UNKNOWN, confidence=0.3)
        report = InvestigationReport(
            investigation_id="inv-002",
            evidence=[], root_cause=rc,
            risk_score=50.0, confidence=0.5,
        )

        narrative = generator.generate(report)
        assert len(narrative.events) >= 3  # Template events should still be generated
        assert "unknown" in narrative.summary.lower() or "investigation" in narrative.summary.lower()

    def test_attacker_profile(self, generator):
        """Test attacker profile generation."""
        rc = RootCause(root_cause=RootCauseType.PHISHING_CAMPAIGN, confidence=0.8)
        report = InvestigationReport(
            investigation_id="inv-003",
            evidence=[], root_cause=rc,
            risk_score=80, confidence=0.8,
        )
        summary = generator.generate(report)
        assert summary.attacker_profile != ""
        assert "phishing" in summary.attacker_profile.lower()

    def test_events_from_evidence(self, generator):
        """Test extracting events from evidence items."""
        evidence = [
            EvidenceItem(
                evidence_type="ioc_match",
                summary="Malicious domain detected",
                confidence=0.9,
                data={"ioc_type": "domain", "value": "evil.com"},
                source=EvidenceSource.IOC_REPOSITORY,
            ),
            EvidenceItem(
                evidence_type="reputation_check",
                summary="IP has malicious reputation",
                confidence=0.7,
                data={"score": 95},
                source=EvidenceSource.IOC_REPOSITORY,
            ),
        ]
        events = generator._events_from_evidence(evidence)
        assert len(events) == 2
        assert events[0].confidence == 0.9
