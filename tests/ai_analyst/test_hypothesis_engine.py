"""Tests for AI Analyst Hypothesis Engine."""

from __future__ import annotations

import pytest

from src.services.enterprise_soc.agent.ai_analyst.hypothesis_engine import (
    HypothesisEngine,
    HYPOTHESIS_TEMPLATES,
)
from src.services.enterprise_soc.agent.ai_analyst.analyst_models import (
    HypothesisStatus,
)
from src.services.enterprise_soc.agent.investigation.investigation_models import (
    InvestigationReport,
    RootCause,
    RootCauseType,
    EvidenceItem,
    EvidenceSource,
)


class TestHypothesisEngine:
    """Test hypothesis generation and scoring."""

    @pytest.fixture
    def engine(self):
        return HypothesisEngine()

    def test_initialization(self, engine):
        """Test engine initializes with templates."""
        assert len(HYPOTHESIS_TEMPLATES) >= 5
        assert any(t["title"] == "Credential Phishing" for t in HYPOTHESIS_TEMPLATES)

    def test_generate_hypotheses_phishing(self, engine):
        """Test hypothesis generation with phishing evidence."""
        evidence = [
            EvidenceItem(
                evidence_type="ioc_match",
                summary="Phishing domain detected with malicious URL",
                confidence=0.9,
                data={"ioc_type": "domain", "value": "phish-evil.com"},
                source=EvidenceSource.THREAT_INTELLIGENCE,
            ),
            EvidenceItem(
                evidence_type="ioc_match",
                summary="Credential harvesting page detected on phishing domain",
                confidence=0.85,
                data={"ioc_type": "url", "value": "https://phish-evil.com/login"},
                source=EvidenceSource.THREAT_INTELLIGENCE,
            ),
            EvidenceItem(
                evidence_type="ioc_match",
                summary="MFA bypass attempt detected",
                confidence=0.75,
                data={"ioc_type": "email", "value": "user@corp.com"},
                source=EvidenceSource.ALERT_ENGINE,
            ),
        ]
        rc = RootCause(
            root_cause=RootCauseType.PHISHING_CAMPAIGN,
            confidence=0.85,
        )
        report = InvestigationReport(
            investigation_id="inv-001",
            evidence=evidence,
            root_cause=rc,
            risk_score=85.0,
            confidence=0.8,
        )

        hypotheses = engine.generate_hypotheses(report)
        assert len(hypotheses) >= 5
        assert hypotheses[0].confidence > 0.5  # Top hypothesis should have good confidence

    def test_get_top_hypothesis(self, engine):
        """Test ranking returns highest confidence first."""
        from src.services.enterprise_soc.agent.ai_analyst.analyst_models import Hypothesis

        h1 = Hypothesis(title="A", confidence=0.9)
        h2 = Hypothesis(title="B", confidence=0.5)
        h3 = Hypothesis(title="C", confidence=0.2)

        top = HypothesisEngine.get_top_hypothesis([h1, h2, h3])
        assert top.title == "A"
        assert top.confidence == 0.9

    def test_get_top_hypothesis_empty(self, engine):
        """Test get_top_hypothesis returns None for empty list."""
        assert HypothesisEngine.get_top_hypothesis([]) is None

    def test_get_confirmed_hypotheses(self, engine):
        """Test filtering confirmed/likely hypotheses."""
        from src.services.enterprise_soc.agent.ai_analyst.analyst_models import Hypothesis

        h1 = Hypothesis(title="A", confidence=0.9, status=HypothesisStatus.CONFIRMED)
        h2 = Hypothesis(title="B", confidence=0.7, status=HypothesisStatus.LIKELY)
        h3 = Hypothesis(title="C", confidence=0.2, status=HypothesisStatus.REJECTED)

        confirmed = HypothesisEngine.get_confirmed_hypotheses([h1, h2, h3])
        assert len(confirmed) == 2
        assert h1 in confirmed
        assert h2 in confirmed
        assert h3 not in confirmed

    def test_get_rejected_hypotheses(self, engine):
        """Test filtering rejected hypotheses."""
        from src.services.enterprise_soc.agent.ai_analyst.analyst_models import Hypothesis

        h1 = Hypothesis(title="A", confidence=0.1, status=HypothesisStatus.REJECTED)
        h2 = Hypothesis(title="B", confidence=0.7, status=HypothesisStatus.LIKELY)

        rejected = HypothesisEngine.get_rejected_hypotheses([h1, h2])
        assert len(rejected) == 1
        assert h1 in rejected
        assert h2 not in rejected

    def test_unknown_root_cause(self, engine):
        """Test hypothesis generation with unknown root cause."""
        rc = RootCause(
            root_cause=RootCauseType.UNKNOWN,
            confidence=0.3,
        )
        report = InvestigationReport(
            investigation_id="inv-002",
            evidence=[],
            root_cause=rc,
            risk_score=50.0,
            confidence=0.5,
        )

        hypotheses = engine.generate_hypotheses(report)
        assert len(hypotheses) >= 5
        # Top hypothesis should have moderate confidence for unknown
        assert hypotheses[0].confidence > 0

    def test_flatten_evidence(self, engine):
        """Test evidence flattening for keyword matching."""
        evidence = [
            EvidenceItem(
                evidence_type="ioc_match",
                summary="Phishing URL detected",
                confidence=0.9,
                data={"ioc_type": "url", "value": "https://phish.com"},
                source=EvidenceSource.THREAT_INTELLIGENCE,
            ),
        ]
        text = HypothesisEngine._flatten_evidence(evidence)
        assert "phishing" in text
        assert "ioc_match" in text
