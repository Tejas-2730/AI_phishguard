"""
Tests for AI Security Reasoning Engine (Phase 12.3).

Tests:
  - AIReasoningEngine full pipeline
  - ThreatAnalyzer phishing/malware analysis
  - AttackClassifier MITRE ATT&CK mapping
  - ExplanationGenerator multi-tier explanations
  - RecommendationEngine priority generation
  - Confidence scoring
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
from datetime import datetime, timezone

from src.services.enterprise_soc.agent.reasoning.reasoning_engine import (
    AIReasoningEngine,
)
from src.services.enterprise_soc.agent.reasoning.threat_analyzer import (
    ThreatAnalyzer,
)
from src.services.enterprise_soc.agent.reasoning.attack_classifier import (
    AttackClassifier,
)
from src.services.enterprise_soc.agent.reasoning.explanation_generator import (
    ExplanationGenerator,
)
from src.services.enterprise_soc.agent.reasoning.recommendation_engine import (
    RecommendationEngine,
)
from src.services.enterprise_soc.agent.reasoning.reasoning_models import (
    AttackCategory,
    AttackComplexity,
    Recommendation,
    RecommendationPriority,
    SecurityReasoningReport,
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


def _create_phishing_report() -> InvestigationReport:
    """Create a phishing investigation report for testing."""
    return InvestigationReport(
        decision_id="dec-phish",
        event_id="evt-phish",
        risk_level=RiskLevel.CRITICAL,
        risk_score=92.0,
        confidence=0.85,
        status=InvestigationStatus.COMPLETED,
        evidence=[
            EvidenceItem(
                source=EvidenceSource.IOC_REPOSITORY,
                evidence_type="ioc_match",
                confidence=0.9,
                data={
                    "ioc_type": "domain",
                    "value": "secure-login-google.com",
                    "severity": "critical",
                },
                relationship="ioc_match",
                summary="Critical severity domain IOC: secure-login-google.com",
            ),
            EvidenceItem(
                source=EvidenceSource.GRAPH_EXPLORER,
                evidence_type="ioc_graph",
                confidence=0.7,
                data={"nodes": [], "edges": []},
                relationship="infrastructure",
                summary="Domain shares IP infrastructure with known phishing kits",
            ),
        ],
        root_cause=RootCause(
            root_cause=RootCauseType.PHISHING_CAMPAIGN,
            explanation="Domain impersonates Google login page for credential theft",
            confidence=0.85,
            indicators=["Domain registered 3 days ago", "Google lookalike domain"],
        ),
        recommended_actions=[
            "IMMEDIATE: Block domain at perimeter",
            "URGENT: Alert users about phishing campaign",
        ],
        created_at=datetime.now(timezone.utc).isoformat(),
    )


def _create_malware_report() -> InvestigationReport:
    """Create a malware investigation report for testing."""
    return InvestigationReport(
        decision_id="dec-mal",
        event_id="evt-mal",
        risk_level=RiskLevel.CRITICAL,
        risk_score=95.0,
        confidence=0.92,
        status=InvestigationStatus.COMPLETED,
        evidence=[
            EvidenceItem(
                source=EvidenceSource.IOC_REPOSITORY,
                evidence_type="ioc_match",
                confidence=0.95,
                data={
                    "ioc_type": "sha256",
                    "value": "a1b2c3d4e5f6...",
                    "severity": "critical",
                },
                relationship="ioc_match",
                summary="Critical severity hash IOC associated with known malware",
            ),
            EvidenceItem(
                source=EvidenceSource.INTELLIGENCE_TIMELINE,
                evidence_type="timeline_event",
                confidence=0.8,
                data={"event_type": "malware_infrastructure"},
                relationship="timeline",
                summary="C2 infrastructure observed in intelligence timeline",
            ),
        ],
        root_cause=RootCause(
            root_cause=RootCauseType.MALWARE_INFRASTRUCTURE,
            explanation="Infrastructure associated with malware command and control",
            confidence=0.92,
            indicators=["Known malware hash", "C2 server detected"],
        ),
        recommended_actions=[
            "IMMEDIATE: Block C2 IP addresses",
            "URGENT: Scan for compromised endpoints",
        ],
        created_at=datetime.now(timezone.utc).isoformat(),
    )


# ═════════════════════════════════════════════════════════════════
#  AI REASONING ENGINE
# ═════════════════════════════════════════════════════════════════


class TestAIReasoningEngine:
    """Tests for AIReasoningEngine full pipeline."""

    @pytest.fixture
    def engine(self) -> AIReasoningEngine:
        return AIReasoningEngine()

    def test_reason_phishing(self, engine: AIReasoningEngine) -> None:
        """Full pipeline should produce a complete reasoning report for phishing."""
        report = _create_phishing_report()
        result = engine.reason(report)

        assert result is not None
        assert result.reasoning_id is not None
        assert result.investigation_id == report.investigation_id
        assert result.threat_analysis is not None
        assert result.attack_classification is not None
        assert result.explanation is not None
        assert len(result.recommendations) > 0
        assert result.confidence > 0.0

    def test_reason_malware(self, engine: AIReasoningEngine) -> None:
        """Full pipeline should work for malware investigations."""
        report = _create_malware_report()
        result = engine.reason(report)

        assert result is not None
        assert result.threat_analysis is not None
        assert result.attack_classification is not None
        assert result.explanation is not None

    def test_reasoning_contains_evidence(self, engine: AIReasoningEngine) -> None:
        """Every AI output must contain evidence, confidence, reasoning."""
        report = _create_phishing_report()
        result = engine.reason(report)

        assert len(result.evidence_summary) > 0
        assert result.confidence > 0.0
        assert len(result.reasoning) > 0

    def test_reasoning_uses_fallback_llm(self, engine: AIReasoningEngine) -> None:
        """By default, reasoning engine should use fallback (no API key)."""
        report = _create_phishing_report()
        result = engine.reason(report)

        assert not result.llm_used
        assert result.llm_provider == "fallback"

    def test_reasoning_stores_result(self, engine: AIReasoningEngine) -> None:
        """Reasoning result should be retrievable after generation."""
        report = _create_phishing_report()
        result = engine.reason(report)

        retrieved = engine.get_reasoning(result.reasoning_id)
        assert retrieved is not None
        assert retrieved.reasoning_id == result.reasoning_id

    def test_reasoning_returns_recommendations(self, engine: AIReasoningEngine) -> None:
        """Recommendations should have proper priority levels."""
        report = _create_phishing_report()
        result = engine.reason(report)

        priorities = {r.priority for r in result.recommendations}
        assert RecommendationPriority.IMMEDIATE in priorities
        assert RecommendationPriority.INVESTIGATION in priorities


# ═════════════════════════════════════════════════════════════════
#  THREAT ANALYZER
# ═════════════════════════════════════════════════════════════════


class TestThreatAnalyzer:
    """Tests for ThreatAnalyzer."""

    @pytest.fixture
    def analyzer(self) -> ThreatAnalyzer:
        return ThreatAnalyzer()

    def test_analyze_phishing(self, analyzer: ThreatAnalyzer) -> None:
        """Phishing report should yield phishing analysis."""
        report = _create_phishing_report()
        result = analyzer.analyze(report)

        assert "phishing" in result.attack_category.lower()
        assert result.severity in ("high", "critical")
        assert result.confidence > 0.0
        assert len(result.attacker_goal) > 0
        assert len(result.affected_assets) > 0

    def test_analyze_malware(self, analyzer: ThreatAnalyzer) -> None:
        """Malware report should yield malware analysis."""
        report = _create_malware_report()
        result = analyzer.analyze(report)

        assert "malware" in result.attack_category.lower()
        assert result.severity in ("high", "critical")

    def test_complexity_assessment(self, analyzer: ThreatAnalyzer) -> None:
        """Complexity should be correctly assessed."""
        report = _create_phishing_report()
        result = analyzer.analyze(report)

        assert isinstance(result.attack_complexity, AttackComplexity)
        assert result.attack_complexity in AttackComplexity

    def test_explanation_is_meaningful(self, analyzer: ThreatAnalyzer) -> None:
        """Explanation should contain meaningful content."""
        report = _create_phishing_report()
        result = analyzer.analyze(report)

        assert len(result.explanation) > 50
        assert "phishing" in result.explanation.lower() or "threat" in result.explanation.lower()


# ═════════════════════════════════════════════════════════════════
#  ATTACK CLASSIFIER
# ═════════════════════════════════════════════════════════════════


class TestAttackClassifier:
    """Tests for AttackClassifier MITRE ATT&CK mapping."""

    @pytest.fixture
    def classifier(self) -> AttackClassifier:
        return AttackClassifier()

    def test_classify_phishing(self, classifier: AttackClassifier) -> None:
        """Phishing should map to Initial Access category."""
        report = _create_phishing_report()
        result = classifier.classify(report)

        assert result.category == AttackCategory.INITIAL_ACCESS
        assert len(result.techniques) > 0
        # Domain-type evidence maps to Dynamic Resolution (T1568) or Domains (T1583)
        assert any(t.technique_id in ("T1568", "T1583.001", "T1583") for t in result.techniques)

    def test_classify_malware(self, classifier: AttackClassifier) -> None:
        """Malware should map to Command and Control or Resource Development."""
        report = _create_malware_report()
        result = classifier.classify(report)

        assert result.category in (
            AttackCategory.COMMAND_AND_CONTROL,
            AttackCategory.RESOURCE_DEVELOPMENT,
        )
        assert len(result.techniques) > 0

    def test_kill_chain_mapping(self, classifier: AttackClassifier) -> None:
        """Kill chain stage should be correctly determined."""
        report = _create_phishing_report()
        result = classifier.classify(report)

        assert len(result.kill_chain_stage) > 0
        assert result.kill_chain_stage in (
            "Delivery", "Exploitation", "Installation", "Reconnaissance",
            "Collection", "Exfiltration", "Command & Control", "Actions on Objectives",
        )

    def test_confidence_calculation(self, classifier: AttackClassifier) -> None:
        """Confidence should be correctly calculated."""
        report = _create_phishing_report()
        result = classifier.classify(report)

        assert 0.0 < result.confidence <= 1.0


# ═════════════════════════════════════════════════════════════════
#  EXPLANATION GENERATOR
# ═════════════════════════════════════════════════════════════════


class TestExplanationGenerator:
    """Tests for ExplanationGenerator."""

    @pytest.fixture
    def generator(self) -> ExplanationGenerator:
        return ExplanationGenerator()

    def test_generate_all_tiers(self, generator: ExplanationGenerator) -> None:
        """All three explanation tiers should be generated."""
        report = _create_phishing_report()
        result = generator.generate(report)

        assert len(result.executive_summary) > 0
        assert len(result.technical_explanation) > 0
        assert len(result.analyst_explanation) > 0

    def test_executive_tier_is_non_technical(self, generator: ExplanationGenerator) -> None:
        """Executive summary should be business-level."""
        report = _create_phishing_report()
        result = generator.generate(report)

        assert "risk" in result.executive_summary.lower()
        assert len(result.executive_summary) > 30

    def test_technical_tier_contains_evidence(self, generator: ExplanationGenerator) -> None:
        """Technical explanation should reference evidence."""
        report = _create_phishing_report()
        result = generator.generate(report)

        assert "Evidence" in result.technical_explanation or "Collected" in result.technical_explanation
        assert len(result.technical_explanation) > 100

    def test_analyst_tier_contains_guidance(self, generator: ExplanationGenerator) -> None:
        """Analyst explanation should contain actionable guidance."""
        report = _create_phishing_report()
        result = generator.generate(report)

        assert len(result.analyst_explanation) > 50
        assert "Investigation" in result.analyst_explanation or "Guidance" in result.analyst_explanation


# ═════════════════════════════════════════════════════════════════
#  RECOMMENDATION ENGINE
# ═════════════════════════════════════════════════════════════════


class TestRecommendationEngine:
    """Tests for RecommendationEngine."""

    @pytest.fixture
    def engine(self) -> RecommendationEngine:
        return RecommendationEngine()

    def test_generate_phishing_recommendations(self, engine: RecommendationEngine) -> None:
        """Phishing should yield block and notify recommendations."""
        report = _create_phishing_report()
        recs = engine.generate(report)

        assert len(recs) > 0
        priorities = {r.priority for r in recs}
        assert RecommendationPriority.IMMEDIATE in priorities
        assert any("Block" in r.action for r in recs)

    def test_generate_malware_recommendations(self, engine: RecommendationEngine) -> None:
        """Malware should yield investigate and block recommendations."""
        report = _create_malware_report()
        recs = engine.generate(report)

        assert len(recs) > 0
        assert RecommendationPriority.IMMEDIATE in {r.priority for r in recs}

    def test_generate_risk_based_recs(self, engine: RecommendationEngine) -> None:
        """High risk should trigger incident response recommendations."""
        report = _create_phishing_report()
        recs = engine.generate(report)

        assert any("incident response" in r.action.lower() for r in recs)

    def test_recommendation_contains_reasoning(self, engine: RecommendationEngine) -> None:
        """Every recommendation must contain reasoning."""
        report = _create_phishing_report()
        recs = engine.generate(report)

        for rec in recs:
            assert len(rec.reasoning) > 0

    def test_get_immediate_recommendations(self, engine: RecommendationEngine) -> None:
        """Filtering immediate recommendations should work."""
        report = _create_phishing_report()
        recs = engine.generate(report)

        immediate = RecommendationEngine.get_immediate_recommendations(recs)
        assert all(r.priority == RecommendationPriority.IMMEDIATE for r in immediate)
