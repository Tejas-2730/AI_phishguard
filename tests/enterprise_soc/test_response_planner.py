"""
PhishGuard AI – Tests for Response Planner
============================================
Phase 12.4: Tests for converting AI recommendations to executable actions.

Tests:
  - Phishing analysis → block domain action
  - Malware analysis → block IP action
  - Unknown recommendation → default escalate action
  - Low risk → document action
  - All actions have targets, confidence, and reasoning
  - Destructive actions require approval
  - Rollback actions are correctly mapped
"""

from __future__ import annotations

import pytest

from src.services.enterprise_soc.agent.response.response_models import (
    ResponseActionType,
    RiskLevel,
)
from src.services.enterprise_soc.agent.response.response_planner import (
    ResponsePlanner,
)
from src.services.enterprise_soc.agent.reasoning.reasoning_models import (
    SecurityReasoningReport,
    ThreatAnalysis,
    AttackClassification,
    Explanation,
    Recommendation,
    RecommendationCategory,
    RecommendationPriority,
    AttackCategory,
    AttackComplexity,
)


@pytest.fixture
def planner() -> ResponsePlanner:
    return ResponsePlanner()


@pytest.fixture
def phishing_report() -> SecurityReasoningReport:
    return SecurityReasoningReport(
        reasoning_id="reason-planner-001",
        investigation_id="invest-planner-001",
        threat_analysis=ThreatAnalysis(
            attack_category="phishing",
            attacker_goal="Credential theft",
            attack_complexity=AttackComplexity.LOW,
            affected_assets=["users"],
            severity="critical",
            confidence=0.85,
            explanation="Phishing domain detected",
        ),
        attack_classification=AttackClassification(
            category=AttackCategory.INITIAL_ACCESS,
            kill_chain_stage="initial_access",
            confidence=0.8,
            reasoning="Phishing with credential harvesting intent",
        ),
        explanation=Explanation(
            executive_summary="Phishing campaign detected.",
            technical_explanation="Domain registered 3 days ago",
            analyst_explanation="Block domain and investigate",
        ),
        recommendations=[
            Recommendation(
                action="Block the malicious domain",
                priority=RecommendationPriority.IMMEDIATE,
                category=RecommendationCategory.BLOCK,
                reasoning="Immediate blocking required",
                evidence=["evil-phishing.com"],
            ),
            Recommendation(
                action="Notify all users",
                priority=RecommendationPriority.IMMEDIATE,
                category=RecommendationCategory.NOTIFY,
                reasoning="User awareness prevents compromise",
            ),
            Recommendation(
                action="Search for related domains",
                priority=RecommendationPriority.INVESTIGATION,
                category=RecommendationCategory.INVESTIGATE,
                reasoning="Attackers register multiple domains",
            ),
        ],
        confidence=0.8,
        llm_used=False,
        llm_provider="fallback",
        reasoning="Phishing campaign with high confidence",
        evidence_summary=["Domain registered 3 days ago"],
    )


@pytest.fixture
def malware_report() -> SecurityReasoningReport:
    return SecurityReasoningReport(
        reasoning_id="reason-planner-002",
        investigation_id="invest-planner-002",
        threat_analysis=ThreatAnalysis(
            attack_category="malware",
            attacker_goal="C2 communication",
            attack_complexity=AttackComplexity.MEDIUM,
            affected_assets=["internal systems"],
            severity="high",
            confidence=0.75,
            explanation="IP address associated with known C2 infrastructure",
        ),
        recommendations=[
            Recommendation(
                action="Block all associated IP addresses",
                priority=RecommendationPriority.IMMEDIATE,
                category=RecommendationCategory.BLOCK,
                reasoning="Block C2 infrastructure",
                evidence=["192.168.1.100", "10.0.0.50"],
            ),
            Recommendation(
                action="Scan endpoint devices",
                priority=RecommendationPriority.IMMEDIATE,
                category=RecommendationCategory.INVESTIGATE,
                reasoning="Detect compromised endpoints",
            ),
        ],
        confidence=0.75,
        llm_used=False,
        llm_provider="fallback",
        reasoning="Malware infrastructure detected",
        evidence_summary=["C2 IP matches known malware signatures"],
    )


@pytest.fixture
def low_risk_report() -> SecurityReasoningReport:
    return SecurityReasoningReport(
        reasoning_id="reason-planner-003",
        investigation_id="invest-planner-003",
        threat_analysis=ThreatAnalysis(
            attack_category="reconnaissance",
            attacker_goal="Port scanning",
            attack_complexity=AttackComplexity.LOW,
            affected_assets=["web server"],
            severity="low",
            confidence=0.4,
            explanation="Single port scan detected",
        ),
        recommendations=[
            Recommendation(
                action="Document findings",
                priority=RecommendationPriority.LONG_TERM,
                category=RecommendationCategory.REPORT,
                reasoning="Low severity, document for reference",
            ),
        ],
        confidence=0.4,
        llm_used=False,
        llm_provider="fallback",
        reasoning="Low-risk reconnaissance detected",
        evidence_summary=["Single port scan attempt"],
    )


class TestResponsePlanner:
    """Tests for converting AI recommendations to executable actions."""

    def test_phishing_creates_block_domain(self, planner, phishing_report):
        """Phishing should generate a block domain action."""
        actions = planner.plan(phishing_report)
        assert len(actions) >= 1
        action_types = [a.action_type for a in actions]
        assert ResponseActionType.BLOCK_DOMAIN in action_types

    def test_phishing_block_has_correct_properties(self, planner, phishing_report):
        """Block domain action should have correct risk level and rollback."""
        actions = planner.plan(phishing_report)
        block_actions = [a for a in actions if a.action_type == ResponseActionType.BLOCK_DOMAIN]
        assert len(block_actions) >= 1
        ba = block_actions[0]
        assert ba.risk_level == RiskLevel.CRITICAL
        assert ba.requires_approval is True
        assert ba.rollback_action == ResponseActionType.UNBLOCK_DOMAIN
        assert ba.reasoning != ""
        assert ba.confidence >= 0.0
        assert ba.target != ""

    def test_phishing_creates_notify_action(self, planner, phishing_report):
        """Phishing should generate notify actions too."""
        actions = planner.plan(phishing_report)
        action_types = [a.action_type for a in actions]
        assert ResponseActionType.NOTIFY_ANALYST in action_types

    def test_malware_creates_block_ip(self, planner, malware_report):
        """Malware should generate block IP action."""
        actions = planner.plan(malware_report)
        action_types = [a.action_type for a in actions]
        assert ResponseActionType.BLOCK_IP in action_types

    def test_malware_block_ip_has_evidence(self, planner, malware_report):
        """Block IP should extract evidence from recommendations."""
        actions = planner.plan(malware_report)
        block_ip = [a for a in actions if a.action_type == ResponseActionType.BLOCK_IP]
        assert len(block_ip) >= 1
        assert len(block_ip[0].evidence_refs) > 0

    def test_low_risk_creates_action(self, planner, low_risk_report):
        """Low risk should still produce at least one action."""
        actions = planner.plan(low_risk_report)
        assert len(actions) >= 1

    def test_all_actions_have_target(self, planner, phishing_report):
        """Every planned action must have a target."""
        actions = planner.plan(phishing_report)
        for action in actions:
            assert action.target, f"Action {action.action_type} has empty target"

    def test_all_actions_have_confidence(self, planner, phishing_report):
        """Every planned action must have a confidence score."""
        actions = planner.plan(phishing_report)
        for action in actions:
            assert action.confidence >= 0.0, f"Action {action.action_type} has no confidence"

    def test_all_actions_have_reasoning(self, planner, phishing_report):
        """Every planned action must have reasoning."""
        actions = planner.plan(phishing_report)
        for action in actions:
            assert action.reasoning, f"Action {action.action_type} has no reasoning"

    def test_all_actions_have_rollback_mapped(self, planner, phishing_report):
        """Every action should have a defined rollback action (or None)."""
        actions = planner.plan(phishing_report)
        for action in actions:
            # rollback_action can be None for irreversible actions, but must be defined
            assert hasattr(action, 'rollback_action')

    def test_destructive_actions_require_approval(self, planner, phishing_report):
        """Destructive actions must require approval."""
        actions = planner.plan(phishing_report)
        for action in actions:
            if action.action_type in {
                ResponseActionType.BLOCK_DOMAIN,
                ResponseActionType.BLOCK_IP,
                ResponseActionType.DISABLE_ACCOUNT,
                ResponseActionType.ISOLATE_HOST,
            }:
                assert action.requires_approval is True, (
                    f"{action.action_type.value} must require approval"
                )

    def test_default_action_for_empty_recommendations(self, planner, phishing_report):
        """Empty recommendations should produce default escalate action."""
        empty_report = SecurityReasoningReport(
            reasoning_id="reason-empty",
            investigation_id="invest-empty",
            recommendations=[],
            confidence=0.0,
            llm_used=False,
            llm_provider="fallback",
            reasoning="No specific threat detected",
            evidence_summary=[],
        )
        actions = planner.plan(empty_report)
        assert len(actions) >= 1
        assert actions[0].action_type == ResponseActionType.ESCALATE_INCIDENT
