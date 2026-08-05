"""
Tests for SOC Brain data models.
"""

from __future__ import annotations

from src.services.enterprise_soc.brain.brain_models import (
    BrainDecision,
    BrainDecisionType,
    BrainDecisionOutcome,
    BrainPriority,
    BrainTask,
    BrainTaskType,
    BrainTaskStatus,
    PriorityScores,
    ConfidenceBreakdown,
    AlternativeOption,
    ResourceUsage,
    BrainFeedback,
    BrainPolicy,
    BrainGovernanceRecord,
)


class TestBrainDecision:
    """Tests for BrainDecision model."""

    def test_decision_creation(self):
        decision = BrainDecision(
            decision_type=BrainDecisionType.INVESTIGATE,
            source_type="alert",
            source_id="test-123",
            source_summary="Test alert",
            confidence=0.85,
            reasoning="High risk score requires investigation",
            expected_outcome="Evidence collection and root cause analysis",
        )
        assert decision.decision_type == BrainDecisionType.INVESTIGATE
        assert decision.source_type == "alert"
        assert decision.source_id == "test-123"
        assert decision.confidence == 0.85
        assert decision.priority == BrainPriority.MEDIUM
        assert len(decision.decision_id) > 0

    def test_decision_to_dict(self):
        decision = BrainDecision(
            decision_type=BrainDecisionType.BLOCK,
            confidence=0.9,
            reasoning="Critical threat detected",
        )
        d = decision.to_dict()
        assert d["decision_type"] == "block"
        assert d["confidence"] == 0.9
        assert d["status"] == "pending"
        assert "decision_id" in d
        assert "priority_scores" in d
        assert "confidence_breakdown" in d

    def test_decision_to_summary(self):
        decision = BrainDecision(
            decision_type=BrainDecisionType.MONITOR,
            confidence=0.5,
            reasoning="Low risk, monitoring recommended",
        )
        s = decision.to_summary()
        assert s["decision_type"] == "monitor"
        assert "decision_id" in s
        assert "global_priority" in s

    def test_decision_with_alternatives(self):
        decision = BrainDecision(
            decision_type=BrainDecisionType.INVESTIGATE,
            alternative_options=[
                AlternativeOption(
                    decision_type=BrainDecisionType.MONITOR,
                    confidence=0.3,
                    reasoning="Alternative option",
                ),
            ],
        )
        assert len(decision.alternative_options) == 1
        assert decision.alternative_options[0].decision_type == BrainDecisionType.MONITOR


class TestPriorityScores:
    """Tests for PriorityScores."""

    def test_priority_scores_defaults(self):
        scores = PriorityScores()
        assert scores.incident_priority == 0.0
        assert scores.global_priority == 0.0

    def test_priority_scores_to_dict(self):
        scores = PriorityScores(
            incident_priority=0.8,
            global_priority=0.75,
        )
        d = scores.to_dict()
        assert d["incident_priority"] == 0.8
        assert d["global_priority"] == 0.75


class TestConfidenceBreakdown:
    """Tests for ConfidenceBreakdown."""

    def test_confidence_defaults(self):
        cb = ConfidenceBreakdown()
        assert cb.overall_confidence == 0.0

    def test_confidence_to_dict(self):
        cb = ConfidenceBreakdown(
            detection_confidence=0.9,
            reasoning_confidence=0.8,
            overall_confidence=0.85,
        )
        d = cb.to_dict()
        assert d["detection_confidence"] == 0.9
        assert d["overall_confidence"] == 0.85


class TestBrainTask:
    """Tests for BrainTask model."""

    def test_task_creation(self):
        task = BrainTask(
            task_type=BrainTaskType.INVESTIGATION,
            title="Test investigation",
            description="Investigate the alert",
        )
        assert task.task_type == BrainTaskType.INVESTIGATION
        assert task.title == "Test investigation"
        assert task.status == BrainTaskStatus.PENDING

    def test_task_to_dict(self):
        task = BrainTask(
            task_type=BrainTaskType.HUNT,
            title="Threat hunt",
            priority=BrainPriority.HIGH,
        )
        d = task.to_dict()
        assert d["task_type"] == "hunt"
        assert d["priority"] == "high"
        assert d["status"] == "pending"


class TestBrainFeedback:
    """Tests for BrainFeedback model."""

    def test_feedback_creation(self):
        feedback = BrainFeedback(
            decision_id="decision-123",
            source="analyst",
            feedback_type="correctness",
            rating=1,
            comment="Good decision",
        )
        assert feedback.decision_id == "decision-123"
        assert feedback.rating == 1

    def test_feedback_invalid_rating(self):
        feedback = BrainFeedback(
            decision_id="decision-123",
            source="analyst",
            feedback_type="correctness",
            rating=2,
        )
        assert feedback.rating == 2


class TestBrainPolicy:
    """Tests for BrainPolicy model."""

    def test_policy_creation(self):
        policy = BrainPolicy(
            policy_name="Test Policy",
            policy_type="automation",
            rules=[{"condition": {"min_risk": 80}, "action": "require_approval"}],
        )
        assert policy.policy_name == "Test Policy"
        assert len(policy.rules) == 1


class TestBrainGovernanceRecord:
    """Tests for BrainGovernanceRecord."""

    def test_governance_record_creation(self):
        record = BrainGovernanceRecord(
            decision_id="decision-123",
            action_type="block",
            initiator="brain",
            confidence=0.9,
        )
        assert record.action_type == "block"
        assert record.initiator == "brain"


class TestResourceUsage:
    """Tests for ResourceUsage."""

    def test_resource_defaults(self):
        usage = ResourceUsage()
        assert usage.estimated_cost == 0.0
        assert usage.llm_calls == 0

    def test_resource_to_dict(self):
        usage = ResourceUsage(
            estimated_cost=5.0,
            llm_calls=3,
            api_calls=10,
        )
        d = usage.to_dict()
        assert d["estimated_cost"] == 5.0
        assert d["llm_calls"] == 3
