"""Tests for the Multi-Agent Debate Engine."""

from __future__ import annotations

import pytest
from src.services.enterprise_soc.multi_agent.debate_engine import (
    DebateEngine, DebatePosition, ChallengeType, DebateArgument,
)


class TestDebateEngine:
    """Test the DebateEngine."""

    def setup_method(self):
        self.engine = DebateEngine()

    def test_start_debate(self):
        """Test starting a new debate round."""
        debate = self.engine.start_debate(topic="Is this domain malicious?")
        assert debate.round_id is not None
        assert debate.topic == "Is this domain malicious?"
        assert debate.resolved is False
        assert len(debate.arguments) == 0

    def test_start_debate_with_initial_argument(self):
        """Test starting a debate with an initial argument."""
        arg = DebateArgument(
            agent_id="agent-1", agent_type="investigator",
            position=DebatePosition.PRO, statement="DNS logs show C2 communication.",
            confidence=0.85,
        )
        debate = self.engine.start_debate(topic="Test", initial_argument=arg)
        assert len(debate.arguments) == 1

    def test_submit_argument(self):
        """Test submitting an argument to a debate."""
        debate = self.engine.start_debate(topic="Test debate")
        updated = self.engine.submit_argument(
            debate_id=debate.round_id,
            agent_id="agent-1",
            agent_type="investigator",
            position=DebatePosition.PRO,
            statement="DNS logs show C2 communication.",
            confidence=0.85,
        )
        assert updated is not None
        assert len(updated.arguments) == 1
        assert updated.arguments[0].agent_id == "agent-1"
        assert updated.arguments[0].position == DebatePosition.PRO

    def test_multiple_arguments(self):
        """Test submitting multiple arguments from different agents."""
        debate = self.engine.start_debate(topic="Multi-agent debate")
        self.engine.submit_argument(debate.round_id, "a1", "investigator", DebatePosition.PRO, "Evidence A", confidence=0.9)
        self.engine.submit_argument(debate.round_id, "a2", "analyst", DebatePosition.CON, "Evidence B", confidence=0.8)
        self.engine.submit_argument(debate.round_id, "a3", "threat_hunter", DebatePosition.PRO, "Evidence C", confidence=0.95)
        updated = self.engine.get_debate(debate.round_id)
        assert updated is not None
        assert len(updated.arguments) == 3

    def test_challenge_finding(self):
        """Test that challenge findings uses CHALLENGING position."""
        debate = self.engine.start_debate(topic="Challenge test")
        self.engine.submit_argument(
            debate.round_id, "a2", "analyst", DebatePosition.CHALLENGING,
            "Confidence too low for conclusive determination.",
            challenge_type=ChallengeType.CONFIDENCE_LOW,
            confidence=0.75,
        )
        updated = self.engine.get_debate(debate.round_id)
        assert updated is not None
        assert updated.arguments[0].position == DebatePosition.CHALLENGING

    def test_resolve_debate(self):
        """Test resolving a debate."""
        debate = self.engine.start_debate(topic="Resolvable debate")
        self.engine.submit_argument(debate.round_id, "a1", "investigator", DebatePosition.PRO, "Conclusive evidence", confidence=0.95)
        self.engine.resolve_debate(debate.round_id, "Evidence confirmed", confidence=0.95)
        updated = self.engine.get_debate(debate.round_id)
        assert updated is not None
        assert updated.resolved is True
        assert updated.resolution == "Evidence confirmed"

    def test_reject_weak_conclusion(self):
        """Test that weak conclusions are challenged."""
        debate = self.engine.start_debate(topic="Weak conclusion")
        self.engine.submit_argument(
            debate.round_id, "a3", "analyst", DebatePosition.CHALLENGING,
            "Insufficient evidence to support this conclusion.",
            challenge_type=ChallengeType.EVIDENCE_INSUFFICIENT,
            confidence=0.3,
        )
        updated = self.engine.get_debate(debate.round_id)
        assert updated is not None
        assert updated.arguments[0].challenge_type == ChallengeType.EVIDENCE_INSUFFICIENT

    def test_suggest_alternatives(self):
        """Test suggesting alternative positions."""
        debate = self.engine.start_debate(topic="Alternative suggestion")
        self.engine.submit_argument(
            debate.round_id, "a4", "risk_agent", DebatePosition.NEUTRAL,
            "Recommend alternative approach: monitor for 24 hours.",
            challenge_type=ChallengeType.ALTERNATIVE_EXISTS,
            confidence=0.85,
        )
        updated = self.engine.get_debate(debate.round_id)
        assert updated is not None
        assert updated.arguments[0].position == DebatePosition.NEUTRAL

    def test_get_debate_not_found(self):
        """Test getting a non-existent debate."""
        result = self.engine.get_debate("nonexistent-id")
        assert result is None

    def test_get_stats(self):
        """Test getting debate statistics."""
        self.engine.start_debate(topic="Stats test")
        stats = self.engine.get_stats()
        assert stats["total_debates"] >= 1
        assert "active_debates" in stats
        assert "total_arguments" in stats
