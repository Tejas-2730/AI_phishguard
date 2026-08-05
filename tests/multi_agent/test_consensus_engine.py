"""Tests for the Multi-Agent Consensus Engine."""

from __future__ import annotations

import pytest
from src.services.enterprise_soc.multi_agent.consensus_engine import (
    ConsensusEngine, AgentOpinion, AgreementLevel,
)


class TestConsensusEngine:
    """Test the ConsensusEngine."""

    def setup_method(self):
        self.engine = ConsensusEngine()

    def _opinion(self, agent_id, agent_type, recommendation, confidence, evidence=None):
        return AgentOpinion(
            agent_id=agent_id,
            agent_type=agent_type,
            recommendation=recommendation,
            confidence=confidence,
            reasoning=f"Reasoning from {agent_type}",
            evidence=evidence or [],
        )

    def test_full_agreement(self):
        """Test consensus when all agents agree."""
        opinions = [
            self._opinion("a1", "investigator", "BLOCK", 0.9, ["log1"]),
            self._opinion("a2", "analyst", "BLOCK", 0.85, ["log2"]),
            self._opinion("a3", "threat_hunter", "BLOCK", 0.95, ["log3"]),
        ]
        result = self.engine.reach_consensus(topic="test-full-agreement", opinions=opinions)
        assert result.primary_recommendation == "BLOCK"
        assert result.consensus_score >= 0.8
        assert result.agreement_level in (AgreementLevel.UNANIMOUS, AgreementLevel.STRONG_MAJORITY)
        assert len(result.minority_opinions) == 0

    def test_majority_agreement(self):
        """Test consensus with majority opinion."""
        opinions = [
            self._opinion("a1", "investigator", "BLOCK", 0.9, ["log1"]),
            self._opinion("a2", "analyst", "MONITOR", 0.8, ["log2"]),
            self._opinion("a3", "threat_hunter", "BLOCK", 0.85, ["log3"]),
        ]
        result = self.engine.reach_consensus(topic="test-majority", opinions=opinions)
        assert result.primary_recommendation == "BLOCK"
        assert len(result.minority_opinions) == 1
        assert result.minority_opinions[0].alternative_recommendation == "MONITOR"

    def test_split_opinion(self):
        """Test consensus with equally split opinions."""
        opinions = [
            self._opinion("a1", "investigator", "BLOCK", 0.9, ["log1"]),
            self._opinion("a2", "analyst", "IGNORE", 0.8, ["log2"]),
        ]
        result = self.engine.reach_consensus(topic="test-split", opinions=opinions)
        assert result.agreement_level in (AgreementLevel.SPLIT, AgreementLevel.DEADLOCK)
        assert result.confidence < 0.8

    def test_single_opinion(self):
        """Test consensus with a single opinion."""
        opinions = [
            self._opinion("a1", "investigator", "ESCALATE", 0.9, ["log1"]),
        ]
        result = self.engine.reach_consensus(topic="test-single", opinions=opinions)
        assert result.primary_recommendation == "ESCALATE"
        assert len(result.minority_opinions) == 0

    def test_conflict_analysis_present(self):
        """Test that conflict analysis is included in results."""
        opinions = [
            self._opinion("a1", "investigator", "CONTAIN", 0.7, ["e1"]),
            self._opinion("a2", "analyst", "MONITOR", 0.9, ["e2"]),
        ]
        result = self.engine.reach_consensus(topic="test-conflict", opinions=opinions)
        assert len(result.conflict_analysis) > 0

    def test_weighted_confidence(self):
        """Test that higher confidence opinions carry more weight."""
        opinions = [
            self._opinion("a1", "investigator", "BLOCK", 0.95, ["e1"]),
            self._opinion("a2", "analyst", "IGNORE", 0.3, ["e2"]),
        ]
        result = self.engine.reach_consensus(topic="test-weighted", opinions=opinions)
        assert result.primary_recommendation == "BLOCK"

    def test_minority_opinion_to_dict(self):
        """Test the to_dict serialization of minority opinions."""
        opinions = [
            self._opinion("a1", "investigator", "BLOCK", 0.9, ["e1"]),
            self._opinion("a2", "analyst", "MONITOR", 0.8, ["e2"]),
        ]
        result = self.engine.reach_consensus(topic="test-to-dict", opinions=opinions)
        for m in result.minority_opinions:
            d = m.to_dict()
            assert "alternative_recommendation" in d
            assert "reasoning" in d
            assert "agent_ids" in d

    def test_get_result(self):
        """Test retrieving a consensus result by ID."""
        opinions = [self._opinion("a1", "investigator", "APPROVE", 0.9)]
        result = self.engine.reach_consensus(topic="test-get", opinions=opinions)
        retrieved = self.engine.get_result(result.result_id)
        assert retrieved is not None
        assert retrieved.result_id == result.result_id

    def test_empty_opinions(self):
        """Test consensus with no opinions returns inconclusive."""
        result = self.engine.reach_consensus(topic="test-empty", opinions=[])
        assert result.agreement_level == AgreementLevel.INCONCLUSIVE
        assert result.primary_recommendation == "inconclusive"
