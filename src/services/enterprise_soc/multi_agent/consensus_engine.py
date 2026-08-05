"""
PhishGuard AI – Multi-Agent Consensus Engine
===============================================
Phase 17: Each decision includes primary recommendation, minority opinions,
confidence, evidence, reasoning, conflict analysis, consensus score.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set

logger = logging.getLogger(__name__)


class AgreementLevel(str, Enum):
    UNANIMOUS = "unanimous"
    STRONG_MAJORITY = "strong_majority"
    MAJORITY = "majority"
    SPLIT = "split"
    DEADLOCK = "deadlock"
    INCONCLUSIVE = "inconclusive"


@dataclass
class AgentOpinion:
    """An opinion from a single agent in the consensus process."""
    agent_id: str
    agent_type: str
    recommendation: str
    confidence: float
    reasoning: str
    evidence: List[str] = field(default_factory=list)
    dissenting: bool = False


@dataclass
class MinorityOpinion:
    """A minority dissenting opinion."""
    agent_ids: List[str]
    alternative_recommendation: str
    reasoning: str
    evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "agent_ids": self.agent_ids,
            "alternative_recommendation": self.alternative_recommendation,
            "reasoning": self.reasoning[:200],
            "evidence": self.evidence[:20],
        }


@dataclass
class ConsensusResult:
    """The result of a consensus process."""
    result_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    topic: str = ""
    primary_recommendation: str = ""
    consensus_score: float = 0.0
    agreement_level: AgreementLevel = AgreementLevel.INCONCLUSIVE
    confidence: float = 0.0
    participating_agents: List[str] = field(default_factory=list)
    opinions: List[AgentOpinion] = field(default_factory=list)
    minority_opinions: List[MinorityOpinion] = field(default_factory=list)
    conflict_analysis: str = ""
    reasoning_summary: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    challenge_resolved: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "result_id": self.result_id,
            "topic": self.topic,
            "primary_recommendation": self.primary_recommendation,
            "consensus_score": round(self.consensus_score, 3),
            "agreement_level": self.agreement_level.value,
            "confidence": round(self.confidence, 3),
            "participating_agents": self.participating_agents,
            "opinions": [
                {
                    "agent_id": o.agent_id,
                    "agent_type": o.agent_type,
                    "recommendation": o.recommendation,
                    "confidence": o.confidence,
                    "dissenting": o.dissenting,
                }
                for o in self.opinions
            ],
            "minority_opinions": [
                {
                    "agent_ids": mo.agent_ids,
                    "alternative": mo.alternative_recommendation,
                }
                for mo in self.minority_opinions
            ],
            "conflict_analysis": self.conflict_analysis[:200],
            "reasoning_summary": self.reasoning_summary[:200],
            "created_at": self.created_at,
            "challenge_resolved": self.challenge_resolved,
        }


class ConsensusEngine:
    """
    Consensus Engine — collects opinions from multiple agents and
    determines agreement level, consensus score, and minority opinions.

    Supports:
      - Weighted voting based on agent accuracy and relevance
      - Conflict analysis between differing opinions
      - Minority opinion capture
      - Confidence scoring
    """

    def __init__(self) -> None:
        self._results: Dict[str, ConsensusResult] = {}
        self._vote_weights: Dict[str, float] = {}  # agent_type -> weight
        logger.info("ConsensusEngine initialized")

    def reach_consensus(
        self,
        topic: str,
        opinions: List[AgentOpinion],
        agent_weights: Optional[Dict[str, float]] = None,
    ) -> ConsensusResult:
        """
        Reach consensus among agent opinions on a topic.

        Args:
            topic: What the consensus is about
            opinions: List of opinions from participating agents
            agent_weights: Optional per-agent-type weights

        Returns:
            ConsensusResult with agreement analysis
        """
        if not opinions:
            return ConsensusResult(
                topic=topic,
                primary_recommendation="inconclusive",
                agreement_level=AgreementLevel.INCONCLUSIVE,
                conflict_analysis="No opinions collected",
            )

        weights = agent_weights or self._vote_weights

        # Group recommendations
        rec_groups: Dict[str, List[AgentOpinion]] = {}
        for opinion in opinions:
            rec = opinion.recommendation
            if rec not in rec_groups:
                rec_groups[rec] = []
            rec_groups[rec].append(opinion)

        # Calculate weighted scores for each recommendation
        rec_scores: Dict[str, float] = {}
        for rec, group in rec_groups.items():
            score = sum(
                op.confidence * weights.get(op.agent_type, 1.0)
                for op in group
            )
            rec_scores[rec] = score / len(group)

        # Determine primary recommendation
        primary_rec = max(rec_scores, key=rec_scores.get)
        primary_score = rec_scores[primary_rec]

        # Total weighted score
        total_score = sum(rec_scores.values())

        # Calculate consensus score (0-1)
        consensus_score = primary_score / total_score if total_score > 0 else 0.0

        # Determine agreement level
        agreement_level = self._determine_agreement_level(
            consensus_score, len(rec_groups), len(opinions),
        )

        # Identify minority opinions
        minority_opinions: List[MinorityOpinion] = []
        for rec, group in rec_groups.items():
            if rec != primary_rec:
                minority_opinions.append(MinorityOpinion(
                    agent_ids=[op.agent_id for op in group],
                    alternative_recommendation=rec,
                    reasoning=group[0].reasoning,
                    evidence=group[0].evidence,
                ))

        # Conflict analysis
        conflict_analysis = self._analyze_conflicts(
            primary_rec, primary_score, rec_groups, opinions,
        )

        # Overall confidence
        confidence = self._calculate_consensus_confidence(
            primary_score, consensus_score, len(opinions),
        )

        # Reasoning summary
        reasoning_summary = self._summarize_reasoning(
            primary_rec, primary_score, consensus_score, agreement_level, minority_opinions,
        )

        result = ConsensusResult(
            topic=topic,
            primary_recommendation=primary_rec,
            consensus_score=consensus_score,
            agreement_level=agreement_level,
            confidence=confidence,
            participating_agents=[o.agent_id for o in opinions],
            opinions=opinions,
            minority_opinions=minority_opinions,
            conflict_analysis=conflict_analysis,
            reasoning_summary=reasoning_summary,
        )

        self._results[result.result_id] = result

        logger.info(
            "Consensus reached: topic='%s' recommendation=%s score=%.3f level=%s agents=%d",
            topic[:30], primary_rec[:15], consensus_score, agreement_level.value, len(opinions),
        )

        return result

    def get_result(self, result_id: str) -> Optional[ConsensusResult]:
        return self._results.get(result_id)

    def _determine_agreement_level(
        self, consensus_score: float, group_count: int, opinion_count: int,
    ) -> AgreementLevel:
        if group_count == 1 and consensus_score >= 0.9:
            return AgreementLevel.UNANIMOUS
        if consensus_score >= 0.75:
            return AgreementLevel.STRONG_MAJORITY
        if consensus_score >= 0.60:
            return AgreementLevel.MAJORITY
        if group_count >= 3 and consensus_score < 0.50:
            return AgreementLevel.DEADLOCK
        if consensus_score < 0.40:
            return AgreementLevel.INCONCLUSIVE
        return AgreementLevel.SPLIT

    def _analyze_conflicts(
        self,
        primary_rec: str,
        primary_score: float,
        rec_groups: Dict[str, List[AgentOpinion]],
        opinions: List[AgentOpinion],
    ) -> str:
        conflicts = []
        dissenting = [o for o in opinions if o.dissenting]

        if dissenting:
            conflicts.append(f"{len(dissenting)} agent(s) dissented from the majority")

        for rec, group in rec_groups.items():
            if rec != primary_rec:
                agent_types = {o.agent_type for o in group}
                conflicts.append(
                    f"Alternative '{rec[:20]}...' supported by {', '.join(agent_types)} "
                    f"(confidence: {sum(o.confidence for o in group) / len(group):.2f})"
                )

        if not conflicts:
            return "No significant conflicts detected"

        return "; ".join(conflicts[:5])

    def _calculate_consensus_confidence(
        self, primary_score: float, consensus_score: float, opinion_count: int,
    ) -> float:
        base = primary_score * 0.5 + consensus_score * 0.3
        participation_bonus = min(opinion_count / 5, 1.0) * 0.2
        return min(base + participation_bonus, 1.0)

    def _summarize_reasoning(
        self,
        primary_rec: str,
        primary_score: float,
        consensus_score: float,
        level: AgreementLevel,
        minority: List[MinorityOpinion],
    ) -> str:
        parts = [
            f"Consensus reached on '{primary_rec[:30]}' (score: {primary_score:.2f}, global: {consensus_score:.2f})",
            f"Agreement level: {level.value}",
        ]
        if minority:
            parts.append(f"{len(minority)} minority opinion(s) documented")
        return " | ".join(parts)
