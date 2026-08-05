"""
PhishGuard AI – Multi-Agent Debate Engine
============================================
Phase 17: Allow agents to challenge findings, request additional evidence,
request investigation, suggest alternatives, reject weak conclusions.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


class DebatePosition(str, Enum):
    PRO = "pro"
    CON = "con"
    NEUTRAL = "neutral"
    CHALLENGING = "challenging"


class ChallengeType(str, Enum):
    EVIDENCE_INSUFFICIENT = "evidence_insufficient"
    REASONING_FLAWED = "reasoning_flawed"
    ALTERNATIVE_EXISTS = "alternative_exists"
    CONFIDENCE_LOW = "confidence_low"
    CONTEXT_MISSING = "context_missing"
    GENERAL = "general"


@dataclass
class DebateArgument:
    """A single argument in a debate."""
    agent_id: str
    agent_type: str
    position: DebatePosition
    challenge_type: ChallengeType = ChallengeType.GENERAL
    statement: str = ""
    evidence: List[str] = field(default_factory=list)
    confidence: float = 0.5
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class DebateRound:
    """A complete debate round with multiple arguments."""
    round_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    topic: str = ""
    arguments: List[DebateArgument] = field(default_factory=list)
    resolved: bool = False
    resolution: str = ""
    resolution_confidence: float = 0.0
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    resolved_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "round_id": self.round_id,
            "topic": self.topic,
            "argument_count": len(self.arguments),
            "resolved": self.resolved,
            "resolution": self.resolution[:200] if self.resolution else "",
            "resolution_confidence": self.resolution_confidence,
            "arguments": [
                {
                    "agent_id": a.agent_id,
                    "agent_type": a.agent_type,
                    "position": a.position.value,
                    "challenge_type": a.challenge_type.value,
                    "statement": a.statement[:200],
                    "confidence": a.confidence,
                }
                for a in self.arguments
            ],
            "created_at": self.created_at,
        }


class DebateEngine:
    """
    Debate Engine — enables structured debate between agents.

    Agents can:
      - Challenge findings
      - Request additional evidence
      - Request investigation
      - Suggest alternatives
      - Reject weak conclusions
    """

    def __init__(self) -> None:
        self._debates: Dict[str, DebateRound] = {}
        self._challenge_history: List[Dict[str, Any]] = []
        logger.info("DebateEngine initialized")

    def start_debate(self, topic: str, initial_argument: Optional[DebateArgument] = None) -> DebateRound:
        """Start a new debate round on a topic."""
        debate = DebateRound(topic=topic)
        if initial_argument:
            debate.arguments.append(initial_argument)
        self._debates[debate.round_id] = debate
        logger.info("Debate started: topic='%s' round=%s", topic[:30], debate.round_id[:8])
        return debate

    def submit_argument(
        self,
        debate_id: str,
        agent_id: str,
        agent_type: str,
        position: DebatePosition,
        statement: str,
        challenge_type: ChallengeType = ChallengeType.GENERAL,
        evidence: Optional[List[str]] = None,
        confidence: float = 0.5,
    ) -> Optional[DebateRound]:
        """Submit an argument to an existing debate."""
        debate = self._debates.get(debate_id)
        if not debate:
            return None

        argument = DebateArgument(
            agent_id=agent_id,
            agent_type=agent_type,
            position=position,
            challenge_type=challenge_type,
            statement=statement,
            evidence=evidence or [],
            confidence=confidence,
        )
        debate.arguments.append(argument)

        if position == DebatePosition.CHALLENGING:
            self._challenge_history.append({
                "debate_id": debate_id,
                "agent_id": agent_id,
                "agent_type": agent_type,
                "statement": statement[:200],
                "timestamp": datetime.now(timezone.utc).isoformat(),
            })

        logger.debug(
            "Argument submitted: debate=%s agent=%s position=%s",
            debate_id[:8], agent_id[:8], position.value,
        )

        return debate

    def resolve_debate(
        self, debate_id: str, resolution: str, confidence: float = 0.8,
    ) -> Optional[DebateRound]:
        """Resolve a debate with a final resolution."""
        debate = self._debates.get(debate_id)
        if not debate:
            return None

        debate.resolved = True
        debate.resolution = resolution
        debate.resolution_confidence = confidence
        debate.resolved_at = datetime.now(timezone.utc).isoformat()

        logger.info(
            "Debate resolved: round=%s confidence=%.2f",
            debate_id[:8], confidence,
        )

        return debate

    def get_debate(self, debate_id: str) -> Optional[DebateRound]:
        return self._debates.get(debate_id)

    def get_active_debates(self) -> List[DebateRound]:
        return [d for d in self._debates.values() if not d.resolved]

    def get_recent_challenges(self, limit: int = 20) -> List[Dict[str, Any]]:
        return self._challenge_history[-limit:]

    def get_stats(self) -> Dict[str, Any]:
        debates = self._debates.values()
        return {
            "total_debates": len(debates),
            "resolved_debates": sum(1 for d in debates if d.resolved),
            "active_debates": sum(1 for d in debates if not d.resolved),
            "total_arguments": sum(len(d.arguments) for d in debates),
            "total_challenges": len(self._challenge_history),
        }
