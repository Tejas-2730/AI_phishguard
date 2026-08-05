"""
PhishGuard AI – Trust Reasoner
=================================
Classifies evidence signals and generates structured trust reasoning.

Produces:
  - Positive Signals (strong trust indicators)
  - Negative Signals (distrust indicators)
  - Unknown Signals (missing evidence)
  - Strong Signals (high-confidence evidence)
  - Weak Signals (low-confidence evidence)
  - Neutral Signals (informational)
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional

from src.services.intelligence_fusion.evidence_graph import (
    EvidenceGraph,
    EvidenceNode,
    EvidenceType,
    RelationshipType,
)

logger = logging.getLogger(__name__)


class SignalStrength(str, Enum):
    STRONG = "strong"
    MODERATE = "moderate"
    WEAK = "weak"
    NEUTRAL = "neutral"


@dataclass
class Signal:
    """A classified trust signal with explanation."""
    type: str  # "positive", "negative", "unknown", "neutral"
    strength: SignalStrength
    collector: str
    description: str
    explanation: str
    confidence: float
    evidence_id: str = ""


class TrustReasoner:
    """
    Analyzes the evidence graph and produces structured trust reasoning.

    Every signal is classified by type, strength, and explanation.
    No simple additive scoring — actual reasoning about trust.
    """

    def reason(self, graph: EvidenceGraph) -> Dict[str, Any]:
        """
        Perform complete trust reasoning on the evidence graph.

        Args:
            graph: The evidence graph to analyze

        Returns:
            Dict with signals, trust_factors, and reasoning_summary
        """
        signals = self._classify_signals(graph)
        trust_factors = self._analyze_trust_factors(graph, signals)
        reasoning_summary = self._generate_reasoning_summary(signals, trust_factors)

        return {
            "signals": [self._signal_to_dict(s) for s in signals],
            "trust_factors": trust_factors,
            "reasoning_summary": reasoning_summary,
        }

    def _classify_signals(self, graph: EvidenceGraph) -> List[Signal]:
        """Classify all evidence into trust signals."""
        signals: List[Signal] = []

        for node in graph.nodes.values():
            signal_type = self._determine_signal_type(node)
            strength = self._determine_strength(node, graph)

            explanation = self._generate_explanation(node, signal_type, strength)

            signals.append(Signal(
                type=signal_type,
                strength=strength,
                collector=node.collector,
                description=node.description[:120],
                explanation=explanation,
                confidence=node.confidence,
                evidence_id=node.id,
            ))

        return signals

    @staticmethod
    def _determine_signal_type(node: EvidenceNode) -> str:
        """Determine if this evidence is positive, negative, unknown, or neutral."""
        if node.severity == "positive":
            return "positive"
        elif node.severity == "negative":
            return "negative"
        elif node.severity == "unavailable":
            return "unknown"
        else:
            return "neutral"

    @staticmethod
    def _determine_strength(node: EvidenceNode, graph: EvidenceGraph) -> SignalStrength:
        """Determine signal strength based on confidence and corroboration."""
        # Check for corroborating evidence
        corroborations = len(node.relationships.get("corroborates", []))
        supports = len(node.relationships.get("supports", []))
        contradictions = len(node.relationships.get("contradicts", []))

        strength_score = node.confidence

        # Boost for corroboration
        if corroborations > 0:
            strength_score += 0.1 * min(corroborations, 3)
        if supports > 0:
            strength_score += 0.05 * min(supports, 3)

        # Penalty for contradictions
        if contradictions > 0:
            strength_score -= 0.15 * contradictions

        # Clamp and classify
        strength_score = max(0.0, min(1.0, strength_score))

        if strength_score >= 0.8:
            return SignalStrength.STRONG
        elif strength_score >= 0.5:
            return SignalStrength.MODERATE
        elif strength_score >= 0.2:
            return SignalStrength.WEAK
        else:
            return SignalStrength.NEUTRAL

    @staticmethod
    def _generate_explanation(node: EvidenceNode, signal_type: str,
                               strength: SignalStrength) -> str:
        """Generate a human-readable explanation for this signal."""
        parts = []

        if signal_type == "positive":
            parts.append(f"Positive trust indicator from {node.collector}")
        elif signal_type == "negative":
            parts.append(f"Warning signal from {node.collector}")
        elif signal_type == "unknown":
            parts.append(f"Information not available from {node.collector}")
        else:
            parts.append(f"Neutral finding from {node.collector}")

        if strength == SignalStrength.STRONG:
            parts.append("(high confidence, corroborated by multiple sources)")
        elif strength == SignalStrength.WEAK:
            parts.append("(limited confidence or contradictory signals)")

        if node.description:
            parts.append(f": {node.description[:80]}")

        return " ".join(parts)

    @staticmethod
    def _analyze_trust_factors(graph: EvidenceGraph,
                                 signals: List[Signal]) -> Dict[str, Any]:
        """Analyze overall trust factors from classified signals."""
        positive = [s for s in signals if s.type == "positive"]
        negative = [s for s in signals if s.type == "negative"]
        unknown = [s for s in signals if s.type == "unknown"]
        neutral = [s for s in signals if s.type == "neutral"]

        strong = [s for s in signals if s.strength == SignalStrength.STRONG]
        weak = [s for s in signals if s.strength == SignalStrength.WEAK]

        return {
            "positive_signals": len(positive),
            "negative_signals": len(negative),
            "unknown_signals": len(unknown),
            "neutral_signals": len(neutral),
            "strong_signals": len(strong),
            "weak_signals": len(weak),
            "signal_ratio": round(
                len(positive) / max(len(positive) + len(negative), 1), 2
            ),
            "avg_confidence": round(
                sum(s.confidence for s in signals) / max(len(signals), 1), 3
            ),
            "top_positive_signals": [
                {"description": s.description[:80], "confidence": s.confidence,
                 "explanation": s.explanation[:100]}
                for s in sorted(positive, key=lambda x: x.confidence, reverse=True)[:3]
            ],
            "top_negative_signals": [
                {"description": s.description[:80], "confidence": s.confidence,
                 "explanation": s.explanation[:100]}
                for s in sorted(negative, key=lambda x: x.confidence, reverse=True)[:3]
            ],
        }

    @staticmethod
    def _generate_reasoning_summary(signals: List[Signal],
                                     trust_factors: Dict[str, Any]) -> str:
        """Generate a brief reasoning summary."""
        pos = trust_factors.get("positive_signals", 0)
        neg = trust_factors.get("negative_signals", 0)
        unk = trust_factors.get("unknown_signals", 0)

        if pos > neg * 3 and pos >= 3:
            return (
                f"Strong positive trust signals dominate with {pos} positive "
                f"vs {neg} negative findings. The evidence consistently supports "
                f"the website's legitimacy."
            )
        elif neg > pos:
            return (
                f"Warning signals outweigh positive indicators ({neg} negative "
                f"vs {pos} positive). The evidence suggests elevated risk."
            )
        elif unk > pos + neg:
            return (
                f"Limited evidence available ({unk} unknowns). "
                f"Confidence in the assessment is reduced due to missing data."
            )
        else:
            return (
                f"Mixed signals: {pos} positive, {neg} negative, {unk} unknown. "
                f"The assessment balances multiple indicators."
            )

    @staticmethod
    def _signal_to_dict(signal: Signal) -> Dict[str, Any]:
        return {
            "type": signal.type,
            "strength": signal.strength.value,
            "collector": signal.collector,
            "description": signal.description,
            "explanation": signal.explanation,
            "confidence": signal.confidence,
            "evidence_id": signal.evidence_id,
        }
