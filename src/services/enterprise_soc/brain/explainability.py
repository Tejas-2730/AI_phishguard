"""
PhishGuard AI – SOC Brain Explainability
===========================================
Phase 16: Every decision must be explainable.

Every decision generates:
  - Human-readable explanation
  - Evidence chain
  - Confidence chain
  - Recommendation chain
  - Decision tree
  - Alternative actions
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.brain.brain_models import (
    BrainDecision,
    BrainDecisionType,
    AlternativeOption,
    ConfidenceBreakdown,
    PriorityScores,
)

logger = logging.getLogger(__name__)


@dataclass
class DecisionExplanation:
    """A complete, human-readable explanation of a brain decision."""
    decision_id: str
    summary: str
    decision_tree: List[Dict[str, Any]]
    confidence_chain: List[Dict[str, Any]]
    evidence_chain: List[Dict[str, Any]]
    recommendation_chain: List[Dict[str, Any]]
    alternative_actions: List[Dict[str, Any]]
    factors: Dict[str, Any]
    timestamp: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision_id": self.decision_id,
            "summary": self.summary,
            "decision_tree": self.decision_tree,
            "confidence_chain": self.confidence_chain,
            "evidence_chain": self.evidence_chain,
            "recommendation_chain": self.recommendation_chain,
            "alternative_actions": self.alternative_actions,
            "factors": self.factors,
            "timestamp": self.timestamp,
        }


class Explainability:
    """
    Explainability Engine — generates human-readable explanations
    for every brain decision.
    """

    def __init__(self) -> None:
        self._explanations: Dict[str, DecisionExplanation] = {}
        logger.info("Explainability initialized")

    def generate_explanation(
        self,
        decision_type: str,
        reasoning: str,
        confidence: float,
        confidence_breakdown: ConfidenceBreakdown,
        supporting_evidence: List[Dict[str, Any]],
        alternative_options: List[AlternativeOption],
        context: Dict[str, Any],
    ) -> DecisionExplanation:
        """
        Generate a comprehensive human-readable explanation.

        Args:
            decision_type: The type of decision made
            reasoning: The reasoning chain
            confidence: Overall confidence score
            confidence_breakdown: Confidence from each subsystem
            supporting_evidence: Evidence supporting the decision
            alternative_options: Alternative decisions considered
            context: Full decision context

        Returns:
            DecisionExplanation with multiple explanation components
        """
        decision_id = context.get("decision_id", "")

        # 1. Summary
        summary = self._generate_summary(decision_type, reasoning, confidence)

        # 2. Decision tree
        decision_tree = self._build_decision_tree(
            decision_type, context, confidence, confidence_breakdown,
        )

        # 3. Confidence chain
        confidence_chain = self._build_confidence_chain(confidence_breakdown)

        # 4. Evidence chain
        evidence_chain = self._build_evidence_chain(supporting_evidence)

        # 5. Recommendation chain
        recommendation_chain = self._build_recommendation_chain(
            decision_type, alternative_options,
        )

        # 6. Alternative actions
        alternative_actions = [
            {
                "action": alt.decision_type.value,
                "confidence": alt.confidence,
                "why_not_selected": alt.reasoning[:100],
            }
            for alt in alternative_options[:3]
        ]

        # 7. Factors considered
        factors = {
            "risk_score": context.get("risk_score", "N/A"),
            "severity": context.get("severity", "N/A"),
            "has_threat_actor": context.get("has_threat_actor", False),
            "has_campaign": context.get("has_campaign", False),
            "is_active_attack": context.get("is_active_attack", False),
            "business_criticality": context.get("business_criticality", "N/A"),
        }

        explanation = DecisionExplanation(
            decision_id=decision_id,
            summary=summary,
            decision_tree=decision_tree,
            confidence_chain=confidence_chain,
            evidence_chain=evidence_chain,
            recommendation_chain=recommendation_chain,
            alternative_actions=alternative_actions,
            factors=factors,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

        self._explanations[decision_id] = explanation
        return explanation

    def get_explanation(self, decision_id: str) -> Optional[DecisionExplanation]:
        """Get a stored explanation by decision ID."""
        return self._explanations.get(decision_id)

    def _generate_summary(self, decision_type: str, reasoning: str, confidence: float) -> str:
        """Generate a concise human-readable summary."""
        desc_map = {
            "investigate": "The brain has decided to launch a full investigation",
            "ignore": "The brain has determined this event does not require action",
            "correlate": "The brain is correlating this event with existing intelligence",
            "escalate": "The brain has escalated this incident for human review",
            "hunt": "The brain is initiating a proactive threat hunt",
            "contain": "The brain is taking immediate containment actions",
            "block": "The brain is blocking the identified indicators",
            "notify": "The brain is notifying relevant stakeholders",
            "close": "The brain has closed this investigation",
            "monitor": "The brain will continue monitoring this situation",
            "defer": "The brain has deferred this decision pending more information",
        }
        action_desc = desc_map.get(decision_type, f"The brain decided to {decision_type}")

        confidence_text = (
            "with high confidence" if confidence >= 0.8
            else "with moderate confidence" if confidence >= 0.5
            else "with low confidence"
        )

        return f"{action_desc} {confidence_text}. {reasoning[:200]}"

    def _build_decision_tree(
        self,
        decision_type: str,
        context: Dict[str, Any],
        confidence: float,
        confidence_breakdown: ConfidenceBreakdown,
    ) -> List[Dict[str, Any]]:
        """Build the decision tree showing how the decision was reached."""
        tree = [
            {
                "step": 1,
                "action": "Event received",
                "details": f"Source: {context.get('source_type', 'N/A')}",
                "outcome": "Evaluated",
            },
            {
                "step": 2,
                "action": "Priority calculated",
                "details": f"Global priority: {context.get('global_priority', 'N/A')}",
                "outcome": f"Priority: {context.get('priority', 'N/A')}",
            },
            {
                "step": 3,
                "action": "Confidence calibrated",
                "details": f"Overall: {confidence:.1%}",
                "outcome": "Calibrated",
            },
            {
                "step": 4,
                "action": "Decision selected",
                "details": f"Decision: {decision_type}",
                "outcome": decision_type.upper(),
            },
            {
                "step": 5,
                "action": "Policies applied",
                "details": f"Requires approval: {context.get('requires_approval', False)}",
                "outcome": "Processed",
            },
        ]

        # Add alternatives considered
        alternatives = context.get("alternative_options", [])
        if alternatives:
            tree.append({
                "step": 6,
                "action": "Alternatives considered",
                "details": f"Evaluated {len(alternatives)} alternatives",
                "outcome": "Compared",
            })

        return tree

    def _build_confidence_chain(self, breakdown: ConfidenceBreakdown) -> List[Dict[str, Any]]:
        """Build the confidence chain showing how confidence was determined."""
        chain = []

        for field, label in [
            ("detection_confidence", "Detection"),
            ("reasoning_confidence", "Reasoning"),
            ("analyst_confidence", "AI Analyst"),
            ("campaign_confidence", "Campaign"),
            ("prediction_confidence", "Prediction"),
            ("threat_hunt_confidence", "Threat Hunt"),
            ("knowledge_graph_confidence", "Knowledge Graph"),
        ]:
            value = getattr(breakdown, field, 0.0)
            if value > 0:
                chain.append({
                    "source": label,
                    "value": round(value, 3),
                    "confidence": self._describe_confidence(value),
                })

        chain.append({
            "source": "Overall",
            "value": round(breakdown.overall_confidence, 3),
            "confidence": self._describe_confidence(breakdown.overall_confidence),
        })

        return chain

    def _build_evidence_chain(self, evidence: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Build the evidence chain showing what evidence was used."""
        chain = []
        for i, item in enumerate(evidence[:15]):
            chain.append({
                "index": i + 1,
                "type": item.get("type", item.get("source", "evidence")),
                "value": str(item.get("value", item.get("data", "")))[:100],
                "confidence": item.get("confidence", "N/A"),
            })
        if len(evidence) > 15:
            chain.append({
                "index": "...",
                "type": "additional",
                "value": f"{len(evidence) - 15} more evidence items",
            })
        return chain

    def _build_recommendation_chain(
        self,
        decision_type: str,
        alternatives: List[AlternativeOption],
    ) -> List[Dict[str, Any]]:
        """Build the recommendation chain showing how recommendations were ranked."""
        chain = []

        # Add the chosen decision
        chain.append({
            "rank": 1,
            "action": decision_type,
            "score": "SELECTED",
            "reason": "Best match based on context and confidence",
        })

        # Add alternatives
        for i, alt in enumerate(alternatives[:4], 2):
            chain.append({
                "rank": i,
                "action": alt.decision_type.value,
                "score": round(alt.confidence, 3),
                "reason": alt.reasoning[:100],
            })

        return chain

    def _describe_confidence(self, value: float) -> str:
        """Describe a confidence value in human terms."""
        if value >= 0.90:
            return "Very high confidence"
        elif value >= 0.75:
            return "High confidence"
        elif value >= 0.50:
            return "Moderate confidence"
        elif value >= 0.25:
            return "Low confidence"
        return "Very low confidence"
