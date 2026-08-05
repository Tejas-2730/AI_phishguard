"""
PhishGuard AI – SOC Brain Continuous Learning
=================================================
Phase 16: Learn from outcomes to improve future decisions.

Learns from:
  - Analyst feedback
  - SOAR outcomes
  - False positives
  - False negatives
  - Campaign evolution
  - Threat hunts
  - Executive overrides

Never stores: passwords, secrets, PII.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.brain.brain_models import (
    BrainFeedback, BrainDecision, BrainMemory, BrainDecisionOutcome,
)

logger = logging.getLogger(__name__)


class ContinuousLearning:
    """
    Continuous Learning Engine.

    Analyzes outcomes and feedback to improve future decisions.
    Maintains a learning model that adapts over time.

    Privacy: Never stores passwords, secrets, or PII.
    """

    def __init__(self) -> None:
        # Learning statistics
        self._total_lessons: int = 0
        self._positive_outcomes: int = 0
        self._negative_outcomes: int = 0

        # Pattern learning
        self._decision_patterns: Dict[str, Dict[str, Any]] = {}
        self._outcome_patterns: Dict[str, Dict[str, Any]] = {}

        # Learning model weights (adjusted over time)
        self._model_weights: Dict[str, float] = {
            "detection_confidence": 0.10,
            "reasoning_confidence": 0.20,
            "analyst_confidence": 0.20,
            "campaign_confidence": 0.15,
            "prediction_confidence": 0.10,
            "threat_hunt_confidence": 0.15,
            "knowledge_graph_confidence": 0.10,
        }

        # Performance tracking
        self._false_positives: List[Dict[str, Any]] = []
        self._false_negatives: List[Dict[str, Any]] = []
        self._accuracy_history: List[float] = []

        logger.info("ContinuousLearning initialized")

    def learn_from_outcome(
        self,
        decision: BrainDecision,
        feedback: Optional[BrainFeedback] = None,
    ) -> Optional[BrainMemory]:
        """
        Learn from a decision outcome and create a memory entry.

        Args:
            decision: The decision that was made
            feedback: Optional feedback on the decision

        Returns:
            BrainMemory if a lesson was learned, None otherwise
        """
        outcome = decision.outcome
        is_positive = outcome in (
            BrainDecisionOutcome.SUCCESS,
            BrainDecisionOutcome.PARTIAL,
        )
        is_negative = outcome in (
            BrainDecisionOutcome.FAILURE,
            BrainDecisionOutcome.CANCELLED,
            BrainDecisionOutcome.ROLLED_BACK,
        )

        if is_positive:
            self._positive_outcomes += 1
        elif is_negative:
            self._negative_outcomes += 1

        # Extract lesson from outcome
        lesson = self._extract_lesson(decision, feedback)
        if not lesson:
            return None

        self._total_lessons += 1

        # Create memory entry
        memory = BrainMemory(
            memory_key=f"lesson:{decision.decision_id}",
            memory_type="lesson",
            data=lesson,
            tags=[decision.decision_type.value, decision.source_type, outcome.value],
            confidence=decision.confidence,
        )

        # Update decision patterns
        pattern_key = f"{decision.decision_type.value}:{decision.source_type}"
        if pattern_key not in self._decision_patterns:
            self._decision_patterns[pattern_key] = {
                "total": 0,
                "successful": 0,
                "failed": 0,
                "avg_confidence": 0.0,
            }

        pattern = self._decision_patterns[pattern_key]
        pattern["total"] += 1
        pattern["avg_confidence"] = (
            (pattern["avg_confidence"] * (pattern["total"] - 1) + decision.confidence) /
            pattern["total"]
        )
        if is_positive:
            pattern["successful"] += 1
        elif is_negative:
            pattern["failed"] += 1

        # Track false positives/negatives
        self._track_accuracy(decision)

        logger.info(
            "Learned lesson %d: type=%s outcome=%s confidence=%.3f",
            self._total_lessons, decision.decision_type.value,
            outcome.value, decision.confidence,
        )

        return memory

    def _extract_lesson(
        self,
        decision: BrainDecision,
        feedback: Optional[BrainFeedback],
    ) -> Optional[Dict[str, Any]]:
        """Extract a learning lesson from a decision outcome."""
        lesson: Dict[str, Any] = {
            "decision_type": decision.decision_type.value,
            "source_type": decision.source_type,
            "outcome": decision.outcome.value,
            "confidence": decision.confidence,
            "priority": decision.priority.value,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

        # Add feedback insights
        if feedback:
            lesson["feedback_rating"] = feedback.rating
            lesson["feedback_type"] = feedback.feedback_type
            if feedback.rating < 0:
                lesson["improvement"] = feedback.comment or "Unspecified improvement"

        # Add outcome analysis
        if decision.outcome == BrainDecisionOutcome.SUCCESS:
            lesson["key_factor"] = self._identify_success_factor(decision)
        elif decision.outcome == BrainDecisionOutcome.FAILURE:
            lesson["key_factor"] = self._identify_failure_factor(decision)
            lesson["prevention"] = "Review confidence threshold and evidence quality"

        # Check for drifts
        pattern_key = f"{decision.decision_type.value}:{decision.source_type}"
        if pattern_key in self._decision_patterns:
            pattern = self._decision_patterns[pattern_key]
            if pattern["total"] >= 5:
                success_rate = pattern["successful"] / pattern["total"]
                if success_rate < 0.5:
                    lesson["pattern_warning"] = (
                        f"Success rate for {pattern_key} is only {success_rate:.0%}. "
                        "Consider adjusting decision criteria."
                    )
                elif success_rate > 0.9:
                    lesson["pattern_insight"] = (
                        f"High success rate ({success_rate:.0%}) for {pattern_key}. "
                        "Consider increasing automation level."
                    )

        return lesson

    def _identify_success_factor(self, decision: BrainDecision) -> str:
        """Identify what contributed to a successful outcome."""
        if decision.confidence >= 0.8:
            return "High confidence in decision"
        if decision.priority_scores.global_priority >= 0.7:
            return "High priority alignment with threat level"
        if decision.requires_approval and decision.approved_by:
            return "Human approval added validation"
        return "Standard procedure followed correctly"

    def _identify_failure_factor(self, decision: BrainDecision) -> str:
        """Identify what contributed to a failed outcome."""
        if decision.confidence < 0.4:
            return "Low confidence led to incorrect decision"
        if decision.priority_scores.global_priority < 0.3:
            return "Underestimated priority level"
        if not decision.supporting_evidence:
            return "Insufficient evidence for accurate decision"
        return "Unknown factors affected outcome"

    def _track_accuracy(self, decision: BrainDecision) -> None:
        """Track decision accuracy for false positive/negative analysis."""
        if decision.outcome in (BrainDecisionOutcome.FAILURE, BrainDecisionOutcome.ROLLED_BACK):
            if decision.decision_type.value == "block":
                self._false_positives.append({
                    "decision_id": decision.decision_id,
                    "source_type": decision.source_type,
                    "confidence": decision.confidence,
                    "timestamp": decision.created_at,
                })
            elif decision.decision_type.value == "ignore":
                self._false_negatives.append({
                    "decision_id": decision.decision_id,
                    "source_type": decision.source_type,
                    "confidence": decision.confidence,
                    "timestamp": decision.created_at,
                })

        # Calculate accuracy over last 100 decisions
        recent_outcomes = []
        # Use the pattern data for accuracy calculation
        total_patterns = sum(p["total"] for p in self._decision_patterns.values())
        successful_patterns = sum(p["successful"] for p in self._decision_patterns.values())
        if total_patterns > 0:
            accuracy = successful_patterns / total_patterns
            self._accuracy_history.append(accuracy)
            if len(self._accuracy_history) > 100:
                self._accuracy_history = self._accuracy_history[-100:]

    def get_learning_stats(self) -> Dict[str, Any]:
        """Get continuous learning statistics."""
        total_decisions = self._positive_outcomes + self._negative_outcomes

        return {
            "total_lessons": self._total_lessons,
            "positive_outcomes": self._positive_outcomes,
            "negative_outcomes": self._negative_outcomes,
            "accuracy": round(
                self._positive_outcomes / total_decisions, 3
            ) if total_decisions > 0 else 0.0,
            "pattern_count": len(self._decision_patterns),
            "decision_patterns": dict(self._decision_patterns),
            "recent_accuracy": self._accuracy_history[-20:] if self._accuracy_history else [],
            "false_positives": len(self._false_positives),
            "false_negatives": len(self._false_negatives),
            "model_weights": self._model_weights,
        }
