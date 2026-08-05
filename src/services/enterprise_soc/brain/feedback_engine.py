"""
PhishGuard AI – SOC Brain Feedback Engine
============================================
Phase 16: Process and analyze feedback on brain decisions.

Collects feedback from:
  - Analyst feedback
  - SOAR outcomes
  - Automated outcome assessment
  - Executive overrides
  - System self-assessment
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.brain.brain_models import BrainFeedback, BrainDecision

logger = logging.getLogger(__name__)


class FeedbackEngine:
    """
    Feedback Engine — collects, stores, and analyzes feedback.

    Every feedback entry includes:
      - Decision ID
      - Source (analyst, system, soar, executive)
      - Feedback type (correctness, timeliness, appropriateness, outcome)
      - Rating (-2 to +2)
      - Comment
    """

    def __init__(self) -> None:
        self._feedback: Dict[str, BrainFeedback] = {}
        self._decision_feedback: Dict[str, List[str]] = {}  # decision_id -> [feedback_ids]
        logger.info("FeedbackEngine initialized")

    def submit_feedback(
        self,
        decision_id: str,
        source: str,
        feedback_type: str,
        rating: int,
        comment: str = "",
        created_by: str = "",
    ) -> Optional[BrainFeedback]:
        """
        Submit feedback on a brain decision.

        Args:
            decision_id: The decision being evaluated
            source: Who is providing feedback (analyst, system, soar, executive)
            feedback_type: Type of feedback
            rating: Rating from -2 (terrible) to +2 (excellent)
            comment: Optional comment
            created_by: Who created the feedback

        Returns:
            BrainFeedback if created, None if invalid
        """
        if rating < -2 or rating > 2:
            logger.warning("Invalid rating %d, must be between -2 and +2", rating)
            return None

        feedback = BrainFeedback(
            decision_id=decision_id,
            source=source,
            feedback_type=feedback_type,
            rating=rating,
            comment=comment,
            created_by=created_by or source,
        )

        self._feedback[feedback.feedback_id] = feedback

        if decision_id not in self._decision_feedback:
            self._decision_feedback[decision_id] = []
        self._decision_feedback[decision_id].append(feedback.feedback_id)

        logger.info(
            "Feedback submitted: decision=%s source=%s type=%s rating=%d",
            decision_id[:8], source, feedback_type, rating,
        )

        return feedback

    def get_feedback_for_decision(self, decision_id: str) -> List[BrainFeedback]:
        """Get all feedback for a specific decision."""
        feedback_ids = self._decision_feedback.get(decision_id, [])
        return [self._feedback[fid] for fid in feedback_ids if fid in self._feedback]

    def get_average_rating(self, decision_id: str) -> Optional[float]:
        """Get the average rating for a decision."""
        feedback = self.get_feedback_for_decision(decision_id)
        if not feedback:
            return None
        ratings = [f.rating for f in feedback]
        return sum(ratings) / len(ratings)

    def get_feedback_stats(self) -> Dict[str, Any]:
        """Get overall feedback statistics."""
        all_feedback = list(self._feedback.values())

        if not all_feedback:
            return {
                "total": 0,
                "average_rating": 0.0,
                "by_source": {},
                "by_type": {},
                "rating_distribution": {},
            }

        ratings = [f.rating for f in all_feedback]
        sources: Dict[str, int] = {}
        types: Dict[str, int] = {}
        distribution: Dict[str, int] = {}

        for f in all_feedback:
            sources[f.source] = sources.get(f.source, 0) + 1
            types[f.feedback_type] = types.get(f.feedback_type, 0) + 1
            key = f"rating_{f.rating}"
            distribution[key] = distribution.get(key, 0) + 1

        return {
            "total": len(all_feedback),
            "average_rating": round(sum(ratings) / len(ratings), 3),
            "by_source": sources,
            "by_type": types,
            "rating_distribution": distribution,
            "positive_ratio": round(sum(1 for r in ratings if r > 0) / len(ratings), 3),
            "negative_ratio": round(sum(1 for r in ratings if r < 0) / len(ratings), 3),
        }

    def get_unresolved_feedback(self) -> List[BrainFeedback]:
        """Get feedback that hasn't been acted upon (negative ratings)."""
        return [
            f for f in self._feedback.values()
            if f.rating < 0
        ]
