"""
PhishGuard AI – Reasoning Memory
==================================
Phase 12.3: Stores and retrieves AI reasoning results.

Supports:
  - Storing reasoning reports and recommendations
  - Finding similar attack patterns from history
  - Tracking recommendation status
  - Querying: "Have we seen this attack pattern before?"
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from src.database.database import SessionLocal
from src.services.enterprise_soc.agent.reasoning.reasoning_models import (
    Recommendation,
    RecommendationPriority,
    SecurityReasoningReport,
)

logger = logging.getLogger(__name__)


class ReasoningMemory:
    """
    Reasoning Memory — persistent storage for AI reasoning.

    Stores reasoning reports, recommendations, and enables
    similar attack pattern lookup.
    """

    def __init__(self, db: Optional[Session] = None) -> None:
        self._db = db or SessionLocal()
        self._cache: Dict[str, SecurityReasoningReport] = {}
        logger.info("ReasoningMemory initialized")

    # ── Store Reasoning ───────────────────────────────────────────

    def store_reasoning(self, report: SecurityReasoningReport) -> None:
        """Store a reasoning report and its recommendations."""
        self._cache[report.reasoning_id] = report
        self._persist_reasoning(report)

        if report.recommendations:
            self._persist_recommendations(report.reasoning_id, report.recommendations)

    def get_reasoning(self, reasoning_id: str) -> Optional[SecurityReasoningReport]:
        """Retrieve a reasoning report by ID."""
        return self._cache.get(reasoning_id)

    def get_reasoning_by_investigation(
        self, investigation_id: str,
    ) -> Optional[SecurityReasoningReport]:
        """Find reasoning report for an investigation."""
        from src.database.models_soc import SOCSecurityReasoning

        row = (
            self._db.query(SOCSecurityReasoning)
            .filter(SOCSecurityReasoning.investigation_id == investigation_id)
            .first()
        )
        if row:
            return self._cache.get(row.id)
        return None

    # ── Similar Attack Pattern Lookup ──────────────────────────────

    def find_similar_attacks(
        self,
        attack_category: str = "",
        hours_back: int = 720,
        max_results: int = 10,
    ) -> List[Dict[str, Any]]:
        """
        Find similar attack patterns from past reasoning.

        Args:
            attack_category: Attack category to match
            hours_back: Lookback window (default 30 days)
            max_results: Maximum results

        Returns:
            List of similar reasoning report summaries
        """
        from src.database.models_soc import SOCSecurityReasoning

        cutoff = datetime.now(timezone.utc) - timedelta(hours=hours_back)

        query = self._db.query(SOCSecurityReasoning).filter(
            SOCSecurityReasoning.created_at >= cutoff,
        )

        if attack_category:
            query = query.filter(
                SOCSecurityReasoning.attack_category == attack_category,
            )

        query = query.order_by(SOCSecurityReasoning.created_at.desc()).limit(max_results)
        rows = query.all()

        results = []
        for row in rows:
            results.append({
                "reasoning_id": row.id,
                "investigation_id": row.investigation_id,
                "threat_summary": row.threat_summary,
                "attack_category": row.attack_category,
                "confidence": row.confidence,
                "reasoning": row.reasoning,
                "created_at": row.created_at.isoformat() if row.created_at else "",
            })

        return results

    # ── Recommendation Status Management ───────────────────────────

    def get_recommendations(
        self, reasoning_id: str,
    ) -> List[Dict[str, Any]]:
        """Get recommendations for a reasoning report."""
        from src.database.models_soc import SOCAIRecommendation

        rows = (
            self._db.query(SOCAIRecommendation)
            .filter(SOCAIRecommendation.reasoning_id == reasoning_id)
            .order_by(SOCAIRecommendation.priority)
            .all()
        )

        return [
            {
                "recommendation_id": row.id,
                "action": row.action,
                "priority": row.priority,
                "status": row.status,
            }
            for row in rows
        ]

    def update_recommendation_status(
        self, recommendation_id: str, status: str,
    ) -> bool:
        """Update the status of a recommendation."""
        try:
            from src.database.models_soc import SOCAIRecommendation

            row = self._db.query(SOCAIRecommendation).filter(
                SOCAIRecommendation.id == recommendation_id,
            ).first()
            if row:
                row.status = status
                self._db.commit()
                return True
        except Exception as e:
            logger.warning("Failed to update recommendation status: %s", e)
        return False

    # ── Database Persistence ───────────────────────────────────────

    def _persist_reasoning(self, report: SecurityReasoningReport) -> None:
        """Persist reasoning report to database."""
        try:
            from src.database.models_soc import SOCSecurityReasoning

            # Serialize attack techniques
            attack_techniques = []
            if report.attack_classification:
                attack_techniques = [
                    t.to_dict() for t in report.attack_classification.techniques
                ]

            db_report = SOCSecurityReasoning(
                id=report.reasoning_id,
                investigation_id=report.investigation_id,
                threat_summary=report.reasoning or "",
                attack_category=report.attack_classification.category.value
                if report.attack_classification else "unknown",
                attack_techniques=str(attack_techniques),
                confidence=report.confidence,
                reasoning=report.reasoning,
            )
            self._db.add(db_report)
            self._db.commit()
        except Exception as e:
            self._db.rollback()
            logger.warning("Failed to persist reasoning: %s", e)

    def _persist_recommendations(
        self, reasoning_id: str, recommendations: List[Recommendation],
    ) -> None:
        """Persist recommendations to database."""
        try:
            from src.database.models_soc import SOCAIRecommendation

            for rec in recommendations:
                db_rec = SOCAIRecommendation(
                    reasoning_id=reasoning_id,
                    action=rec.action,
                    priority=rec.priority.value,
                    status=rec.status,
                )
                self._db.add(db_rec)
            self._db.commit()
        except Exception as e:
            self._db.rollback()
            logger.warning("Failed to persist recommendations: %s", e)

    def close(self) -> None:
        """Close the database session."""
        if self._db:
            self._db.close()
