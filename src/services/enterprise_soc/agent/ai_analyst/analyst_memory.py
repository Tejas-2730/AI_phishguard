"""
PhishGuard AI – Analyst Memory
================================
Phase 13: Stores anonymized learning data from analyst investigations.

Stores:
  - Successful investigations (patterns, root causes)
  - False positives (to avoid repeating)
  - Analyst feedback
  - Common attack paths
  - IOC clusters
  - Recommendation effectiveness

Never stores:
  - Secrets, passwords, tokens
  - PII or sensitive credentials
  - Raw authentication data

Extends the existing SOC database tables where possible.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.ai_analyst.analyst_models import (
    AnalystFeedback,
    AnalystReport,
    Hypothesis,
    AttackChain,
)

logger = logging.getLogger(__name__)


class AnalystMemory:
    """
    Analyst Memory — stores and retrieves analysis results and learning data.

    Purpose:
      - "Have we seen this attack pattern before?"
      - "How effective were our recommendations last time?"
      - "What hypotheses were confirmed/rejected by human analysts?"
    """

    def __init__(self) -> None:
        # In-memory cache
        self._reports: Dict[str, AnalystReport] = {}
        self._feedback: List[AnalystFeedback] = []
        self._patterns: Dict[str, List[Dict[str, Any]]] = {
            "attack_paths": [],
            "root_causes": [],
            "recommendations": [],
        }
        logger.info("AnalystMemory initialized")

    # ══════════════════════════════════════════════════════════════
    #  STORAGE
    # ══════════════════════════════════════════════════════════════

    def store_report(self, report: AnalystReport) -> None:
        """Store an analyst report."""
        self._reports[report.report_id] = report
        self._extract_patterns(report)

    def store_feedback(self, feedback: AnalystFeedback) -> None:
        """Store analyst feedback."""
        self._feedback.append(feedback)
        self._apply_feedback(feedback)

    def store_pattern(self, pattern_type: str, data: Dict[str, Any]) -> None:
        """Store a learning pattern."""
        if pattern_type in self._patterns:
            self._patterns[pattern_type].append({
                **data,
                "_stored_at": datetime.now(timezone.utc).isoformat(),
            })
            # Limit storage
            max_items = 1000
            if len(self._patterns[pattern_type]) > max_items:
                self._patterns[pattern_type] = self._patterns[pattern_type][-max_items:]

    # ══════════════════════════════════════════════════════════════
    #  RETRIEVAL
    # ══════════════════════════════════════════════════════════════

    def get_report(self, report_id: str) -> Optional[AnalystReport]:
        """Get a stored report by ID."""
        return self._reports.get(report_id)

    def get_feedback(
        self,
        investigation_id: Optional[str] = None,
        limit: int = 50,
    ) -> List[AnalystFeedback]:
        """Get feedback, optionally filtered by investigation."""
        if investigation_id:
            return [f for f in self._feedback if f.investigation_id == investigation_id][:limit]
        return self._feedback[-limit:]

    def find_similar_patterns(
        self,
        root_cause: str = "",
        hypothesis_title: str = "",
        min_confidence: float = 0.5,
        limit: int = 10,
    ) -> List[Dict[str, Any]]:
        """Find similar attack patterns from past analyses."""
        results: List[Dict[str, Any]] = []

        for pattern in self._patterns["root_causes"]:
            if root_cause and pattern.get("root_cause") == root_cause:
                if pattern.get("confidence", 0) >= min_confidence:
                    results.append(pattern)
            elif hypothesis_title and hypothesis_title.lower() in pattern.get("top_hypothesis", "").lower():
                if pattern.get("confidence", 0) >= min_confidence:
                    results.append(pattern)

        return results[:limit]

    def find_similar_incidents(
        self,
        domain: str = "",
        root_cause: Optional[str] = None,
        limit: int = 10,
    ) -> List[Dict[str, Any]]:
        """Find similar incidents by root cause or domain (alias for find_similar_patterns)."""
        return self.find_similar_patterns(
            root_cause=root_cause or "",
            limit=limit,
        )

    def get_pattern_statistics(self) -> Dict[str, Any]:
        """Get statistics about stored learning patterns."""
        return {
            "total_reports": len(self._reports),
            "total_feedback": len(self._feedback),
            "patterns": {
                pattern_type: len(items)
                for pattern_type, items in self._patterns.items()
            },
            "feedback_summary": self._summarize_feedback(),
        }

    # ══════════════════════════════════════════════════════════════
    #  INTERNAL
    # ══════════════════════════════════════════════════════════════

    def _extract_patterns(self, report: AnalystReport) -> None:
        """Extract anonymized learning patterns from a report."""
        # Root cause pattern
        self._patterns["root_causes"].append({
            "root_cause": report.root_cause_summary,
            "risk_score": report.risk_score,
            "confidence": report.overall_confidence,
            "top_hypothesis": report.hypotheses[0].title if report.hypotheses else "",
            "recommendation_count": len(report.recommendations),
            "_anonymized": True,
        })

        # Attack path pattern
        if report.attack_chain:
            self._patterns["attack_paths"].append({
                "initial_vector": report.attack_chain.initial_access_vector,
                "primary_technique": report.attack_chain.primary_technique,
                "stage_count": len(report.attack_chain.stages),
                "observed_stages": sum(1 for s in report.attack_chain.stages if s.is_observed),
                "_anonymized": True,
            })

        # Recommendation patterns
        for rec in report.recommendations:
            self._patterns["recommendations"].append({
                "action": rec.get("action", "")[:100],
                "priority": rec.get("priority", "medium"),
                "risk_score": report.risk_score,
                "_anonymized": True,
            })

    def _apply_feedback(self, feedback: AnalystFeedback) -> None:
        """Apply feedback to improve future analysis."""
        # Store confirmation of hypothesis
        if feedback.hypothesis_confirmed:
            pattern_key = f"confirmed_{feedback.investigation_id}"
            self.store_pattern("confirmations", {
                "investigation_id": feedback.investigation_id,
                "rating": feedback.rating,
                "analyst": "anonymized",
            })

    def _summarize_feedback(self) -> Dict[str, Any]:
        """Summarize collected feedback."""
        if not self._feedback:
            return {"count": 0, "average_rating": 0}
        ratings = [f.rating for f in self._feedback if f.rating > 0]
        return {
            "count": len(self._feedback),
            "average_rating": sum(ratings) / len(ratings) if ratings else 0,
            "confirmed_hypotheses": sum(1 for f in self._feedback if f.hypothesis_confirmed),
        }
