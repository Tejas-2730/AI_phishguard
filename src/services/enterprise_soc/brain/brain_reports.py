"""
PhishGuard AI – SOC Brain Reports
====================================
Phase 16: Generate comprehensive reports from brain data.

Generates reports on:
  - Brain activity and decisions
  - Performance metrics
  - Learning progress
  - Policy compliance
  - Governance overview
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.brain.brain_models import (
    BrainDecision, BrainDecisionType, BrainTask, BrainTaskType,
    BrainFeedback, BrainPolicy,
)

logger = logging.getLogger(__name__)


class BrainReports:
    """Generate reports from SOC Brain data."""

    def __init__(self) -> None:
        logger.info("BrainReports initialized")

    def generate_activity_report(
        self,
        decisions: List[BrainDecision],
        period_hours: int = 24,
    ) -> Dict[str, Any]:
        """Generate an activity report for the given period."""
        cutoff = datetime.now(timezone.utc) - timedelta(hours=period_hours)
        recent = [
            d for d in decisions
            if datetime.fromisoformat(d.created_at) >= cutoff
        ]

        # Stats
        decision_counts: Dict[str, int] = {}
        outcome_counts: Dict[str, int] = {}
        priority_counts: Dict[str, int] = {}
        total_confidence = 0.0

        for d in recent:
            decision_counts[d.decision_type.value] = decision_counts.get(d.decision_type.value, 0) + 1
            outcome_counts[d.outcome.value] = outcome_counts.get(d.outcome.value, 0) + 1
            priority_counts[d.priority.value] = priority_counts.get(d.priority.value, 0) + 1
            total_confidence += d.confidence

        return {
            "report_type": "brain_activity",
            "period_hours": period_hours,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "total_decisions": len(recent),
            "decisions_by_type": decision_counts,
            "decisions_by_outcome": outcome_counts,
            "decisions_by_priority": priority_counts,
            "avg_confidence": round(total_confidence / len(recent), 3) if recent else 0.0,
            "automation_rate": round(
                sum(1 for d in recent if not d.requires_approval) / len(recent), 3
            ) if recent else 0.0,
            "recent_decisions": [d.to_summary() for d in recent[:20]],
        }

    def generate_performance_report(
        self,
        decisions: List[BrainDecision],
        tasks: List[BrainTask],
        metrics_snapshot: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Generate a performance report."""
        total_decisions = len(decisions)
        successful = sum(1 for d in decisions if d.outcome.value == "success")
        failed = sum(1 for d in decisions if d.outcome.value == "failure")
        pending = sum(1 for d in decisions if d.outcome.value == "pending")

        total_tasks = len(tasks)
        completed_tasks = sum(1 for t in tasks if t.status.value == "completed")
        failed_tasks = sum(1 for t in tasks if t.status.value == "failed")

        return {
            "report_type": "brain_performance",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "decisions": {
                "total": total_decisions,
                "successful": successful,
                "failed": failed,
                "pending": pending,
                "success_rate": round(successful / total_decisions, 3) if total_decisions > 0 else 0.0,
            },
            "tasks": {
                "total": total_tasks,
                "completed": completed_tasks,
                "failed": failed_tasks,
                "completion_rate": round(completed_tasks / total_tasks, 3) if total_tasks > 0 else 0.0,
            },
            "metrics": metrics_snapshot,
            "avg_decision_confidence": round(
                sum(d.confidence for d in decisions) / total_decisions, 3
            ) if total_decisions > 0 else 0.0,
        }

    def generate_learning_report(
        self,
        lessons: List[Dict[str, Any]],
        feedback_stats: Dict[str, Any],
        accuracy_history: List[float],
    ) -> Dict[str, Any]:
        """Generate a learning progress report."""
        return {
            "report_type": "brain_learning",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "total_lessons": len(lessons),
            "feedback": feedback_stats,
            "accuracy_trend": accuracy_history[-50:] if accuracy_history else [],
            "current_accuracy": accuracy_history[-1] if accuracy_history else 0.0,
            "recent_lessons": lessons[-10:] if lessons else [],
        }
