"""
PhishGuard AI – SOC Brain Goal Manager
========================================
Phase 16: Manage strategic goals and objectives for the SOC Brain.

Tracks goals, measures progress, and adjusts priorities based on
goal achievement across all SOC operations.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


class GoalManager:
    """
    Goal Manager — tracks strategic SOC goals and measures progress.

    Goals include:
      - Response time targets
      - Detection coverage
      - Automation rate
      - False positive reduction
      - Threat hunting cadence
    """

    def __init__(self) -> None:
        self._goals: Dict[str, Dict[str, Any]] = {}
        self._goal_progress: Dict[str, List[float]] = {}
        self._create_default_goals()
        logger.info("GoalManager initialized with %d goals", len(self._goals))

    def _create_default_goals(self) -> None:
        """Create default strategic goals."""
        self._goals = {
            "response_time": {
                "name": "Response Time",
                "description": "Average time from alert to first action",
                "target_value": 300.0,  # seconds
                "current_value": 0.0,
                "unit": "seconds",
                "direction": "lower",  # lower is better
                "weight": 0.20,
            },
            "detection_coverage": {
                "name": "Detection Coverage",
                "description": "Percentage of threats detected autonomously",
                "target_value": 95.0,  # percent
                "current_value": 0.0,
                "unit": "percent",
                "direction": "higher",
                "weight": 0.20,
            },
            "automation_rate": {
                "name": "Automation Rate",
                "description": "Percentage of decisions executed without human intervention",
                "target_value": 80.0,  # percent
                "current_value": 0.0,
                "unit": "percent",
                "direction": "higher",
                "weight": 0.20,
            },
            "false_positive_rate": {
                "name": "False Positive Rate",
                "description": "Percentage of alerts that are false positives",
                "target_value": 5.0,  # percent
                "current_value": 0.0,
                "unit": "percent",
                "direction": "lower",
                "weight": 0.15,
            },
            "hunting_cadence": {
                "name": "Hunting Cadence",
                "description": "Number of proactive threat hunts per week",
                "target_value": 10.0,  # per week
                "current_value": 0.0,
                "unit": "per_week",
                "direction": "higher",
                "weight": 0.10,
            },
            "mean_time_to_respond": {
                "name": "Mean Time to Respond (MTTR)",
                "description": "Average time to contain/block threats",
                "target_value": 600.0,  # seconds
                "current_value": 0.0,
                "unit": "seconds",
                "direction": "lower",
                "weight": 0.15,
            },
        }

        # Initialize progress tracking
        for goal_id in self._goals:
            self._goal_progress[goal_id] = []

    def update_progress(self, goal_id: str, value: float) -> bool:
        """Update progress toward a specific goal."""
        if goal_id not in self._goals:
            return False

        self._goals[goal_id]["current_value"] = value
        self._goal_progress[goal_id].append(value)

        # Keep last 100 data points
        if len(self._goal_progress[goal_id]) > 100:
            self._goal_progress[goal_id] = self._goal_progress[goal_id][-100:]

        return True

    def get_progress(self, goal_id: str) -> Optional[float]:
        """Get progress toward a goal as a percentage (0-100)."""
        goal = self._goals.get(goal_id)
        if not goal:
            return None

        target = goal["target_value"]
        current = goal["current_value"]
        direction = goal["direction"]

        if target == 0:
            return 100.0

        if direction == "higher":
            progress = min(100.0, (current / target) * 100.0)
        else:
            progress = max(0.0, 100.0 - (current / target) * 100.0)

        return round(progress, 1)

    def get_overall_progress(self) -> float:
        """Get overall goal progress as weighted percentage."""
        total_weight = sum(g["weight"] for g in self._goals.values())
        if total_weight == 0:
            return 0.0

        weighted_sum = 0.0
        for goal_id, goal in self._goals.items():
            progress = self.get_progress(goal_id) or 0.0
            weighted_sum += progress * goal["weight"]

        return round(weighted_sum / total_weight, 1)

    def get_all_goals(self) -> List[Dict[str, Any]]:
        """Get all goals with their current status."""
        results = []
        for goal_id, goal in self._goals.items():
            results.append({
                "goal_id": goal_id,
                **goal,
                "progress_pct": self.get_progress(goal_id),
                "progress_history": self._goal_progress.get(goal_id, [])[-20:],
            })
        return results

    def add_goal(
        self,
        goal_id: str,
        name: str,
        description: str,
        target_value: float,
        unit: str = "percent",
        direction: str = "higher",
        weight: float = 0.1,
    ) -> bool:
        """Add a custom goal."""
        if goal_id in self._goals:
            return False

        self._goals[goal_id] = {
            "name": name,
            "description": description,
            "target_value": target_value,
            "current_value": 0.0,
            "unit": unit,
            "direction": direction,
            "weight": weight,
        }
        self._goal_progress[goal_id] = []
        return True

    def remove_goal(self, goal_id: str) -> bool:
        """Remove a goal."""
        if goal_id not in self._goals:
            return False
        del self._goals[goal_id]
        del self._goal_progress[goal_id]
        return True

    def get_summary(self) -> Dict[str, Any]:
        """Get a summary of goal performance."""
        goals = self.get_all_goals()
        return {
            "total_goals": len(goals),
            "overall_progress": self.get_overall_progress(),
            "goals": goals,
        }
