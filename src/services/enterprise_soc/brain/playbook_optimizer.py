"""
PhishGuard AI – SOC Brain Playbook Optimizer
===============================================
Phase 16: Select the best SOAR playbook for any given situation.

Selects based on:
  - Previous success rate
  - Incident type
  - Threat actor
  - MITRE ATT&CK techniques
  - Confidence
  - Risk
  - Business impact
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Tuple

from src.services.enterprise_soc.brain.brain_models import BrainDecision, BrainDecisionType

logger = logging.getLogger(__name__)


class PlaybookOptimizer:
    """
    Playbook Optimizer — selects the optimal SOAR playbook for a given context.

    Learns from previous playbook executions to improve future selections.
    """

    def __init__(self) -> None:
        # Track playbook performance for learning
        self._playbook_scores: Dict[str, Dict[str, Any]] = {}
        self._playbook_history: Dict[str, List[Dict[str, Any]]] = {}
        logger.info("PlaybookOptimizer initialized")

    def select_playbook(
        self,
        context: Dict[str, Any],
        available_playbooks: List[Dict[str, Any]],
    ) -> Optional[Dict[str, Any]]:
        """
        Select the best playbook for the given context.

        Args:
            context: Full decision context
            available_playbooks: List of playbook metadata dicts

        Returns:
            Selected playbook or None if no suitable playbook found
        """
        if not available_playbooks:
            return None

        scored_playbooks = []

        for playbook in available_playbooks:
            score = self._score_playbook(playbook, context)
            if score > 0:
                scored_playbooks.append((score, playbook))

        if not scored_playbooks:
            return None

        # Sort by score descending
        scored_playbooks.sort(key=lambda x: x[0], reverse=True)

        best_score, best_playbook = scored_playbooks[0]
        logger.info(
            "Selected playbook '%s' with score %.3f (from %d options)",
            best_playbook.get("name", "unknown"), best_score, len(scored_playbooks),
        )

        return best_playbook

    def _score_playbook(
        self,
        playbook: Dict[str, Any],
        context: Dict[str, Any],
    ) -> float:
        """Score a playbook for the given context (0-1)."""
        score = 0.0
        weight_total = 0.0

        # 1. Incident type matching (weight: 0.25)
        incident_type = context.get("incident_type", "")
        playbook_types = playbook.get("incident_types", [])
        if incident_type and playbook_types:
            if incident_type in playbook_types:
                score += 0.25
            weight_total += 0.25
        elif not incident_type:
            weight_total += 0.25  # No type to match, neutral

        # 2. Trigger type matching (weight: 0.20)
        trigger = context.get("trigger_type", "")
        playbook_trigger = playbook.get("trigger", "")
        if trigger and playbook_trigger:
            if trigger == playbook_trigger:
                score += 0.20
            weight_total += 0.20

        # 3. MITRE technique matching (weight: 0.15)
        mitre_techniques = set(context.get("mitre_techniques", []))
        playbook_techniques = set(playbook.get("mitre_techniques", []))
        if mitre_techniques and playbook_techniques:
            overlap = len(mitre_techniques & playbook_techniques)
            if overlap > 0:
                score += 0.15 * (overlap / max(len(mitre_techniques), 1))
            weight_total += 0.15

        # 4. Historical success (weight: 0.20)
        playbook_id = playbook.get("id", "")
        if playbook_id in self._playbook_scores:
            success_rate = self._playbook_scores[playbook_id].get("success_rate", 0.5)
            score += 0.20 * success_rate
        weight_total += 0.20

        # 5. Risk level compatibility (weight: 0.10)
        risk_level = context.get("risk_score", 50)
        playbook_min_risk = playbook.get("min_risk", 0)
        playbook_max_risk = playbook.get("max_risk", 100)
        if playbook_min_risk <= risk_level <= playbook_max_risk:
            score += 0.10
        weight_total += 0.10

        # 6. Priority match (weight: 0.10)
        priority = context.get("priority", "medium")
        playbook_priorities = playbook.get("priorities", ["low", "medium", "high", "critical"])
        if priority in playbook_priorities:
            score += 0.10
        weight_total += 0.10

        if weight_total == 0:
            return 0.5  # Default moderate score

        return score / weight_total if weight_total > 0 else 0.5

    def record_execution(
        self,
        playbook_id: str,
        success: bool,
        execution_time_ms: float,
        context: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Record a playbook execution result for learning."""
        if playbook_id not in self._playbook_scores:
            self._playbook_scores[playbook_id] = {
                "total_executions": 0,
                "successful_executions": 0,
                "total_time_ms": 0.0,
                "success_rate": 0.5,
            }

        record = self._playbook_scores[playbook_id]
        record["total_executions"] += 1
        record["total_time_ms"] += execution_time_ms
        if success:
            record["successful_executions"] += 1
        record["success_rate"] = (
            record["successful_executions"] / record["total_executions"]
        )

        if playbook_id not in self._playbook_history:
            self._playbook_history[playbook_id] = []
        self._playbook_history[playbook_id].append({
            "success": success,
            "execution_time_ms": execution_time_ms,
            "context": context or {},
        })

        # Keep last 100 records
        if len(self._playbook_history[playbook_id]) > 100:
            self._playbook_history[playbook_id] = self._playbook_history[playbook_id][-100:]

    def get_playbook_stats(self, playbook_id: str) -> Optional[Dict[str, Any]]:
        """Get performance stats for a playbook."""
        if playbook_id not in self._playbook_scores:
            return None
        return {
            "playbook_id": playbook_id,
            **self._playbook_scores[playbook_id],
            "recent_executions": len(self._playbook_history.get(playbook_id, [])),
        }

    def get_all_stats(self) -> Dict[str, Any]:
        """Get stats for all tracked playbooks."""
        return {
            "tracked_playbooks": len(self._playbook_scores),
            "playbooks": {
                pid: {
                    "success_rate": stats["success_rate"],
                    "total_executions": stats["total_executions"],
                }
                for pid, stats in self._playbook_scores.items()
            },
        }
