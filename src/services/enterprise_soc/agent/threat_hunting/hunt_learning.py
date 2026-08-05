"""
PhishGuard AI – Hunt Learning
===============================
Phase 15: Learn from hunt results to improve future hunts.

Tracks:
- Which hunts find the most IOCs / evidence
- Which connectors are most effective
- Which hunt types yield best results
- Time-of-day / day-of-week patterns
- False positive rates
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.threat_hunting.knowledge_models import HuntResult

logger = logging.getLogger(__name__)


class HuntLearning:
    """
    Learns from hunt execution history to improve future hunts.

    Maintains:
    - Effectiveness scores for hunt types and connectors
    - Optimal scheduling times
    - False positive patterns
    - IOC discovery rates
    """

    def __init__(self, threat_memory: Any = None) -> None:
        self.threat_memory = threat_memory
        self._hunt_type_scores: Dict[str, List[float]] = {}
        self._connector_scores: Dict[str, List[float]] = {}
        self._hunt_results_history: List[Dict[str, Any]] = []

    def record_hunt_result(self, result: HuntResult) -> None:
        """Record a hunt result for learning."""
        record = {
            "hunt_id": result.hunt_id,
            "hunt_type": "",
            "status": result.status,
            "iocs_found": result.iocs_found,
            "evidence_found": result.evidence_found,
            "execution_time_ms": result.execution_time_ms,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        self._hunt_results_history.append(record)

        # Score by characteristics
        score = result.iocs_found + result.evidence_found * 0.5

        if score > 0:
            if "hunt_type" in record:
                if record["hunt_type"] not in self._hunt_type_scores:
                    self._hunt_type_scores[record["hunt_type"]] = []
                self._hunt_type_scores[record["hunt_type"]].append(score)

    def get_best_hunt_types(self, min_samples: int = 3) -> List[Dict[str, Any]]:
        """Get hunt types ranked by average effectiveness."""
        rankings: List[Dict[str, Any]] = []
        for hunt_type, scores in self._hunt_type_scores.items():
            if len(scores) >= min_samples:
                rankings.append({
                    "hunt_type": hunt_type,
                    "avg_score": round(sum(scores) / len(scores), 2),
                    "total_hunts": len(scores),
                    "max_score": max(scores),
                })
        rankings.sort(key=lambda r: r["avg_score"], reverse=True)
        return rankings

    def get_effectiveness_report(self) -> Dict[str, Any]:
        """Generate a report on hunt effectiveness."""
        total = len(self._hunt_results_history)
        successful = sum(
            1 for r in self._hunt_results_history
            if r.get("iocs_found", 0) > 0 or r.get("evidence_found", 0) > 0
        )

        return {
            "total_hunts_executed": total,
            "successful_hunts": successful,
            "success_rate": round(successful / max(total, 1) * 100, 1),
            "total_iocs_found": sum(r.get("iocs_found", 0) for r in self._hunt_results_history),
            "total_evidence_found": sum(r.get("evidence_found", 0) for r in self._hunt_results_history),
            "best_hunt_types": self.get_best_hunt_types(),
            "average_execution_time_ms": round(
                sum(r.get("execution_time_ms", 0) for r in self._hunt_results_history) / max(total, 1),
                2,
            ),
        }
