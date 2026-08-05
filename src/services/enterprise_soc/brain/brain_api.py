"""
PhishGuard AI – SOC Brain API
================================
Phase 16: API integration layer for the SOC Brain.

Provides the interface for REST API endpoints to interact
with the brain's decision engine and subsystems.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Dict, List, Optional

from src.services.enterprise_soc.brain.brain_models import (
    BrainDecision,
    BrainDecisionType,
    BrainTask,
    BrainPolicy,
)

if TYPE_CHECKING:
    from src.services.enterprise_soc.brain.brain_engine import SOCBrain

logger = logging.getLogger(__name__)


class BrainAPI:
    """
    Brain API — interface for REST API endpoints.

    Provides methods that map directly to API endpoints.
    """

    def __init__(self, brain: SOCBrain) -> None:
        self.brain = brain
        logger.info("BrainAPI initialized")

    def decide(
        self,
        source_type: str,
        source_id: str,
        source_summary: str,
        context: Dict[str, Any],
    ) -> BrainDecision:
        """Make a decision. Maps to POST /api/soc/brain/decide."""
        return self.brain.decide(source_type, source_id, source_summary, context)

    def simulate(
        self,
        source_type: str,
        source_id: str,
        source_summary: str,
        context: Dict[str, Any],
        override_decision: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Simulate a decision. Maps to POST /api/soc/brain/simulate."""
        return self.brain.simulate(source_type, source_id, source_summary, context, override_decision)

    def get_status(self) -> Dict[str, Any]:
        """Get brain status. Maps to GET /api/soc/brain/status."""
        return {
            "brain": self.brain.get_status(),
            "health": self.brain.health.get_status(),
            "mode": self.brain.policy_engine.get_mode_status(),
            "goals": self.brain.goal_manager.get_summary(),
        }

    def get_tasks(
        self,
        page: int = 1,
        page_size: int = 50,
        task_type: Optional[str] = None,
        status: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Get brain tasks. Maps to GET /api/soc/brain/tasks."""
        return self.brain.get_tasks(page, page_size, task_type, status)

    def get_metrics(self) -> Dict[str, Any]:
        """Get brain metrics. Maps to GET /api/soc/brain/metrics."""
        return self.brain.get_metrics()

    def explain_decision(self, decision_id: str) -> Optional[Dict[str, Any]]:
        """Explain a decision. Maps to GET /api/soc/brain/explain/{decision_id}."""
        explanation = self.brain.explainability.get_explanation(decision_id)
        if explanation:
            return explanation.to_dict()
        return None

    def get_policies(self, policy_type: Optional[str] = None) -> List[Dict[str, Any]]:
        """Get policies. Maps to GET /api/soc/brain/policies."""
        return [p.to_dict() for p in self.brain.policy_engine.get_policies(policy_type)]

    def create_policy(self, policy: BrainPolicy) -> Dict[str, Any]:
        """Create a policy. Maps to POST /api/soc/brain/policies."""
        self.brain.policy_engine.add_policy(policy)
        return policy.to_dict()

    def get_governance(self) -> Dict[str, Any]:
        """Get governance summary."""
        return self.brain.governance.get_summary()

    def get_learning_progress(self) -> Dict[str, Any]:
        """Get learning progress."""
        return self.brain.continuous_learning.get_learning_stats()

    def get_decision_graph(self) -> Dict[str, Any]:
        """Get decision relationship graph data."""
        decisions = self.brain.decision_engine.memory.get_recent_decisions(limit=50)
        nodes = []
        edges = []

        for i, d in enumerate(decisions):
            nodes.append({
                "id": d.decision_id,
                "label": d.decision_type.value,
                "type": d.decision_type.value,
                "priority": d.priority.value,
                "confidence": d.confidence,
                "outcome": d.outcome.value,
            })

            # Link decisions that share the same source
            for j, d2 in enumerate(decisions):
                if i != j and d.source_id == d2.source_id:
                    edges.append({
                        "source": d.decision_id,
                        "target": d2.decision_id,
                        "type": "related",
                        "label": "Same Source",
                    })

        return {"nodes": nodes, "edges": edges, "node_count": len(nodes), "edge_count": len(edges)}
