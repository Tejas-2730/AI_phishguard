"""
PhishGuard AI – Knowledge Report Generator
=============================================
Phase 15: Generate comprehensive reports from the Cyber Knowledge Graph.

Report types:
- Threat Graph Report: Summary of all entities and relationships
- Knowledge Graph Snapshot: Full graph state
- Entity Report: Details for a specific entity
- Relationship Report: Relationships for a specific entity
- Threat Memory Report: Stored threat patterns
- Prediction Report: All current predictions
- Hunt Report: Hunt execution results
- Executive Summary: High-level overview for management
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.threat_hunting.knowledge_models import (
    SOCKnowledgeType,
    SOCKnowledgeRelation,
    KnowledgeNode,
    KnowledgeRelationship,
    ThreatHuntRecommendation,
    ThreatPrediction,
    HuntResult,
)

logger = logging.getLogger(__name__)


class KnowledgeReportGenerator:
    """
    Generates comprehensive reports from the Cyber Knowledge Graph
    and threat hunting subsystems.
    """

    def __init__(
        self,
        knowledge_graph: Any = None,
        graph_memory: Any = None,
        threat_memory: Any = None,
        hunt_scheduler: Any = None,
        hunt_learning: Any = None,
    ) -> None:
        self.knowledge_graph = knowledge_graph
        self.graph_memory = graph_memory
        self.threat_memory = threat_memory
        self.hunt_scheduler = hunt_scheduler
        self.hunt_learning = hunt_learning

    def generate_threat_graph_report(self) -> Dict[str, Any]:
        """Generate a comprehensive threat graph report."""
        report: Dict[str, Any] = {
            "report_type": "threat_graph",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "summary": {},
            "entities": {},
            "relationships": {},
        }

        if self.knowledge_graph:
            stats = self.knowledge_graph.get_stats()
            report["summary"] = {
                "total_entities": stats.get("total_nodes", 0),
                "total_relationships": stats.get("total_relationships", 0),
                "high_risk_entities": stats.get("high_risk_nodes", 0),
                "entity_types": {
                    k: v for k, v in stats.get("node_types", {}).items()
                    if v > 0
                },
            }
            report["entities"] = {
                "by_type": stats.get("node_types", {}),
                "top_observed": stats.get("top_observed", []),
            }

        if self.graph_memory:
            report["memory"] = {
                "growth": self.graph_memory.get_growth_metrics(),
            }

        return report

    def generate_entity_report(self, entity_id: str) -> Dict[str, Any]:
        """Generate a detailed report for a specific entity."""
        report: Dict[str, Any] = {
            "report_type": "entity",
            "entity_id": entity_id,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "entity": None,
            "relationships": [],
            "neighbors": [],
        }

        if not self.knowledge_graph:
            return report

        node = self.knowledge_graph.get_node(entity_id)
        if node:
            report["entity"] = node.to_dict()
            rels = self.knowledge_graph.get_relationships_for_node(entity_id)
            report["relationships"] = [r.to_dict() for r in rels]

            neighbors = self.knowledge_graph.get_neighbors(entity_id)
            report["neighbors"] = [
                {"node": n.to_dict(), "relationship": r.to_dict()}
                for n, r in neighbors[:20]
            ]

        return report

    def generate_prediction_report(
        self,
        predictions: List[ThreatPrediction],
    ) -> Dict[str, Any]:
        """Generate a report of all current predictions."""
        by_type: Dict[str, List[Dict]] = {}
        for pred in predictions:
            ptype = pred.prediction_type
            if ptype not in by_type:
                by_type[ptype] = []
            by_type[ptype].append(pred.to_dict())

        return {
            "report_type": "predictions",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "total_predictions": len(predictions),
            "predictions_by_type": by_type,
            "high_confidence_predictions": [
                p.to_dict() for p in predictions
                if p.likelihood >= 0.7
            ],
        }

    def generate_threat_memory_report(self) -> Dict[str, Any]:
        """Generate a report of threat memory."""
        if not self.threat_memory:
            return {"report_type": "threat_memory", "error": "No threat memory"}

        return {
            "report_type": "threat_memory",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "stats": self.threat_memory.get_stats(),
        }

    def generate_executive_summary(
        self,
        hunt_results: Optional[List[HuntResult]] = None,
    ) -> Dict[str, Any]:
        """Generate an executive summary for management."""
        summary: Dict[str, Any] = {
            "report_type": "executive_summary",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "knowledge_graph": {},
            "hunts": {},
            "threat_memory": {},
        }

        if self.knowledge_graph:
            stats = self.knowledge_graph.get_stats()
            summary["knowledge_graph"] = {
                "total_entities": stats.get("total_nodes", 0),
                "total_relationships": stats.get("total_relationships", 0),
                "high_risk_entities": stats.get("high_risk_nodes", 0),
            }

        if self.hunt_scheduler:
            summary["hunts"] = self.hunt_scheduler.get_stats()

        if self.threat_memory:
            summary["threat_memory"]["total_entries"] = self.threat_memory.get_stats().get("total_entries", 0)

        if self.hunt_learning:
            summary["effectiveness"] = self.hunt_learning.get_effectiveness_report()

        return summary
