"""
PhishGuard AI – Fusion API
============================
Exposes the Intelligence Fusion Engine's outputs as structured,
frontend-ready JSON.

Provides:
  - Evidence Graph (nodes, edges, clusters)
  - Reasoning Graph (reasoning chains)
  - Contradiction Graph (contradiction edges)
  - Confidence Graph (confidence propagation)
  - Risk Graph (risks with severity colors)
  - Visualization Support (graph-ready structures)
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.services.intelligence_fusion.evidence_graph import (
    EvidenceGraph,
    EvidenceNode,
    EvidenceEdge,
    EvidenceType,
    RelationshipType,
)
from src.services.intelligence_fusion.contradiction_detector import Contradiction
from src.services.intelligence_fusion.risk_reasoner import Risk, RiskChain

logger = logging.getLogger(__name__)


class FusionAPI:
    """
    API layer for the Intelligence Fusion Engine.

    Transforms internal graph structures into frontend-friendly JSON.
    """

    def get_evidence_graph(self, graph: EvidenceGraph) -> Dict[str, Any]:
        """Get the complete evidence graph for rendering."""
        return {
            "type": "evidence_graph",
            "url": graph.url,
            "domain": graph.domain,
            "metadata": {
                "node_count": graph.node_count(),
                "edge_count": graph.edge_count(),
                "positive_count": graph.positive_count(),
                "negative_count": graph.negative_count(),
            },
            "nodes": [
                {
                    "id": n.id,
                    "label": n.description[:60],
                    "type": n.evidence_type.value,
                    "severity": n.severity,
                    "confidence": n.confidence,
                    "quality": n.quality,
                    "cluster": n.category or "uncategorized",
                    "collector": n.collector,
                    "freshness_hours": n.freshness_hours,
                }
                for n in graph.nodes.values()
            ],
            "edges": [
                {
                    "source": e.source_id,
                    "target": e.target_id,
                    "type": e.relationship.value,
                    "weight": e.weight,
                    "label": e.relationship.value,
                    "explanation": e.explanation[:60],
                }
                for e in graph.edges
            ],
            "clusters": graph._build_clusters(),
        }

    def get_reasoning_graph(self, graph: EvidenceGraph) -> Dict[str, Any]:
        """Get the reasoning graph (support/confirm edges only)."""
        support_edges = graph.get_support_subgraph()
        return {
            "type": "reasoning_graph",
            "nodes": self._get_relevant_nodes(graph, support_edges),
            "edges": [
                {
                    "source": e.source_id,
                    "target": e.target_id,
                    "type": e.relationship.value,
                    "weight": e.weight,
                }
                for e in support_edges
            ],
            "metadata": {
                "edge_count": len(support_edges),
                "node_count": len(
                    set(e.source_id for e in support_edges) |
                    set(e.target_id for e in support_edges)
                ),
            },
        }

    def get_contradiction_graph(self, graph: EvidenceGraph,
                                 contradictions: List[Contradiction]) -> Dict[str, Any]:
        """Get the contradiction graph for visualization."""
        contradiction_edges = graph.get_contradiction_subgraph()
        return {
            "type": "contradiction_graph",
            "contradictions": [
                {
                    "type": c.type.value,
                    "severity": c.severity,
                    "description": c.description[:80],
                    "evidence_ids": c.evidence_ids,
                    "explanation": c.explanation[:100],
                }
                for c in contradictions
            ],
            "edges": [
                {
                    "source": e.source_id,
                    "target": e.target_id,
                    "type": "contradicts",
                    "weight": e.weight,
                    "severity": "high" if e.weight >= 0.8 else "medium" if e.weight >= 0.6 else "low",
                }
                for e in contradiction_edges
            ],
            "metadata": {
                "contradiction_count": len(contradictions),
                "edge_count": len(contradiction_edges),
            },
        }

    def get_confidence_graph(self, graph: EvidenceGraph,
                              adjusted_confidences: Dict[str, float]) -> Dict[str, Any]:
        """Get the confidence graph showing original vs adjusted confidence."""
        return {
            "type": "confidence_graph",
            "nodes": [
                {
                    "id": n.id,
                    "collector": n.collector,
                    "original_confidence": n.confidence,
                    "adjusted_confidence": adjusted_confidences.get(n.id, n.confidence),
                    "delta": round(
                        adjusted_confidences.get(n.id, n.confidence) - n.confidence, 3
                    ),
                    "freshness_hours": n.freshness_hours,
                }
                for n in graph.nodes.values()
            ],
            "metadata": {
                "node_count": len(graph.nodes),
                "avg_original": round(
                    sum(n.confidence for n in graph.nodes.values()) / max(len(graph.nodes), 1), 3
                ),
                "avg_adjusted": round(
                    sum(adjusted_confidences.values()) / max(len(adjusted_confidences), 1), 3
                ),
            },
        }

    def get_risk_graph(self, graph: EvidenceGraph,
                        primary_risks: List[Risk],
                        risk_chains: List[RiskChain]) -> Dict[str, Any]:
        """Get the risk graph with severity colors."""
        RISK_COLORS = {
            "critical": "#dc2626",  # Red
            "high": "#ea580c",      # Orange
            "medium": "#ca8a04",    # Yellow
            "low": "#6b7280",       # Gray
        }

        return {
            "type": "risk_graph",
            "risks": [
                {
                    "title": r.title,
                    "severity": r.severity,
                    "category": r.category,
                    "color": RISK_COLORS.get(r.severity, "#6b7280"),
                    "evidence_ids": r.supporting_evidence,
                    "root_cause": r.root_cause,
                }
                for r in primary_risks
            ],
            "risk_chains": [
                {
                    "risks": [r.title for r in chain.risks],
                    "severity": chain.overall_severity,
                    "color": RISK_COLORS.get(chain.overall_severity, "#6b7280"),
                    "description": chain.chain_description,
                }
                for chain in risk_chains
            ],
            "metadata": {
                "primary_risk_count": len(primary_risks),
                "risk_chain_count": len(risk_chains),
            },
        }

    def get_all_graphs(
        self,
        graph: EvidenceGraph,
        contradictions: List[Contradiction],
        adjusted_confidences: Dict[str, float],
        primary_risks: List[Risk],
        risk_chains: List[RiskChain],
    ) -> Dict[str, Any]:
        """Get all graphs in a single response."""
        return {
            "evidence_graph": self.get_evidence_graph(graph),
            "reasoning_graph": self.get_reasoning_graph(graph),
            "contradiction_graph": self.get_contradiction_graph(graph, contradictions),
            "confidence_graph": self.get_confidence_graph(graph, adjusted_confidences),
            "risk_graph": self.get_risk_graph(graph, primary_risks, risk_chains),
        }

    @staticmethod
    def _get_relevant_nodes(
        graph: EvidenceGraph, edges: List[EvidenceEdge]
    ) -> List[Dict[str, Any]]:
        """Get nodes referenced by a list of edges."""
        node_ids = set()
        for e in edges:
            node_ids.add(e.source_id)
            node_ids.add(e.target_id)

        nodes = []
        for nid in node_ids:
            node = graph.get_node(nid)
            if node:
                nodes.append({
                    "id": node.id,
                    "label": node.description[:60],
                    "type": node.evidence_type.value,
                    "severity": node.severity,
                })
        return nodes
