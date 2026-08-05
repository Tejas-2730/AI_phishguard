"""
PhishGuard AI – Confidence Propagator
=======================================
Recalculates confidence scores based on the evidence graph.

Confidence depends on:
  - Collector reliability (some collectors are more trusted)
  - Evidence freshness (fresher evidence is more confident)
  - Collector agreement (multiple sources agree = higher confidence)
  - Contradictions (contradictions reduce confidence)
  - Missing evidence (gaps reduce confidence)
  - Historical accuracy (can be set per collector)
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.services.intelligence_fusion.evidence_graph import (
    EvidenceGraph,
    EvidenceType,
    RelationshipType,
)

logger = logging.getLogger(__name__)


# Source reliability scores (0.0 - 1.0)
SOURCE_RELIABILITY: Dict[str, float] = {
    "whois": 0.70, "whois_v2": 0.80,
    "ssl": 0.85, "ssl_v2": 0.95,
    "dns": 0.80, "dns_v2": 0.90,
    "http": 0.85, "http_v2": 0.95,
    "security_headers_v2": 0.95,
    "threat_intel": 0.80,
    "popularity": 0.50, "popularity_v2": 0.70,
    "business": 0.60, "business_v2": 0.75,
    "privacy": 0.65,
    "shopping": 0.60,
    "community": 0.50,
    "html": 0.70,
    "ml_ensemble": 0.85,
    "hosting": 0.75,
    "domain_intel": 0.75,
    "reviews": 0.60,
    "technology": 0.70,
    "brand": 0.70,
    "contact": 0.65,
}


class ConfidencePropagator:
    """
    Recalculates confidence values for all evidence in the graph.

    Confidence propagates through the graph:
      - Supporting edges INCREASE confidence of target
      - Contradicting edges DECREASE confidence of both nodes
      - Fresh evidence > stale evidence
      - High-reliability sources > low-reliability sources
    """

    def __init__(self, base_reliability: Optional[Dict[str, float]] = None) -> None:
        self.reliability = dict(SOURCE_RELIABILITY)
        if base_reliability:
            self.reliability.update(base_reliability)

    def propagate(self, graph: EvidenceGraph) -> Dict[str, float]:
        """
        Propagate confidence through the entire evidence graph.

        Args:
            graph: The evidence graph to update

        Returns:
            Dict mapping node_id -> adjusted confidence
        """
        # Compute missing evidence factor once (global penalty)
        missing_evidence_penalty = self._compute_missing_evidence_penalty(graph)

        adjusted: Dict[str, float] = {}

        for node_id, node in graph.nodes.items():
            base_conf = node.confidence

            # 1. Source reliability adjustment
            reliability = self.reliability.get(node.collector, 0.5)
            reliability_factor = 1.0 + (reliability - 0.5) * 0.4  # -0.2 to +0.2

            # 2. Freshness adjustment
            freshness_factor = self._freshness_factor(node.freshness_hours)

            # 3. Contradiction penalty
            contradiction_count = len(node.relationships.get("contradicts", []))
            contradiction_penalty = 1.0 - (contradiction_count * 0.15)

            # 4. Support boost
            support_count = (
                len(node.relationships.get("supports", [])) +
                len(node.relationships.get("confirms", [])) +
                len(node.relationships.get("corroborates", []))
            )
            support_boost = 1.0 + (support_count * 0.05)

            # 5. Weakness penalty
            weaken_count = len(node.relationships.get("weakens", []))
            weaken_penalty = 1.0 - (weaken_count * 0.1)

            # 6. Missing evidence penalty
            # Evidence from a domain with many missing collectors is less reliable
            missing_penalty = missing_evidence_penalty

            # Calculate adjusted confidence
            adjusted_conf = base_conf * reliability_factor * freshness_factor
            adjusted_conf *= max(0.1, contradiction_penalty)
            adjusted_conf *= min(2.0, support_boost)
            adjusted_conf *= max(0.5, weaken_penalty)
            adjusted_conf *= max(0.5, missing_penalty)

            # Clamp to [0.0, 1.0]
            adjusted_conf = max(0.0, min(1.0, adjusted_conf))

            adjusted[node_id] = round(adjusted_conf, 3)

        # Update nodes with adjusted confidence
        for node_id, new_conf in adjusted.items():
            if node_id in graph.nodes:
                graph.nodes[node_id].confidence = new_conf

        return adjusted

    @staticmethod
    def _compute_missing_evidence_penalty(graph: EvidenceGraph) -> float:
        """
        Compute a penalty factor for missing evidence.

        If many expected evidence types are missing, confidence is lowered.
        Returns a multiplier in [0.5, 1.0].
        """
        expected_types = {
            EvidenceType.WHOIS,
            EvidenceType.SSL,
            EvidenceType.DNS,
            EvidenceType.HTTP,
            EvidenceType.THREAT_INTEL,
            EvidenceType.POPULARITY,
            EvidenceType.BUSINESS,
        }

        present_types = {n.evidence_type for n in graph.nodes.values()}
        missing_count = len(expected_types - present_types)
        total_expected = len(expected_types)

        # If no evidence at all, use neutral penalty
        if total_expected == 0:
            return 1.0

        missing_ratio = missing_count / total_expected
        # Linear penalty: 0 missing = 1.0, 4+ missing = 0.5
        penalty = 1.0 - (missing_ratio * 0.5)
        return max(0.5, min(1.0, penalty))

    def propagate_chain(
        self,
        graph: EvidenceGraph,
        start_node_id: str,
    ) -> Dict[str, List[float]]:
        """
        Propagate confidence through a chain of related evidence.

        Returns the confidence at each step of the chain.

        Args:
            graph: The evidence graph
            start_node_id: Starting node for the chain

        Returns:
            Dict mapping node_id -> [original_confidence, adjusted_confidence]
        """
        chain: Dict[str, List[float]] = {}
        visited = set()
        queue = [(start_node_id, 1.0)]

        while queue:
            node_id, decay = queue.pop(0)
            if node_id in visited or node_id not in graph.nodes:
                continue
            visited.add(node_id)

            node = graph.nodes[node_id]
            original_conf = node.confidence
            # Confidence decays along the chain
            adjusted_conf = original_conf * decay
            chain[node_id] = [round(original_conf, 3), round(adjusted_conf, 3)]

            # Follow supporting edges with decay
            for rel_type_str, targets in node.relationships.items():
                if rel_type_str in ("supports", "confirms", "corroborates"):
                    for target_id in targets:
                        queue.append((target_id, decay * 0.9))

        return chain

    @staticmethod
    def _freshness_factor(freshness_hours: float) -> float:
        """Calculate freshness multiplier (fresher = higher)."""
        if freshness_hours <= 1:
            return 1.0
        elif freshness_hours <= 24:
            return 0.95
        elif freshness_hours <= 168:  # 7 days
            return 0.85
        elif freshness_hours <= 720:  # 30 days
            return 0.70
        else:
            return 0.50

    def get_confidence_report(self, graph: EvidenceGraph) -> Dict[str, Any]:
        """Generate a confidence analysis report."""
        confidences = [n.confidence for n in graph.nodes.values()]
        return {
            "node_count": len(confidences),
            "avg_confidence": round(sum(confidences) / max(len(confidences), 1), 3),
            "high_confidence_count": sum(1 for c in confidences if c >= 0.8),
            "medium_confidence_count": sum(1 for c in confidences if 0.5 <= c < 0.8),
            "low_confidence_count": sum(1 for c in confidences if c < 0.5),
            "source_reliability_used": dict(self.reliability),
        }
