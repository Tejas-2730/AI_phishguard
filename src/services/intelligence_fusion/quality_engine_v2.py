"""
PhishGuard AI – Evidence Quality Engine V2
=============================================
Enhanced quality detection beyond the original EvidenceQualityEngine.

Detects:
  - Duplicate evidence (same finding, different sources)
  - Weak evidence (low confidence, no corroboration)
  - Conflicting evidence (contradictory findings)
  - Low-quality sources (unreliable collectors)
  - Expired evidence (outdated data)
  - Unsupported conclusions (claims without evidence)
"""

from __future__ import annotations

import logging
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.services.intelligence_fusion.evidence_graph import (
    EvidenceGraph,
    EvidenceNode,
    EvidenceType,
    RelationshipType,
)

logger = logging.getLogger(__name__)


class QualityEngineV2:
    """
    Enhanced evidence quality analysis engine.

    Scores each evidence item on quality dimensions and
    produces an overall quality assessment.
    """

    # Quality score thresholds (0.0 - 1.0)
    HIGH_QUALITY_THRESHOLD = 0.8
    MEDIUM_QUALITY_THRESHOLD = 0.5
    FRESH_HOURS_THRESHOLD = 24
    EXPIRED_HOURS_THRESHOLD = 720  # 30 days

    def evaluate(self, graph: EvidenceGraph) -> Dict[str, Any]:
        """
        Evaluate quality of all evidence in the graph.

        Args:
            graph: The evidence graph to evaluate

        Returns:
            Dict with quality scores, duplicates, conflicts,
            low_quality_items, expired_items, unsupported_conclusions
        """
        duplicates = self._find_duplicates(graph)
        conflicts = self._find_conflicts(graph)
        weak_items = self._find_weak_evidence(graph)
        low_quality = self._find_low_quality_sources(graph)
        expired = self._find_expired_evidence(graph)
        unsupported = self._find_unsupported_conclusions(graph)

        # Per-node quality scoring
        quality_scores = self._score_quality(graph)

        # Overall quality score
        overall = self._compute_overall(quality_scores, len(duplicates),
                                         len(conflicts), len(weak_items))

        return {
            "overall_quality_score": overall,
            "quality_scores": quality_scores,
            "duplicate_evidence": duplicates,
            "conflicting_evidence": conflicts,
            "weak_evidence": weak_items,
            "low_quality_sources": low_quality,
            "expired_evidence": expired,
            "unsupported_conclusions": unsupported,
            "summary": self._generate_summary(overall, quality_scores),
        }

    def _find_duplicates(self, graph: EvidenceGraph) -> List[Dict[str, Any]]:
        """Find duplicate evidence items (same finding, different sources)."""
        duplicates = []

        # Group nodes by normalized description (first 60 chars)
        desc_groups: Dict[str, List[EvidenceNode]] = defaultdict(list)
        for node in graph.nodes.values():
            key = node.description[:60].lower()
            desc_groups[key].append(node)

        for desc, nodes in desc_groups.items():
            if len(nodes) >= 2:
                collectors = [n.collector for n in nodes]
                duplicates.append({
                    "evidence_type": nodes[0].evidence_type.value,
                    "description": desc[:80],
                    "collectors": collectors,
                    "source_count": len(nodes),
                    "likely_duplicate": len(set(collectors)) < len(collectors),
                })

        return duplicates

    def _find_conflicts(self, graph: EvidenceGraph) -> List[Dict[str, Any]]:
        """Find conflicting evidence from contradiction edges."""
        conflicts = []
        contradiction_edges = graph.get_edges(RelationshipType.CONTRADICTS)

        for edge in contradiction_edges:
            source = graph.get_node(edge.source_id)
            target = graph.get_node(edge.target_id)
            if source and target:
                conflicts.append({
                    "source_collector": source.collector,
                    "source_description": source.description[:60],
                    "target_collector": target.collector,
                    "target_description": target.description[:60],
                    "explanation": edge.explanation,
                    "weight": edge.weight,
                })

        return conflicts

    def _find_weak_evidence(self, graph: EvidenceGraph) -> List[Dict[str, Any]]:
        """Find weak evidence (low confidence, no corroboration)."""
        weak = []
        for node in graph.nodes.values():
            corroborations = len(node.relationships.get("corroborates", []))
            supports = len(node.relationships.get("supports", []))

            is_weak = (
                node.confidence < self.MEDIUM_QUALITY_THRESHOLD
                or (corroborations == 0 and supports == 0 and node.confidence < 0.7)
            )

            if is_weak:
                weak.append({
                    "collector": node.collector,
                    "description": node.description[:60],
                    "confidence": node.confidence,
                    "corroboration_count": corroborations,
                    "reason": "Low confidence" if node.confidence < self.MEDIUM_QUALITY_THRESHOLD
                             else "No corroborating evidence",
                })

        return weak

    def _find_low_quality_sources(self, graph: EvidenceGraph) -> List[Dict[str, Any]]:
        """Identify evidence from low-quality or unreliable sources."""
        low_quality_collectors = {"community", "html", "popularity", "shopping"}
        low = []

        for node in graph.nodes.values():
            base = node.collector.split("_v2")[0].split("_v")[0]
            if base in low_quality_collectors and node.confidence < 0.6:
                low.append({
                    "collector": node.collector,
                    "description": node.description[:60],
                    "confidence": node.confidence,
                    "reason": f"Source '{base}' has lower reliability",
                })

        return low

    def _find_expired_evidence(self, graph: EvidenceGraph) -> List[Dict[str, Any]]:
        """Find expired or stale evidence."""
        expired = []
        for node in graph.nodes.values():
            if node.freshness_hours > self.EXPIRED_HOURS_THRESHOLD:
                expired.append({
                    "collector": node.collector,
                    "description": node.description[:60],
                    "freshness_hours": round(node.freshness_hours, 1),
                    "age_days": round(node.freshness_hours / 24, 1),
                })
        return expired

    def _find_unsupported_conclusions(self, graph: EvidenceGraph) -> List[Dict[str, Any]]:
        """Find evidence that makes claims without supporting data."""
        unsupported = []
        for node in graph.nodes.values():
            # Nodes with no incoming supports/confirms and high confidence
            incoming_support = sum(
                1 for e in graph.edges
                if e.target_id == node.id
                and e.relationship in (RelationshipType.SUPPORTS, RelationshipType.CONFIRMS)
            )
            if incoming_support == 0 and node.confidence > 0.9:
                unsupported.append({
                    "collector": node.collector,
                    "description": node.description[:60],
                    "confidence": node.confidence,
                    "reason": "High confidence conclusion without supporting evidence chain",
                })
        return unsupported

    def _score_quality(self, graph: EvidenceGraph) -> Dict[str, Dict[str, Any]]:
        """Score quality for each evidence node."""
        scores = {}
        for node in graph.nodes.values():
            # Quality dimensions (0.0 - 1.0)
            confidence_score = node.confidence

            freshness_score = max(
                0.0, 1.0 - (node.freshness_hours / self.FRESH_HOURS_THRESHOLD)
            )

            corroboration = len(node.relationships.get("corroborates", []))
            support = len(node.relationships.get("supports", []))
            contradiction = len(node.relationships.get("contradicts", []))
            consensus_score = min(1.0, (corroboration + support) * 0.2 + 0.3)
            if contradiction > 0:
                consensus_score *= max(0.3, 1.0 - contradiction * 0.2)

            overall = round(
                confidence_score * 0.4 + freshness_score * 0.2 + consensus_score * 0.4,
                3,
            )

            scores[node.id] = {
                "confidence": round(confidence_score, 3),
                "freshness": round(freshness_score, 3),
                "consensus": round(consensus_score, 3),
                "overall": overall,
            }

        return scores

    def _compute_overall(
        self,
        quality_scores: Dict[str, Dict[str, Any]],
        duplicate_count: int,
        conflict_count: int,
        weak_count: int,
    ) -> int:
        """Compute an overall quality score (0-100)."""
        if not quality_scores:
            return 0

        avg_quality = sum(s["overall"] for s in quality_scores.values()) / len(quality_scores)
        penalties = (duplicate_count * 5) + (conflict_count * 10) + (weak_count * 3)
        overall = max(0, int(avg_quality * 100 - penalties))
        return overall

    @staticmethod
    def _generate_summary(overall: int, quality_scores: Dict[str, Any]) -> str:
        """Generate a human-readable summary of quality."""
        if overall >= 80:
            return f"High quality evidence (score: {overall}/100). " \
                   f"All {len(quality_scores)} items meet quality standards."
        elif overall >= 50:
            return f"Moderate quality evidence (score: {overall}/100). " \
                   f"Some items need attention."
        else:
            return f"Low quality evidence (score: {overall}/100). " \
                   f"Significant quality issues detected."
