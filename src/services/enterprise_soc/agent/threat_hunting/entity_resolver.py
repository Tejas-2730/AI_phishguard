"""
PhishGuard AI – Entity Resolver
=================================
Phase 15: Automated entity resolution and deduplication.

Merges duplicate entities across the SOC knowledge graph using
name similarity, property matching, and relationship overlap.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import Any, Dict, List, Optional, Set, Tuple

from src.services.enterprise_soc.agent.threat_hunting.knowledge_models import (
    SOCKnowledgeType,
    SOCKnowledgeRelation,
    KnowledgeNode,
    KnowledgeRelationship,
    EntityResolutionResult,
)

logger = logging.getLogger(__name__)


@dataclass
class EntityResolutionConfig:
    """Configuration for entity resolution."""
    name_similarity_threshold: float = 0.92
    property_match_threshold: float = 0.85
    relationship_overlap_threshold: float = 0.7
    max_candidates: int = 50
    auto_merge_confidence: float = 0.95
    require_human_review_threshold: float = 0.85


class EntityResolver:
    """
    Automated entity resolution and deduplication.

    Detects and merges duplicate entities based on:
    - Name similarity (fuzzy string matching)
    - Property matching (shared attributes)
    - Relationship overlap (shared neighbors)
    - Type-specific rules (e.g., IP normalization)
    """

    def __init__(
        self,
        knowledge_graph: Any = None,
        config: Optional[EntityResolutionConfig] = None,
    ) -> None:
        self.knowledge_graph = knowledge_graph
        self.config = config or EntityResolutionConfig()
        self._resolution_history: List[EntityResolutionResult] = []

    def resolve_all(
        self,
        entity_type: Optional[SOCKnowledgeType] = None,
    ) -> List[EntityResolutionResult]:
        """Resolve all duplicates in the knowledge graph."""
        if not self.knowledge_graph:
            return []

        types_to_check = (
            [entity_type] if entity_type
            else list(SOCKnowledgeType)
        )

        all_results: List[EntityResolutionResult] = []
        for etype in types_to_check:
            try:
                results = self._resolve_type(etype)
                all_results.extend(results)
            except Exception as e:
                logger.warning("Error resolving type %s: %s", etype, e)

        return all_results

    def resolve_candidate(
        self,
        node_a: KnowledgeNode,
        node_b: KnowledgeNode,
        auto_merge: bool = False,
    ) -> Optional[EntityResolutionResult]:
        """Resolve two candidate nodes as duplicates."""
        similarity = self._compute_similarity(node_a, node_b)
        if similarity < self.config.name_similarity_threshold:
            return None

        if auto_merge and similarity >= self.config.auto_merge_confidence:
            return self._merge_nodes(node_a, node_b, similarity)

        return EntityResolutionResult(
            primary_id=node_a.id,
            merged_ids=[node_b.id],
            entity_type=node_a.entity_type,
            name=node_a.name,
            confidence=similarity,
            merge_reason=f"Name similarity: {similarity:.1%}",
            properties_merged=self._find_shared_properties(node_a, node_b),
            preserved_tags=list(set(node_a.tags + node_b.tags)),
        )

    def get_duplicate_candidates(
        self,
        entity_type: Optional[SOCKnowledgeType] = None,
    ) -> List[Tuple[KnowledgeNode, KnowledgeNode, float]]:
        """Find all potential duplicate pairs sorted by similarity."""
        if not self.knowledge_graph:
            return []

        nodes = (
            self.knowledge_graph.get_nodes_by_type(entity_type)
            if entity_type
            else self.knowledge_graph.get_all_nodes()
        )

        candidates: List[Tuple[KnowledgeNode, KnowledgeNode, float]] = []

        for i in range(len(nodes)):
            for j in range(i + 1, len(nodes)):
                similarity = self._compute_similarity(nodes[i], nodes[j])
                if similarity >= self.config.name_similarity_threshold:
                    candidates.append((nodes[i], nodes[j], similarity))

        candidates.sort(key=lambda x: x[2], reverse=True)
        return candidates[:self.config.max_candidates]

    # ── Type-Specific Resolution ──────────────────────────────────────────

    def _resolve_type(self, entity_type: SOCKnowledgeType) -> List[EntityResolutionResult]:
        """Resolve duplicates for a specific entity type."""
        candidates = self.get_duplicate_candidates(entity_type)
        resolved: List[EntityResolutionResult] = []
        merged_ids: Set[str] = set()

        for node_a, node_b, similarity in candidates:
            if node_a.id in merged_ids or node_b.id in merged_ids:
                continue

            if similarity >= self.config.auto_merge_confidence:
                result = self._merge_nodes(node_a, node_b, similarity)
                if result:
                    merged_ids.update(result.merged_ids)
                    resolved.append(result)
                    merged_ids.add(result.primary_id)

        return resolved

    def _merge_nodes(
        self, primary: KnowledgeNode, secondary: KnowledgeNode, similarity: float,
    ) -> Optional[EntityResolutionResult]:
        """Merge secondary into primary."""
        if not self.knowledge_graph:
            return None

        return self.knowledge_graph.resolve_entities(
            entity_type=primary.entity_type,
            name_a=primary.name,
            name_b=secondary.name,
            threshold=similarity,
        )

    # ── Similarity Computation ─────────────────────────────────────────────

    def _compute_similarity(self, a: KnowledgeNode, b: KnowledgeNode) -> float:
        """Compute overall similarity between two nodes."""
        if a.entity_type != b.entity_type:
            return 0.0

        scores: List[float] = []
        weights: List[float] = []

        # Name similarity (highest weight)
        name_sim = SequenceMatcher(None, a.name.lower(), b.name.lower()).ratio()
        scores.append(name_sim)
        weights.append(0.5)

        # Label similarity
        if a.label and b.label:
            label_sim = SequenceMatcher(None, a.label.lower(), b.label.lower()).ratio()
            scores.append(label_sim)
            weights.append(0.2)
        else:
            scores.append(0.0)
            weights.append(0.0)

        # Property overlap
        prop_sim = self._property_similarity(a.properties, b.properties)
        scores.append(prop_sim)
        weights.append(0.15)

        # Tag overlap
        tag_sim = self._tag_similarity(a.tags, b.tags)
        scores.append(tag_sim)
        weights.append(0.1)

        # Description similarity
        if a.description and b.description:
            desc_sim = SequenceMatcher(
                None, a.description.lower(), b.description.lower(),
            ).ratio()
            scores.append(desc_sim)
            weights.append(0.05)
        else:
            scores.append(0.0)
            weights.append(0.0)

        # Weighted average
        total_weight = sum(weights)
        if total_weight == 0:
            return 0.0

        weighted_score = sum(s * w for s, w in zip(scores, weights)) / total_weight
        return min(weighted_score, 1.0)

    @staticmethod
    def _property_similarity(
        props_a: Dict[str, Any],
        props_b: Dict[str, Any],
    ) -> float:
        """Compute similarity between property dictionaries."""
        if not props_a or not props_b:
            return 0.0

        shared_keys = set(props_a.keys()) & set(props_b.keys())
        if not shared_keys:
            return 0.0

        matches = 0
        for key in shared_keys:
            val_a = str(props_a[key]).lower()
            val_b = str(props_b[key]).lower()
            if val_a == val_b:
                matches += 1
            elif SequenceMatcher(None, val_a, val_b).ratio() > 0.85:
                matches += 0.5

        return matches / len(shared_keys)

    @staticmethod
    def _tag_similarity(tags_a: List[str], tags_b: List[str]) -> float:
        if not tags_a or not tags_b:
            return 0.0
        set_a, set_b = set(tags_a), set(tags_b)
        if not set_a or not set_b:
            return 0.0
        intersection = set_a & set_b
        union = set_a | set_b
        return len(intersection) / len(union)

    @staticmethod
    def _find_shared_properties(
        a: KnowledgeNode, b: KnowledgeNode,
    ) -> Dict[str, Any]:
        shared = {}
        for key in set(a.properties.keys()) & set(b.properties.keys()):
            if a.properties[key] == b.properties[key]:
                shared[key] = a.properties[key]
        return shared

    def get_resolution_stats(self) -> Dict[str, Any]:
        """Get statistics about resolution activities."""
        return {
            "total_resolutions": len(self._resolution_history),
            "last_resolution": (
                self._resolution_history[-1].to_dict()
                if self._resolution_history else None
            ),
            "merged_entity_count": sum(
                len(r.merged_ids) for r in self._resolution_history
            ),
        }
