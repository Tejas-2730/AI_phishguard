"""
PhishGuard AI – SOC Cyber Knowledge Graph
===========================================
Phase 15: SOC-wide knowledge graph that connects threat actors, campaigns,
incidents, endpoints, identities, cloud resources, and all other SOC entities.

Wraps the existing KnowledgeGraphEngine with SOC-specific entity types,
relationship discovery, entity resolution, and graph query capabilities.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from src.services.enterprise_soc.agent.threat_hunting.knowledge_models import (
    SOCKnowledgeType,
    SOCKnowledgeRelation,
    KnowledgeNode,
    KnowledgeRelationship,
    KnowledgeSubgraph,
    EntityResolutionResult,
    RelationshipDiscoveryResult,
)

logger = logging.getLogger(__name__)


class CyberKnowledgeGraph:
    """
    SOC Cyber Knowledge Graph.

    Manages a unified graph of all SOC entities (threat actors, campaigns,
    incidents, endpoints, identities, cloud/K8s resources, observables, etc.)
    and their relationships.

    Wraps the existing KnowledgeGraphEngine where appropriate and adds
    SOC-specific capabilities: entity resolution, automated relationship
    discovery, subgraph extraction, and visualization.
    """

    def __init__(
        self,
        knowledge_graph_engine: Any = None,
    ) -> None:
        self._knowledge_graph_engine = knowledge_graph_engine

        # Internal storage
        self._nodes: Dict[str, KnowledgeNode] = {}
        self._relationships: List[KnowledgeRelationship] = []

        # Indexes
        self._node_index: Dict[str, Dict[str, str]] = {}  # type -> name_lower -> id
        self._relation_index: Dict[str, List[str]] = {}  # node_id -> [rel_ids]

        # Entity resolution cache
        self._resolution_cache: Dict[str, str] = {}  # node_id -> primary_node_id

        logger.info("CyberKnowledgeGraph initialized")

    # ── Node Management ────────────────────────────────────────────────────

    def add_node(
        self,
        entity_type: SOCKnowledgeType,
        name: str,
        label: str = "",
        description: str = "",
        properties: Optional[Dict[str, Any]] = None,
        tags: Optional[List[str]] = None,
        source: str = "",
        confidence: float = 1.0,
        risk_score: float = 0.0,
        severity: str = "medium",
        owner: str = "",
    ) -> KnowledgeNode:
        """Add or update a knowledge graph node. Merges duplicates by type+name."""
        existing_id = self._find_node(entity_type, name)
        if existing_id:
            node = self._nodes[existing_id]
            node.last_seen = datetime.now(timezone.utc).isoformat()
            node.times_observed += 1
            node.confidence = max(node.confidence, confidence)
            node.risk_score = max(node.risk_score, risk_score)
            if description and not node.description:
                node.description = description
            if properties:
                node.properties.update(properties)
            if tags:
                existing_tags = set(node.tags)
                node.tags = list(existing_tags | set(tags))
            if source and not node.source:
                node.source = source
            if owner and not node.owner:
                node.owner = owner
            return node

        now = datetime.now(timezone.utc).isoformat()
        node = KnowledgeNode(
            entity_type=entity_type,
            name=name,
            label=label or name,
            description=description,
            properties=properties or {},
            tags=tags or [],
            first_seen=now,
            last_seen=now,
            times_observed=1,
            confidence=confidence,
            risk_score=risk_score,
            severity=severity,
            source=source,
            owner=owner,
        )
        self._nodes[node.id] = node
        self._index_node(node)

        # Also add to underlying KnowledgeGraphEngine if available
        if self._knowledge_graph_engine:
            try:
                self._knowledge_graph_engine.add_entity(
                    entity_type=_map_soc_to_legacy_type(entity_type),
                    name=name,
                    label=label,
                    properties=properties or {},
                    source=source,
                    confidence=confidence,
                )
            except Exception:
                pass

        return node

    def add_node_from_hunt(
        self,
        entity_type: SOCKnowledgeType,
        name: str,
        data: Dict[str, Any],
        source: str = "autonomous_hunt",
    ) -> Optional[KnowledgeNode]:
        """Add a node discovered through threat hunting."""
        if not name:
            return None
        return self.add_node(
            entity_type=entity_type,
            name=str(name),
            label=str(data.get("label", name)),
            description=str(data.get("description", "")),
            properties={k: v for k, v in data.items()
                        if k not in ("label", "name", "description", "tags")},
            tags=data.get("tags"),
            source=source,
            confidence=float(data.get("confidence", 0.5)),
            risk_score=float(data.get("risk_score", 0.0)),
            severity=str(data.get("severity", "medium")),
        )

    def get_node(self, node_id: str) -> Optional[KnowledgeNode]:
        return self._nodes.get(node_id)

    def find_node(self, entity_type: SOCKnowledgeType, name: str) -> Optional[KnowledgeNode]:
        node_id = self._find_node(entity_type, name)
        if node_id:
            return self._nodes.get(node_id)
        return None

    def get_nodes_by_type(self, entity_type: SOCKnowledgeType) -> List[KnowledgeNode]:
        type_index = self._node_index.get(entity_type.value, {})
        return [self._nodes[nid] for nid in type_index.values() if nid in self._nodes]

    def get_all_nodes(self) -> List[KnowledgeNode]:
        return list(self._nodes.values())

    def search_nodes(
        self,
        query: str = "",
        entity_type: Optional[SOCKnowledgeType] = None,
        tags: Optional[List[str]] = None,
        min_confidence: float = 0.0,
        limit: int = 100,
    ) -> List[KnowledgeNode]:
        """Search nodes by name, label, description, or properties."""
        results: List[KnowledgeNode] = []
        query_lower = query.lower()

        for node in self._nodes.values():
            if entity_type and node.entity_type != entity_type:
                continue
            if node.confidence < min_confidence:
                continue
            if tags and not any(t in node.tags for t in tags):
                continue
            if query:
                if (query_lower in node.name.lower() or
                        query_lower in node.label.lower() or
                        query_lower in node.description.lower() or
                        any(query_lower in str(v).lower() for v in node.properties.values())):
                    results.append(node)
            else:
                results.append(node)

            if len(results) >= limit:
                break

        return results

    # ── Relationship Management ────────────────────────────────────────────

    def add_relationship(
        self,
        source_id: str,
        target_id: str,
        relation_type: SOCKnowledgeRelation,
        weight: float = 1.0,
        properties: Optional[Dict[str, Any]] = None,
        confidence: float = 1.0,
        is_directed: bool = True,
        automatic: bool = True,
    ) -> Optional[KnowledgeRelationship]:
        """Add a relationship between two nodes."""
        if source_id not in self._nodes or target_id not in self._nodes:
            logger.warning(
                "Cannot add relationship - node %s or %s not found",
                source_id, target_id,
            )
            return None

        existing = self._find_relationship(source_id, target_id, relation_type)
        if existing:
            existing.last_observed = datetime.now(timezone.utc).isoformat()
            existing.times_observed += 1
            existing.weight = max(existing.weight, weight)
            existing.confidence = max(existing.confidence, confidence)
            if properties:
                existing.properties.update(properties)
            return existing

        now = datetime.now(timezone.utc).isoformat()
        relationship = KnowledgeRelationship(
            source_id=source_id,
            target_id=target_id,
            relation_type=relation_type,
            weight=weight,
            first_observed=now,
            last_observed=now,
            times_observed=1,
            properties=properties or {},
            confidence=confidence,
            is_directed=is_directed,
            automatic=automatic,
        )
        self._relationships.append(relationship)
        self._index_relationship(relationship)
        return relationship

    def get_relationships_for_node(self, node_id: str) -> List[KnowledgeRelationship]:
        rel_ids = self._relation_index.get(node_id, [])
        return [r for r in self._relationships if r.id in rel_ids]

    def get_relationships_by_type(
        self, relation_type: SOCKnowledgeRelation,
    ) -> List[KnowledgeRelationship]:
        return [r for r in self._relationships if r.relation_type == relation_type]

    def get_all_relationships(self) -> List[KnowledgeRelationship]:
        return self._relationships.copy()

    # ── Graph Traversal ────────────────────────────────────────────────────

    def get_neighbors(
        self, node_id: str,
        relation_type: Optional[SOCKnowledgeRelation] = None,
    ) -> List[Tuple[KnowledgeNode, KnowledgeRelationship]]:
        """Get neighboring nodes and the relationships connecting them."""
        neighbors: List[Tuple[KnowledgeNode, KnowledgeRelationship]] = []
        for rel in self.get_relationships_for_node(node_id):
            if relation_type and rel.relation_type != relation_type:
                continue
            neighbor_id = rel.target_id if rel.source_id == node_id else rel.source_id
            neighbor = self._nodes.get(neighbor_id)
            if neighbor:
                neighbors.append((neighbor, rel))
        return neighbors

    def extract_subgraph(
        self,
        node_ids: List[str],
        depth: int = 1,
        max_nodes: int = 50,
    ) -> KnowledgeSubgraph:
        """Extract a subgraph centered on specified nodes up to depth."""
        visited: Set[str] = set(node_ids)
        frontier: Set[str] = set(node_ids)

        for _ in range(depth):
            if len(visited) >= max_nodes:
                break
            next_frontier: Set[str] = set()
            for nid in frontier:
                for rel in self.get_relationships_for_node(nid):
                    other_id = rel.target_id if rel.source_id == nid else rel.source_id
                    if other_id not in visited:
                        visited.add(other_id)
                        next_frontier.add(other_id)
                        if len(visited) >= max_nodes:
                            break
                if len(visited) >= max_nodes:
                    break
            frontier = next_frontier

        nodes = [self._nodes[nid] for nid in visited if nid in self._nodes]
        rels = [r for r in self._relationships
                if r.source_id in visited and r.target_id in visited]

        return KnowledgeSubgraph(
            nodes=nodes,
            relationships=rels,
            metadata={"depth": depth, "center_nodes": node_ids},
        )

    def find_path(
        self,
        source_id: str,
        target_id: str,
        max_depth: int = 5,
    ) -> List[KnowledgeRelationship]:
        """BFS to find a path between two nodes."""
        if source_id not in self._nodes or target_id not in self._nodes:
            return []

        from collections import deque
        visited: Set[str] = {source_id}
        queue: deque = deque()
        queue.append((source_id, []))

        while queue:
            current, path = queue.popleft()
            if current == target_id:
                return path

            for rel in self.get_relationships_for_node(current):
                neighbor_id = rel.target_id if rel.source_id == current else rel.source_id
                if neighbor_id not in visited:
                    visited.add(neighbor_id)
                    if len(path) < max_depth:
                        queue.append((neighbor_id, path + [rel]))
        return []

    # ── Entity Resolution (Deduplication) ──────────────────────────────────

    def resolve_entities(
        self,
        entity_type: SOCKnowledgeType,
        name_a: str,
        name_b: str,
        threshold: float = 0.85,
    ) -> Optional[EntityResolutionResult]:
        """Resolve two entities as the same, merging them."""
        id_a = self._find_node(entity_type, name_a)
        id_b = self._find_node(entity_type, name_b)
        if not id_a or not id_b or id_a == id_b:
            return None

        node_a = self._nodes[id_a]
        node_b = self._nodes[id_b]

        primary = node_a if node_b.times_observed <= node_a.times_observed else node_b
        secondary = node_b if primary == node_a else node_a

        # Merge properties
        merged_props = {**secondary.properties, **primary.properties}
        primary.properties = merged_props
        primary.times_observed += secondary.times_observed
        primary.confidence = max(primary.confidence, secondary.confidence)
        primary.risk_score = max(primary.risk_score, secondary.risk_score)
        if secondary.first_seen and (
            not primary.first_seen or secondary.first_seen < primary.first_seen
        ):
            primary.first_seen = secondary.first_seen
        primary.tags = list(set(primary.tags + secondary.tags))

        # Re-point relationships
        for rel in self._relationships:
            if rel.source_id == secondary.id:
                rel.source_id = primary.id
            if rel.target_id == secondary.id:
                rel.target_id = primary.id

        # Remove secondary
        self._nodes.pop(secondary.id, None)
        self._resolution_cache[secondary.id] = primary.id

        # Update index
        type_key = entity_type.value
        name_lower = secondary.name.lower()
        if (type_key in self._node_index and
                name_lower in self._node_index[type_key]):
            del self._node_index[type_key][name_lower]

        return EntityResolutionResult(
            primary_id=primary.id,
            merged_ids=[secondary.id],
            entity_type=entity_type,
            name=primary.name,
            confidence=primary.confidence,
            merge_reason=f"Merged '{name_b}' into '{name_a}' ({entity_type.value})",
            properties_merged=merged_props,
            preserved_tags=primary.tags,
        )

    def find_duplicates(
        self,
        entity_type: SOCKnowledgeType,
        threshold: float = 0.9,
    ) -> List[Tuple[KnowledgeNode, KnowledgeNode, float]]:
        """Find potential duplicate nodes by name similarity."""
        nodes = self.get_nodes_by_type(entity_type)
        from difflib import SequenceMatcher
        duplicates: List[Tuple[KnowledgeNode, KnowledgeNode, float]] = []

        for i in range(len(nodes)):
            for j in range(i + 1, len(nodes)):
                similarity = SequenceMatcher(
                    None, nodes[i].name.lower(), nodes[j].name.lower(),
                ).ratio()
                if similarity >= threshold:
                    duplicates.append((nodes[i], nodes[j], similarity))

        duplicates.sort(key=lambda x: x[2], reverse=True)
        return duplicates

    # ── Visualization ──────────────────────────────────────────────────────

    def to_visualization(self, max_nodes: int = 200) -> Dict[str, Any]:
        """Return a frontend-friendly graph structure."""
        nodes_sorted = sorted(
            self._nodes.values(),
            key=lambda n: n.times_observed,
            reverse=True,
        )[:max_nodes]
        node_ids = {n.id for n in nodes_sorted}

        return {
            "nodes": [
                {
                    "id": n.id,
                    "label": n.label[:60],
                    "type": n.entity_type.value,
                    "confidence": n.confidence,
                    "risk_score": n.risk_score,
                    "severity": n.severity,
                    "times_observed": n.times_observed,
                }
                for n in nodes_sorted
            ],
            "edges": [
                {
                    "source": r.source_id,
                    "target": r.target_id,
                    "type": r.relation_type.value,
                    "weight": r.weight,
                    "label": r.relation_type.value.replace("_", " "),
                }
                for r in self._relationships
                if r.source_id in node_ids and r.target_id in node_ids
            ],
            "metadata": {
                "total_nodes": len(self._nodes),
                "total_relationships": len(self._relationships),
                "displayed_nodes": len(nodes_sorted),
                "displayed_relationships": sum(
                    1 for r in self._relationships
                    if r.source_id in node_ids and r.target_id in node_ids
                ),
                "node_types": list(set(n.entity_type.value for n in self._nodes.values())),
                "relation_types": list(set(r.relation_type.value for r in self._relationships)),
            },
        }

    def to_subgraph_dict(self) -> Dict[str, Any]:
        return self.extract_subgraph(list(self._nodes.keys())).to_dict()

    # ── Statistics ─────────────────────────────────────────────────────────

    def get_stats(self) -> Dict[str, Any]:
        return {
            "total_nodes": len(self._nodes),
            "total_relationships": len(self._relationships),
            "node_types": {
                etype.value: len(self.get_nodes_by_type(etype))
                for etype in SOCKnowledgeType
            },
            "relation_types": {
                rtype.value: len(self.get_relationships_by_type(rtype))
                for rtype in SOCKnowledgeRelation
            },
            "resolved_entities": len(self._resolution_cache),
            "top_observed": [
                n.to_dict() for n in sorted(
                    self._nodes.values(),
                    key=lambda n: n.times_observed,
                    reverse=True,
                )[:10]
            ],
            "high_risk_nodes": sum(
                1 for n in self._nodes.values() if n.risk_score >= 7.0
            ),
        }

    def clear(self) -> None:
        self._nodes.clear()
        self._relationships.clear()
        self._node_index.clear()
        self._relation_index.clear()
        self._resolution_cache.clear()

    # ── Internal ───────────────────────────────────────────────────────────

    def _find_node(self, entity_type: SOCKnowledgeType, name: str) -> Optional[str]:
        type_index = self._node_index.get(entity_type.value, {})
        return type_index.get(name.lower().strip())

    def _find_relationship(
        self,
        source_id: str,
        target_id: str,
        relation_type: SOCKnowledgeRelation,
    ) -> Optional[KnowledgeRelationship]:
        for r in self._relationships:
            if (r.source_id == source_id and r.target_id == target_id and
                    r.relation_type == relation_type):
                return r
            if not r.is_directed:
                if (r.source_id == target_id and r.target_id == source_id and
                        r.relation_type == relation_type):
                    return r
        return None

    def _index_node(self, node: KnowledgeNode) -> None:
        type_key = node.entity_type.value
        if type_key not in self._node_index:
            self._node_index[type_key] = {}
        self._node_index[type_key][node.name.lower().strip()] = node.id

    def _index_relationship(self, rel: KnowledgeRelationship) -> None:
        for nid in (rel.source_id, rel.target_id):
            if nid not in self._relation_index:
                self._relation_index[nid] = []
            if rel.id not in self._relation_index[nid]:
                self._relation_index[nid].append(rel.id)


def _map_soc_to_legacy_type(soc_type: SOCKnowledgeType) -> Any:
    """Map SOC knowledge types to legacy KnowledgeGraphEngine EntityType values."""
    from src.services.historical_intelligence.knowledge_graph import EntityType
    mapping = {
        SOCKnowledgeType.DOMAIN: EntityType.DOMAIN,
        SOCKnowledgeType.URL: EntityType.URL,
        SOCKnowledgeType.IPV4: EntityType.IP_ADDRESS,
        SOCKnowledgeType.IPV6: EntityType.IP_ADDRESS,
        SOCKnowledgeType.ASN: EntityType.ASN,
        SOCKnowledgeType.CERTIFICATE: EntityType.CERTIFICATE,
        SOCKnowledgeType.REGISTRAR: EntityType.REGISTRAR,
        SOCKnowledgeType.HOSTING_PROVIDER: EntityType.HOSTING_PROVIDER,
        SOCKnowledgeType.ORGANIZATION: EntityType.ORGANIZATION,
        SOCKnowledgeType.COUNTRY: EntityType.COUNTRY,
        SOCKnowledgeType.CAMPAIGN: EntityType.CAMPAIGN,
    }
    return mapping.get(soc_type, EntityType.DOMAIN)
