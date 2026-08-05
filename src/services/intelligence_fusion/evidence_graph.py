"""
PhishGuard AI – Evidence Graph
================================
Core data structures for the Intelligence Fusion Engine.

Converts every collector output into nodes and relationships
within a unified evidence graph.

Nodes represent individual evidence items.
Edges represent relationships between evidence items.
"""

from __future__ import annotations

import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class EvidenceType(str, Enum):
    """Types of evidence collected by the platform."""
    WHOIS = "whois"
    SSL = "ssl"
    DNS = "dns"
    HTTP = "http"
    THREAT_INTEL = "threat_intel"
    POPULARITY = "popularity"
    BUSINESS = "business"
    REVIEWS = "reviews"
    HOSTING = "hosting"
    TECHNOLOGY = "technology"
    PRIVACY = "privacy"
    SHOPPING = "shopping"
    CONTACT = "contact"
    BRAND = "brand"
    SECURITY = "security"
    CONTENT = "content"
    COMMUNITY = "community"
    AI_PREDICTION = "ai_prediction"
    UNKNOWN = "unknown"


class RelationshipType(str, Enum):
    """Types of relationships between evidence nodes."""
    SUPPORTS = "supports"               # Evidence A supports conclusion of Evidence B
    CONTRADICTS = "contradicts"         # Evidence A contradicts Evidence B
    DUPLICATES = "duplicates"           # Evidence A duplicates Evidence B
    DEPENDS_ON = "depends_on"           # Evidence A depends on Evidence B
    DERIVED_FROM = "derived_from"       # Evidence A is derived from Evidence B
    CONFIRMS = "confirms"               # Evidence A confirms Evidence B
    WEAKENS = "weakens"                 # Evidence A weakens Evidence B
    CORROBORATES = "corroborates"       # Evidence A corroborates Evidence B (different source, same finding)
    EXTENDS = "extends"                 # Evidence A extends Evidence B with additional detail
    REPLACES = "replaces"               # Evidence A replaces outdated Evidence B


@dataclass
class EvidenceNode:
    """
    A single evidence item represented as a graph node.

    Every piece of evidence from every collector becomes a node
    with standardized fields.

    Examples:
        Node for "WHOIS registrar is MarkMonitor"
        Node for "SSL certificate is valid"
        Node for "VT flagged as malicious by 3 engines"
    """
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    collector: str = ""              # e.g., "whois_v2", "ssl_v2", "threat_intel"
    evidence_type: EvidenceType = EvidenceType.UNKNOWN
    value: Any = None                # The actual evidence value
    confidence: float = 0.0          # 0.0 - 1.0
    quality: float = 0.0             # 0.0 - 1.0 (from quality engine)
    severity: str = "neutral"        # positive, negative, neutral, unavailable
    timestamp: str = ""              # ISO 8601
    freshness_hours: float = 0.0     # Age in hours
    source: str = ""                 # Specific sub-source (e.g., "virustotal", "google_safe_browsing")
    category: str = ""               # Trust category (technical, business, shopping, etc.)
    description: str = ""            # Human-readable description
    metadata: Dict[str, Any] = field(default_factory=dict)
    relationships: Dict[str, List[str]] = field(default_factory=lambda: {
        "supports": [],
        "contradicts": [],
        "duplicates": [],
        "depends_on": [],
        "derived_from": [],
        "confirms": [],
        "weakens": [],
        "corroborates": [],
        "extends": [],
        "replaces": [],
    })

    def add_relationship(self, rel_type: RelationshipType, target_id: str) -> None:
        """Add a relationship to another node."""
        key = rel_type.value
        if target_id not in self.relationships[key]:
            self.relationships[key].append(target_id)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to a dict for API output."""
        return {
            "id": self.id,
            "collector": self.collector,
            "evidence_type": self.evidence_type.value,
            "value": str(self.value) if not isinstance(self.value, (dict, list, type(None))) else self.value,
            "confidence": round(self.confidence, 3),
            "quality": round(self.quality, 3),
            "severity": self.severity,
            "timestamp": self.timestamp,
            "freshness_hours": round(self.freshness_hours, 1),
            "source": self.source,
            "category": self.category,
            "description": self.description,
            "metadata": self.metadata,
            "relationships": {k: v for k, v in self.relationships.items() if v},
        }


@dataclass
class EvidenceEdge:
    """
    A directed relationship between two evidence nodes.

    Used for graph visualization and traversal.
    """
    source_id: str
    target_id: str
    relationship: RelationshipType
    weight: float = 1.0              # Strength of the relationship (0.0 - 1.0)
    explanation: str = ""            # Why this relationship exists

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source_id,
            "target": self.target_id,
            "relationship": self.relationship.value,
            "weight": round(self.weight, 3),
            "explanation": self.explanation,
        }


class EvidenceGraph:
    """
    Complete evidence graph for a single URL analysis.

    Manages all nodes (evidence items) and edges (relationships).

    Supports:
      - Adding nodes and edges
      - Querying by collector, type, severity
      - Finding paths between nodes
      - Exporting to graph-ready JSON for frontend visualization
      - Detecting clusters of related evidence
    """

    def __init__(self, url: str = "", domain: str = "") -> None:
        self.url = url
        self.domain = domain
        self.nodes: Dict[str, EvidenceNode] = {}
        self.edges: List[EvidenceEdge] = []
        self.created_at: str = datetime.now(timezone.utc).isoformat()

    # ── Node Management ─────────────────────────────────────────────

    def add_node(self, node: EvidenceNode) -> str:
        """Add a node to the graph. Returns the node ID."""
        self.nodes[node.id] = node
        return node.id

    def get_node(self, node_id: str) -> Optional[EvidenceNode]:
        """Get a node by ID."""
        return self.nodes.get(node_id)

    def remove_node(self, node_id: str) -> bool:
        """Remove a node and all its edges. Returns True if removed."""
        if node_id not in self.nodes:
            return False
        del self.nodes[node_id]
        self.edges = [e for e in self.edges
                      if e.source_id != node_id and e.target_id != node_id]
        return True

    def get_nodes_by_type(self, evidence_type: EvidenceType) -> List[EvidenceNode]:
        """Get all nodes of a given evidence type."""
        return [n for n in self.nodes.values() if n.evidence_type == evidence_type]

    def get_nodes_by_collector(self, collector: str) -> List[EvidenceNode]:
        """Get all nodes from a given collector."""
        return [n for n in self.nodes.values() if n.collector == collector]

    def get_nodes_by_severity(self, severity: str) -> List[EvidenceNode]:
        """Get all nodes by severity (positive, negative, neutral, unavailable)."""
        return [n for n in self.nodes.values() if n.severity == severity]

    def get_positive_nodes(self) -> List[EvidenceNode]:
        """Get all positive evidence nodes."""
        return self.get_nodes_by_severity("positive")

    def get_negative_nodes(self) -> List[EvidenceNode]:
        """Get all negative evidence nodes."""
        return self.get_nodes_by_severity("negative")

    # ── Edge Management ─────────────────────────────────────────────

    def add_edge(
        self,
        source_id: str,
        target_id: str,
        relationship: RelationshipType,
        weight: float = 1.0,
        explanation: str = "",
    ) -> None:
        """Add a directed edge between two nodes."""
        if source_id not in self.nodes or target_id not in self.nodes:
            return  # Silently skip invalid edges
        self.edges.append(EvidenceEdge(
            source_id=source_id,
            target_id=target_id,
            relationship=relationship,
            weight=weight,
            explanation=explanation,
        ))
        # Also add relationship to the source node
        self.nodes[source_id].add_relationship(relationship, target_id)

    def get_edges(self, relationship: Optional[RelationshipType] = None) -> List[EvidenceEdge]:
        """Get all edges, optionally filtered by relationship type."""
        if relationship:
            return [e for e in self.edges if e.relationship == relationship]
        return self.edges

    def get_edges_for_node(self, node_id: str) -> List[EvidenceEdge]:
        """Get all edges connected to a node (incoming or outgoing)."""
        return [e for e in self.edges
                if e.source_id == node_id or e.target_id == node_id]

    # ── Graph Traversal ─────────────────────────────────────────────

    def find_path(self, source_id: str, target_id: str) -> List[EvidenceEdge]:
        """Find a path between two nodes using BFS."""
        if source_id not in self.nodes or target_id not in self.nodes:
            return []

        visited = {source_id}
        queue = deque()
        queue.append((source_id, []))

        while queue:
            current, path = queue.popleft()
            if current == target_id:
                return path

            for edge in self.edges:
                if edge.source_id == current and edge.target_id not in visited:
                    visited.add(edge.target_id)
                    queue.append((edge.target_id, path + [edge]))
                if edge.target_id == current and edge.source_id not in visited:
                    visited.add(edge.source_id)
                    queue.append((edge.source_id, path + [edge]))

        return []

    def get_connected_component(self, node_id: str) -> List[EvidenceNode]:
        """Get all nodes in the same connected component."""
        if node_id not in self.nodes:
            return []

        visited = set()
        queue = deque([node_id])

        while queue:
            current = queue.popleft()
            if current in visited:
                continue
            visited.add(current)
            for edge in self.edges:
                if edge.source_id == current and edge.target_id not in visited:
                    queue.append(edge.target_id)
                if edge.target_id == current and edge.source_id not in visited:
                    queue.append(edge.source_id)

        return [self.nodes[n] for n in visited if n in self.nodes]

    def get_contradiction_subgraph(self) -> List[EvidenceEdge]:
        """Get all contradiction edges and their connected nodes."""
        return self.get_edges(RelationshipType.CONTRADICTS)

    def get_support_subgraph(self) -> List[EvidenceEdge]:
        """Get all support/confirm edges and their connected nodes."""
        support_edges = self.get_edges(RelationshipType.SUPPORTS)
        support_edges.extend(self.get_edges(RelationshipType.CONFIRMS))
        support_edges.extend(self.get_edges(RelationshipType.CORROBORATES))
        return support_edges

    # ── Metrics ─────────────────────────────────────────────────────

    def node_count(self) -> int:
        return len(self.nodes)

    def edge_count(self) -> int:
        return len(self.edges)

    def positive_count(self) -> int:
        return len(self.get_positive_nodes())

    def negative_count(self) -> int:
        return len(self.get_negative_nodes())

    def contradiction_count(self) -> int:
        return len(self.get_edges(RelationshipType.CONTRADICTS))

    def get_collectors_used(self) -> List[str]:
        """Get list of unique collectors that contributed evidence."""
        return list(set(n.collector for n in self.nodes.values() if n.collector))

    def get_evidence_by_category(self) -> Dict[str, List[EvidenceNode]]:
        """Group nodes by trust category."""
        categories: Dict[str, List[EvidenceNode]] = {}
        for node in self.nodes.values():
            cat = node.category or "uncategorized"
            if cat not in categories:
                categories[cat] = []
            categories[cat].append(node)
        return categories

    # ── Serialization ───────────────────────────────────────────────

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the entire graph to a frontend-ready dict."""
        return {
            "url": self.url,
            "domain": self.domain,
            "created_at": self.created_at,
            "metadata": {
                "node_count": self.node_count(),
                "edge_count": self.edge_count(),
                "positive_count": self.positive_count(),
                "negative_count": self.negative_count(),
                "contradiction_count": self.contradiction_count(),
                "collectors_used": self.get_collectors_used(),
            },
            "nodes": [n.to_dict() for n in self.nodes.values()],
            "edges": [e.to_dict() for e in self.edges],
            "clusters": self._build_clusters(),
        }

    def _build_clusters(self) -> List[Dict[str, Any]]:
        """Build clusters of related evidence for visualization."""
        clusters = []
        for category, nodes in self.get_evidence_by_category().items():
            clusters.append({
                "id": category,
                "label": category.replace("_", " ").title(),
                "node_ids": [n.id for n in nodes],
                "node_count": len(nodes),
                "avg_confidence": round(
                    sum(n.confidence for n in nodes) / max(len(nodes), 1), 3
                ),
            })
        return clusters

    def to_visualization(self) -> Dict[str, Any]:
        """Produce a visualization-ready structure for the frontend."""
        return {
            "nodes": [
                {
                    "id": n.id,
                    "label": n.description[:60],
                    "type": n.evidence_type.value,
                    "severity": n.severity,
                    "confidence": n.confidence,
                    "quality": n.quality,
                    "cluster": n.category,
                    "collector": n.collector,
                }
                for n in self.nodes.values()
            ],
            "edges": [
                {
                    "source": e.source_id,
                    "target": e.target_id,
                    "type": e.relationship.value,
                    "weight": e.weight,
                    "label": e.relationship.value,
                }
                for e in self.edges
            ],
            "clusters": self._build_clusters(),
        }
