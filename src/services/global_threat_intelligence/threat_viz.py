"""
PhishGuard AI – Threat Visualization
======================================
Part 12: Frontend-ready visualization structures.

Supports:
  - Threat Graph
  - Campaign Graph
  - Infrastructure Graph
  - Attack Timeline
  - Relationship Explorer
  - Trust Evolution
  - Cluster Explorer
  - Threat Actor Network
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from src.services.global_threat_intelligence.global_intelligence_graph import (
    GlobalIntelligenceGraph,
    GlobalEntityType,
)
from src.services.global_threat_intelligence.threat_actor_model import ThreatActor
from src.services.global_threat_intelligence.threat_clustering import ThreatCluster

logger = logging.getLogger(__name__)


@dataclass
class ThreatGraphViz:
    """Frontend-ready threat graph visualization."""
    nodes: List[Dict[str, Any]] = field(default_factory=list)
    edges: List[Dict[str, Any]] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {"nodes": self.nodes, "edges": self.edges, "metadata": self.metadata}


@dataclass
class ThreatActorNetworkViz:
    """Frontend-ready threat actor network visualization."""
    nodes: List[Dict[str, Any]] = field(default_factory=list)
    edges: List[Dict[str, Any]] = field(default_factory=list)
    actors: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {"nodes": self.nodes, "edges": self.edges, "actors": self.actors}


@dataclass
class ClusterExplorerViz:
    """Frontend-ready cluster explorer visualization."""
    clusters: List[Dict[str, Any]] = field(default_factory=list)
    nodes: List[Dict[str, Any]] = field(default_factory=list)
    edges: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {"clusters": self.clusters, "nodes": self.nodes, "edges": self.edges}


class ThreatVisualizationEngine:
    """
    Generates frontend-ready visualization structures for all
    Phase 9 threat intelligence views.
    """

    # Color palette for entity types
    COLORS = {
        "domain": "#4CAF50",
        "ipv4": "#2196F3",
        "ipv6": "#1976D2",
        "asn": "#9C27B0",
        "registrar": "#FF9800",
        "hosting_provider": "#00BCD4",
        "cloud_provider": "#0097A7",
        "certificate": "#E91E63",
        "email": "#FF5722",
        "threat_actor": "#F44336",
        "campaign": "#D32F2F",
        "malware_family": "#C62828",
        "victim": "#FFEB3B",
        "organization": "#3F51B5",
        "country": "#8BC34A",
        "technology": "#607D8B",
        "blacklist": "#B71C1C",
        "default": "#757575",
    }

    def threat_graph_to_viz(
        self, graph: GlobalIntelligenceGraph,
        center_entity_id: Optional[str] = None,
        depth: int = 2,
    ) -> ThreatGraphViz:
        """Generate frontend-ready threat graph."""
        if center_entity_id:
            subgraph = graph.get_subgraph(center_entity_id, depth)
            return ThreatGraphViz(
                nodes=subgraph["nodes"], edges=subgraph["edges"],
                metadata={"node_count": subgraph["node_count"], "edge_count": subgraph["edge_count"]},
            )

        nodes = []
        edges = []
        for entity in graph.get_all_entities():
            nodes.append({
                "id": entity.id,
                "label": entity.label[:40],
                "type": entity.entity_type.value,
                "color": self.COLORS.get(entity.entity_type.value, self.COLORS["default"]),
                "confidence": entity.confidence,
                "risk_score": entity.risk_score,
                "size": min(30, max(8, entity.times_observed * 2)),
            })

        for rel in graph.get_all_relations():
            edges.append({
                "source": rel.source_id,
                "target": rel.target_id,
                "type": rel.relation_type.value,
                "weight": rel.weight,
                "confidence": rel.confidence,
                "label": rel.relation_type.value.replace("_", " ").title()[:20],
            })

        return ThreatGraphViz(
            nodes=nodes, edges=edges,
            metadata={
                "node_count": len(nodes),
                "edge_count": len(edges),
                "entity_type_counts": graph.get_type_counts(),
            },
        )

    def actor_network_to_viz(
        self, actors: List[ThreatActor], graph: GlobalIntelligenceGraph,
    ) -> ThreatActorNetworkViz:
        """Generate frontend-ready threat actor network."""
        nodes = []
        edges = []
        actor_data = []

        visited_entities = set()

        for actor in actors:
            actor_id = f"actor_{actor.id}"
            nodes.append({
                "id": actor_id,
                "label": actor.name[:40],
                "type": "threat_actor",
                "color": self.COLORS["threat_actor"],
                "risk": actor.risk_rating,
                "confidence": actor.confidence,
                "size": min(50, max(20, len(actor.observed_domains))),
            })
            actor_data.append(actor.to_dict())

            # Add domain nodes and edges
            for domain in actor.observed_domains[:10]:
                domain_entity = graph.find_entity(GlobalEntityType.DOMAIN, domain)
                if domain_entity and domain_entity.id not in visited_entities:
                    visited_entities.add(domain_entity.id)
                    nodes.append({
                        "id": domain_entity.id,
                        "label": domain[:30],
                        "type": "domain",
                        "color": self.COLORS["domain"],
                        "size": 12,
                    })
                    edges.append({
                        "source": actor_id,
                        "target": domain_entity.id,
                        "type": "controlled_by",
                        "label": "controls",
                    })

            # Add campaign nodes
            for campaign in actor.known_campaigns[:5]:
                campaign_node_id = f"campaign_{campaign}"
                nodes.append({
                    "id": campaign_node_id,
                    "label": campaign[:30],
                    "type": "campaign",
                    "color": self.COLORS["campaign"],
                    "size": 15,
                })
                edges.append({
                    "source": actor_id,
                    "target": campaign_node_id,
                    "type": "conducts",
                    "label": "conducts",
                })

        return ThreatActorNetworkViz(
            nodes=nodes, edges=edges, actors=actor_data,
        )

    def cluster_explorer_to_viz(
        self, clusters: List[ThreatCluster],
    ) -> ClusterExplorerViz:
        """Generate frontend-ready cluster explorer."""
        cluster_nodes = []
        member_nodes = []
        edges = []

        for cluster in clusters:
            cluster_id = f"cluster_{cluster.id}"
            cluster_nodes.append({
                "id": cluster_id,
                "label": f"{cluster.cluster_type.replace('_', ' ').title()} ({cluster.size})",
                "type": "cluster",
                "color": "#F44336" if cluster.risk_score > 70 else "#FF9800",
                "size": min(40, max(15, cluster.size * 3)),
                "risk_score": cluster.risk_score,
                "confidence": cluster.confidence,
            })

            for member in cluster.members[:15]:
                member_nodes.append({
                    "id": member.entity_id,
                    "label": member.name[:30],
                    "type": member.entity_type,
                    "color": self.COLORS.get(member.entity_type, self.COLORS["default"]),
                    "size": 10,
                })
                edges.append({
                    "source": cluster_id,
                    "target": member.entity_id,
                    "type": "member_of",
                    "label": "member",
                })

        return ClusterExplorerViz(
            clusters=cluster_nodes,
            nodes=member_nodes,
            edges=edges,
        )

    @staticmethod
    def entity_type_colors() -> Dict[str, str]:
        return dict(ThreatVisualizationEngine.COLORS)
