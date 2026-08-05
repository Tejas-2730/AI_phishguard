"""
PhishGuard AI – Visualization Support
=======================================
Part 11: Frontend-ready graph structures for visualization.

Supports:
  - Timeline View
  - Knowledge Graph
  - Infrastructure Graph
  - Campaign Graph
  - Relationship Evolution
  - Trust History Chart
  - Risk History Chart
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

from src.services.historical_intelligence.historical_db import ScanRecord
from src.services.historical_intelligence.knowledge_graph import (
    KnowledgeGraphEngine,
    KnowledgeEntity,
    KnowledgeRelation,
)
from src.services.historical_intelligence.campaign_detection import CampaignCluster

logger = logging.getLogger(__name__)


@dataclass
class KnowledgeGraphViz:
    """Frontend-ready knowledge graph visualization."""
    nodes: List[Dict[str, Any]] = field(default_factory=list)
    edges: List[Dict[str, Any]] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "nodes": self.nodes,
            "edges": self.edges,
            "metadata": self.metadata,
        }


@dataclass
class TimelineViz:
    """Frontend-ready timeline chart data."""
    events: List[Dict[str, Any]] = field(default_factory=list)
    date_range: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {"events": self.events, "date_range": self.date_range}


@dataclass
class CampaignGraphViz:
    """Frontend-ready campaign graph visualization."""
    nodes: List[Dict[str, Any]] = field(default_factory=list)
    edges: List[Dict[str, Any]] = field(default_factory=list)
    campaigns: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "nodes": self.nodes,
            "edges": self.edges,
            "campaigns": self.campaigns,
        }


@dataclass
class InfrastructureGraphViz:
    """Frontend-ready infrastructure graph visualization."""
    nodes: List[Dict[str, Any]] = field(default_factory=list)
    edges: List[Dict[str, Any]] = field(default_factory=list)
    clusters: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "nodes": self.nodes,
            "edges": self.edges,
            "clusters": self.clusters,
        }


@dataclass
class TrustChartViz:
    """Frontend-ready trust/risk chart data."""
    labels: List[str] = field(default_factory=list)
    trust_scores: List[float] = field(default_factory=list)
    risk_scores: List[float] = field(default_factory=list)
    confidence_scores: List[float] = field(default_factory=list)
    verdicts: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "labels": self.labels,
            "datasets": {
                "trust_scores": [round(s, 1) for s in self.trust_scores],
                "risk_scores": [round(s, 1) for s in self.risk_scores],
                "confidence_scores": [round(s, 3) for s in self.confidence_scores],
            },
            "verdicts": self.verdicts,
        }


class VisualizationSupportEngine:
    """
    Generates frontend-ready graph structures for all
    visualization types.
    """

    @staticmethod
    def knowledge_graph_to_viz(
        graph: KnowledgeGraphEngine,
    ) -> KnowledgeGraphViz:
        """Convert a KnowledgeGraphEngine to frontend-ready format."""
        nodes = [
            {
                "id": e.id,
                "label": e.label[:40],
                "type": e.entity_type.value,
                "confidence": e.confidence,
                "times_observed": e.times_observed,
                "first_seen": e.first_seen,
                "last_seen": e.last_seen,
            }
            for e in graph.get_all_entities()
        ]

        edges = [
            {
                "source": r.source_id,
                "target": r.target_id,
                "type": r.relation_type.value,
                "label": r.relation_type.value.replace("_", " ").title(),
                "weight": r.weight,
                "confidence": r.confidence,
            }
            for r in graph.get_all_relations()
        ]

        return KnowledgeGraphViz(
            nodes=nodes,
            edges=edges,
            metadata={
                "node_count": len(nodes),
                "edge_count": len(edges),
                "entity_types": list(set(n["type"] for n in nodes)),
            }
        )

    @staticmethod
    def infrastructure_graph_to_viz(
        graph: KnowledgeGraphEngine,
        clusters: List[Any],
    ) -> InfrastructureGraphViz:
        """Convert infrastructure data to frontend-ready format."""
        nodes = []
        edges = []
        cluster_data = []

        # Color palette for different entity types
        colors = {
            "domain": "#4CAF50",
            "ip_address": "#2196F3",
            "asn": "#9C27B0",
            "registrar": "#FF9800",
            "hosting_provider": "#00BCD4",
            "certificate": "#E91E63",
            "name_server": "#795548",
            "technology": "#607D8B",
            "organization": "#3F51B5",
            "contact": "#FF5722",
            "analytics_id": "#009688",
        }

        for entity in graph.get_all_entities():
            nodes.append({
                "id": entity.id,
                "label": entity.label[:30],
                "type": entity.entity_type.value,
                "color": colors.get(entity.entity_type.value, "#999"),
                "size": min(30, max(10, entity.times_observed * 3)),
            })

        for relation in graph.get_all_relations():
            edges.append({
                "source": relation.source_id,
                "target": relation.target_id,
                "type": relation.relation_type.value,
                "label": relation.relation_type.value.replace("_", " ").title(),
            })

        for i, cluster in enumerate(clusters):
            cluster_data.append({
                "id": getattr(cluster, "id", str(i)),
                "label": getattr(cluster, "label", f"Cluster {i}"),
                "domain_count": getattr(cluster, "domain_count", 0),
                "confidence": getattr(cluster, "confidence", 1.0),
            })

        return InfrastructureGraphViz(
            nodes=nodes, edges=edges, clusters=cluster_data
        )

    @staticmethod
    def campaigns_to_viz(
        campaigns: List[CampaignCluster],
    ) -> CampaignGraphViz:
        """Convert campaign data to frontend-ready format."""
        nodes = []
        edges = []
        campaign_data = []

        for campaign in campaigns:
            # Campaign node
            campaign_node_id = f"campaign_{campaign.id}"
            nodes.append({
                "id": campaign_node_id,
                "label": campaign.label[:40],
                "type": "campaign",
                "confidence": campaign.confidence,
                "size": min(50, max(20, campaign.domain_count * 5)),
                "color": "#F44336",
            })

            campaign_data.append({
                "id": campaign.id,
                "label": campaign.label,
                "confidence": campaign.confidence,
                "domain_count": campaign.domain_count,
                "indicators": campaign.indicators,
                "shared_infrastructure": campaign.shared_infrastructure,
            })

            # Domain nodes and edges
            for domain in campaign.domains:
                domain_node_id = f"domain_{domain}"
                nodes.append({
                    "id": domain_node_id,
                    "label": domain,
                    "type": "domain",
                    "size": 15,
                    "color": "#FF9800",
                })
                edges.append({
                    "source": campaign_node_id,
                    "target": domain_node_id,
                    "type": "campaign_member",
                    "label": "part of campaign",
                })

        return CampaignGraphViz(
            nodes=nodes, edges=edges, campaigns=campaign_data
        )

    @staticmethod
    def trust_history_to_chart(
        scans: List[ScanRecord],
    ) -> TrustChartViz:
        """Convert scan history to chart-ready format."""
        scans = sorted(scans, key=lambda s: s.scan_timestamp)

        return TrustChartViz(
            labels=[s.scan_timestamp.strftime("%Y-%m-%d %H:%M") for s in scans],
            trust_scores=[s.trust_score for s in scans],
            risk_scores=[s.risk_score for s in scans],
            confidence_scores=[s.confidence for s in scans],
            verdicts=[s.final_verdict for s in scans],
        )

    @staticmethod
    def timeline_to_viz(
        timeline_entries: List[Any],
    ) -> TimelineViz:
        """Convert timeline entries to frontend-ready format."""
        events = [
            {
                "id": e.id,
                "timestamp": e.timestamp,
                "type": e.event_type,
                "title": e.title[:60],
                "description": e.description[:120],
                "severity": e.severity,
            }
            for e in timeline_entries
        ]

        timestamps = [e["timestamp"] for e in events if e.get("timestamp")]
        date_range = {}
        if timestamps:
            date_range = {"start": min(timestamps), "end": max(timestamps)}

        return TimelineViz(events=events, date_range=date_range)
