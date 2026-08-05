"""
PhishGuard AI – Graph Explorer
=================================
Part 11: Support interactive exploration of threat data.

Views: Threat Actor Graph, Infrastructure Graph, IOC Graph,
Campaign Graph, Investigation Graph, Evidence Graph,
Timeline Graph, Relationship Explorer.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple
from collections import defaultdict

from src.services.enterprise_soc.ioc_repository import IOCRepository, IOCType

logger = logging.getLogger(__name__)


class GraphLayout(str, Enum):
    FORCE_DIRECTED = "force_directed"
    HIERARCHICAL = "hierarchical"
    RADIAL = "radial"
    CONCENTRIC = "concentric"
    CIRCULAR = "circular"
    GRID = "grid"


@dataclass
class ExplorerQuery:
    """Query for graph exploration."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    graph_type: str = "threat_actors"  # threat_actors, infrastructure, ioc, campaign, investigation, evidence, timeline, relationships
    center_entity_id: Optional[str] = None
    center_entity_type: Optional[str] = None
    depth: int = 2
    max_nodes: int = 200
    layout: GraphLayout = GraphLayout.FORCE_DIRECTED
    filters: Dict[str, Any] = field(default_factory=dict)
    include_evidence: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "graph_type": self.graph_type,
            "center_entity_id": self.center_entity_id,
            "center_entity_type": self.center_entity_type,
            "depth": self.depth,
            "max_nodes": self.max_nodes,
            "layout": self.layout.value,
            "filters": self.filters,
            "include_evidence": self.include_evidence,
        }


@dataclass
class ExplorerResult:
    """Result of a graph exploration query."""
    query: ExplorerQuery
    nodes: List[Dict[str, Any]] = field(default_factory=list)
    edges: List[Dict[str, Any]] = field(default_factory=list)
    node_count: int = 0
    edge_count: int = 0
    execution_time_ms: float = 0.0
    layout: str = "force_directed"
    center_node: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "query_type": self.query.graph_type,
            "nodes": self.nodes,
            "edges": self.edges,
            "node_count": self.node_count,
            "edge_count": self.edge_count,
            "execution_time_ms": round(self.execution_time_ms, 2),
            "layout": self.layout,
            "center_node": self.center_node,
        }


class GraphExplorerEngine:
    """
    Graph Explorer — builds interactive graph structures for SOC investigation.

    Supports multiple graph types with configurable depth, layout,
    and entity filtering for frontend visualization libraries.
    """

    def __init__(self) -> None:
        self._explorers: Dict[str, Any] = {}
        self._external_engines: Dict[str, Any] = {}

    def register_external_engine(self, name: str, engine: Any) -> None:
        """Register external engines (Phase 8/9) for graph building."""
        self._external_engines[name] = engine

    def explore(self, query: ExplorerQuery) -> ExplorerResult:
        """Execute a graph exploration query."""
        start = datetime.now(timezone.utc)
        explorer = self._explorers.get(query.graph_type)

        if not explorer:
            builder = self._get_builder(query.graph_type)
            if builder:
                result = builder(query)
            else:
                result = ExplorerResult(query=query, execution_time_ms=0)
        else:
            result = explorer(query)

        exec_ms = (datetime.now(timezone.utc) - start).total_seconds() * 1000
        result.execution_time_ms = exec_ms
        result.layout = query.layout.value
        result.center_node = query.center_entity_id
        return result

    def register_explorer(self, name: str, handler: Any) -> None:
        self._explorers[name] = handler

    # ── Graph Builders ─────────────────────────────────────────────

    def _get_builder(self, graph_type: str) -> Any:
        builders = {
            "threat_actors": self._build_actor_graph,
            "infrastructure": self._build_infrastructure_graph,
            "ioc": self._build_ioc_graph,
            "campaign": self._build_campaign_graph,
            "relationships": self._build_relationship_graph,
        }
        return builders.get(graph_type)

    def _build_actor_graph(self, query: ExplorerQuery) -> ExplorerResult:
        """Build a threat actor relationship graph."""
        nodes: Dict[str, Dict[str, Any]] = {}
        edges: List[Dict[str, Any]] = []

        # Use external actor engine if available
        actor_engine = self._external_engines.get("actor_engine")
        if actor_engine:
            for actor in actor_engine.get_all_actors():
                nodes[actor.id] = {
                    "id": actor.id, "label": actor.name,
                    "type": "threat_actor", "group": "actor",
                    "size": actor.confidence * 20,
                    "risk": actor.risk_rating,
                }
                if len(nodes) >= query.max_nodes:
                    break

        return ExplorerResult(
            query=query, nodes=list(nodes.values()), edges=edges,
            node_count=len(nodes), edge_count=len(edges),
        )

    def _build_infrastructure_graph(self, query: ExplorerQuery) -> ExplorerResult:
        """Build an infrastructure relationship graph."""
        nodes: Dict[str, Dict[str, Any]] = {}
        edges: List[Dict[str, Any]] = []

        ioc_repo = self._external_engines.get("ioc_repository")
        if ioc_repo:
            infra_types = [
                IOCType.IPV4, IOCType.IPV6, IOCType.ASN,
                IOCType.REGISTRAR, IOCType.HOSTING_PROVIDER,
                IOCType.CERTIFICATE,
            ]
            for ioc_type in infra_types:
                for ioc in ioc_repo.get_iocs_by_type(ioc_type):
                    nodes[ioc.id] = {
                        "id": ioc.id, "label": ioc.value[:40],
                        "type": ioc.ioc_type.value, "group": "infrastructure",
                        "size": ioc.confidence * 15,
                        "severity": ioc.severity.value,
                    }
                    if len(nodes) >= query.max_nodes:
                        break
                if len(nodes) >= query.max_nodes:
                    break

        # Add edges between infrastructure sharing domains
        if len(nodes) <= 50:  # Only for small graphs
            ioc_list = list(nodes.keys())
            for i, nid in enumerate(ioc_list):
                for j, nid2 in enumerate(ioc_list[i + 1:], i + 1):
                    if j < len(ioc_list):
                        ioc_a = nid
                        ioc_b = ioc_list[j]
                        edges.append({
                            "source": ioc_a, "target": ioc_b,
                            "type": "related", "weight": 0.5,
                            "label": "Related",
                        })

        return ExplorerResult(
            query=query, nodes=list(nodes.values()), edges=edges,
            node_count=len(nodes), edge_count=len(edges),
        )

    def _build_ioc_graph(self, query: ExplorerQuery) -> ExplorerResult:
        """Build an IOC relationship graph."""
        nodes: Dict[str, Dict[str, Any]] = {}
        edges: List[Dict[str, Any]] = []

        ioc_repo = self._external_engines.get("ioc_repository")
        if ioc_repo:
            for ioc in ioc_repo.get_all_iocs():
                nodes[ioc.id] = {
                    "id": ioc.id, "label": ioc.value[:40],
                    "type": ioc.ioc_type.value, "group": "ioc",
                    "size": ioc.confidence * 15,
                    "severity": ioc.severity.value,
                    "times_observed": ioc.times_observed,
                }
                if len(nodes) >= query.max_nodes:
                    break

        return ExplorerResult(
            query=query, nodes=list(nodes.values()), edges=edges,
            node_count=len(nodes), edge_count=len(edges),
        )

    def _build_campaign_graph(self, query: ExplorerQuery) -> ExplorerResult:
        """Build a campaign graph showing campaign-to-IOC relationships."""
        nodes: Dict[str, Dict[str, Any]] = {}
        edges: List[Dict[str, Any]] = []

        # Use external engines
        global_graph = self._external_engines.get("global_graph")
        ioc_repo = self._external_engines.get("ioc_repository")

        if ioc_repo:
            seen_campaigns: Set[str] = set()
            for ioc in ioc_repo.get_all_iocs():
                for campaign_id in ioc.related_campaigns:
                    if campaign_id not in seen_campaigns:
                        seen_campaigns.add(campaign_id)
                        nodes[f"campaign_{campaign_id}"] = {
                            "id": f"campaign_{campaign_id}",
                            "label": f"Campaign {campaign_id[:8]}",
                            "type": "campaign", "group": "campaign",
                            "size": 25,
                        }
                    # Add edge
                    edges.append({
                        "source": f"campaign_{campaign_id}",
                        "target": ioc.id,
                        "type": "includes",
                        "weight": ioc.confidence,
                        "label": "Includes",
                    })
                    if ioc.id not in nodes:
                        nodes[ioc.id] = {
                            "id": ioc.id, "label": ioc.value[:30],
                            "type": ioc.ioc_type.value, "group": "ioc",
                            "size": 10,
                        }

                if len(nodes) >= query.max_nodes:
                    break

        return ExplorerResult(
            query=query, nodes=list(nodes.values()), edges=edges,
            node_count=len(nodes), edge_count=len(edges),
        )

    def _build_relationship_graph(self, query: ExplorerQuery) -> ExplorerResult:
        """Build a generic relationship explorer graph."""
        return ExplorerResult(query=query, execution_time_ms=0)

    # ── Layout Helpers ─────────────────────────────────────────────
    @staticmethod
    def get_layout_positions(
        nodes: List[Dict[str, Any]],
        layout: GraphLayout,
        width: int = 800,
        height: int = 600,
    ) -> List[Dict[str, Any]]:
        """Position nodes according to layout algorithm."""
        import math
        count = len(nodes)
        positioned = []

        if layout == GraphLayout.CIRCULAR:
            for i, node in enumerate(nodes):
                angle = (2 * math.pi * i) / count
                positioned.append({**node, "x": width / 2 + 250 * math.cos(angle), "y": height / 2 + 250 * math.sin(angle)})

        elif layout == GraphLayout.GRID:
            cols = int(math.ceil(math.sqrt(count)))
            for i, node in enumerate(nodes):
                positioned.append({**node, "x": 50 + (i % cols) * 120, "y": 50 + (i // cols) * 120})

        elif layout == GraphLayout.CONCENTRIC:
            levels = int(math.ceil(math.sqrt(count)))
            per_level = count // max(levels, 1)
            for i, node in enumerate(nodes):
                level = min(i // max(per_level, 1), levels - 1)
                angle = (2 * math.pi * (i % max(per_level, 1))) / max(per_level, 1)
                radius = 50 + level * 80
                positioned.append({**node, "x": width / 2 + radius * math.cos(angle), "y": height / 2 + radius * math.sin(angle)})

        else:
            # Random positions for other layouts
            import random
            random.seed(42)
            for node in nodes:
                positioned.append({**node, "x": random.randint(50, width - 50), "y": random.randint(50, height - 50)})

        return positioned
