"""
PhishGuard AI – Investigation API
====================================
Part 11: Service logic for threat intelligence investigation queries.

Supports:
  - Threat Actor queries
  - Campaign queries
  - Infrastructure queries
  - Fingerprint queries
  - Timeline queries
  - Relationship queries
  - Attack Lifecycle queries
  - Recommendation queries
  - Cluster Graph queries
  - Analyst Report queries

All support pagination, filtering, and graph traversal.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional

from src.services.global_threat_intelligence.global_intelligence_graph import (
    GlobalIntelligenceGraph,
    GlobalEntityType,
    GlobalRelationType,
)
from src.services.global_threat_intelligence.threat_actor_model import ThreatActorEngine, ThreatActor
from src.services.global_threat_intelligence.threat_clustering import ThreatClusteringEngine, ThreatCluster
from src.services.global_threat_intelligence.infrastructure_fingerprinting import (
    InfrastructureFingerprintEngine,
    InfrastructureFingerprint,
)
from src.services.global_threat_intelligence.attack_lifecycle import AttackLifecycleEngine, AttackLifecycle
from src.services.global_threat_intelligence.recommendation_engine import (
    IntelligenceRecommendationEngine,
    IntelligenceRecommendation,
)
from src.services.global_threat_intelligence.analyst_workbench import AnalystWorkbenchEngine, InvestigationReport

logger = logging.getLogger(__name__)


@dataclass
class InvestigationQuery:
    """A structured investigation query."""
    query_type: str = "domain"
    target: str = ""
    filters: Dict[str, Any] = field(default_factory=dict)
    page: int = 1
    page_size: int = 20
    include_graph: bool = False
    graph_depth: int = 2

    def to_dict(self) -> Dict[str, Any]:
        return {
            "query_type": self.query_type,
            "target": self.target,
            "filters": self.filters,
            "page": self.page,
            "page_size": self.page_size,
        }


@dataclass
class InvestigationResult:
    """A structured investigation result."""
    query: InvestigationQuery = field(default_factory=InvestigationQuery)
    found: bool = False
    result_count: int = 0
    results: List[Dict[str, Any]] = field(default_factory=list)
    graph: Optional[Dict[str, Any]] = None
    total_pages: int = 1
    current_page: int = 1
    execution_time_ms: float = 0.0


class InvestigationAPIService:
    """
    Service logic for all investigation API queries.

    Wraps all Phase 9 engines into a unified query interface
    with pagination, filtering, and graph traversal.
    """

    def __init__(
        self,
        global_graph: Optional[GlobalIntelligenceGraph] = None,
        actor_engine: Optional[ThreatActorEngine] = None,
        cluster_engine: Optional[ThreatClusteringEngine] = None,
        fingerprint_engine: Optional[InfrastructureFingerprintEngine] = None,
        lifecycle_engine: Optional[AttackLifecycleEngine] = None,
        recommendation_engine: Optional[IntelligenceRecommendationEngine] = None,
        workbench_engine: Optional[AnalystWorkbenchEngine] = None,
    ) -> None:
        self.global_graph = global_graph or GlobalIntelligenceGraph()
        self.actor_engine = actor_engine or ThreatActorEngine(self.global_graph)
        self.cluster_engine = cluster_engine or ThreatClusteringEngine(self.global_graph)
        self.fingerprint_engine = fingerprint_engine or InfrastructureFingerprintEngine()
        self.lifecycle_engine = lifecycle_engine or AttackLifecycleEngine()
        self.recommendation_engine = recommendation_engine or IntelligenceRecommendationEngine()
        self.workbench_engine = workbench_engine or AnalystWorkbenchEngine(self.global_graph)

    def query_threat_actors(
        self, query: InvestigationQuery,
    ) -> InvestigationResult:
        """Query threat actors with pagination."""
        actors = self.actor_engine.get_all_actors()

        # Apply filters
        if query.filters.get("search"):
            q = query.filters["search"].lower()
            actors = [a for a in actors if q in a.name.lower()]
        if query.filters.get("risk_rating"):
            actors = [a for a in actors if a.risk_rating == query.filters["risk_rating"]]
        if query.filters.get("min_confidence"):
            actors = [a for a in actors if a.confidence >= query.filters["min_confidence"]]

        total = len(actors)
        start = (query.page - 1) * query.page_size
        paged = actors[start:start + query.page_size]

        result = InvestigationResult(
            query=query,
            found=len(paged) > 0,
            result_count=total,
            results=[a.to_dict() for a in paged],
            total_pages=max(1, (total + query.page_size - 1) // query.page_size),
            current_page=query.page,
        )

        if query.include_graph and paged:
            entity = self.global_graph.find_entity(GlobalEntityType.THREAT_ACTOR, paged[0].name)
            if entity:
                result.graph = self.global_graph.get_subgraph(entity.id, query.graph_depth)

        return result

    def query_campaigns(
        self, query: InvestigationQuery,
    ) -> InvestigationResult:
        """Query campaigns with pagination."""
        clusters = self.cluster_engine.get_all_clusters()
        if query.filters.get("cluster_type"):
            clusters = [c for c in clusters if c.cluster_type == query.filters["cluster_type"]]
        if query.filters.get("min_risk"):
            clusters = [c for c in clusters if c.risk_score >= query.filters["min_risk"]]
        if query.filters.get("search"):
            q = query.filters["search"].lower()
            clusters = [c for c in clusters if q in str(c.members).lower()]

        total = len(clusters)
        start = (query.page - 1) * query.page_size
        paged = clusters[start:start + query.page_size]

        return InvestigationResult(
            query=query,
            found=len(paged) > 0,
            result_count=total,
            results=[c.to_dict() for c in paged],
            total_pages=max(1, (total + query.page_size - 1) // query.page_size),
            current_page=query.page,
        )

    def query_infrastructure(
        self, query: InvestigationQuery,
    ) -> InvestigationResult:
        """Query infrastructure entities with pagination."""
        entities = self.global_graph.get_all_entities()
        # Filter to infrastructure types
        infra_types = {
            GlobalEntityType.IPV4, GlobalEntityType.ASN, GlobalEntityType.REGISTRAR,
            GlobalEntityType.HOSTING_PROVIDER, GlobalEntityType.CLOUD_PROVIDER,
            GlobalEntityType.CERTIFICATE, GlobalEntityType.CERTIFICATE_AUTHORITY,
            GlobalEntityType.DNS_SERVER, GlobalEntityType.NAME_SERVER,
        }
        entities = [e for e in entities if e.entity_type in infra_types]

        if query.filters.get("entity_type"):
            try:
                etype = GlobalEntityType(query.filters["entity_type"])
                entities = [e for e in entities if e.entity_type == etype]
            except (ValueError, KeyError):
                pass
        if query.filters.get("search"):
            q = query.filters["search"].lower()
            entities = [e for e in entities if q in e.name.lower()]

        total = len(entities)
        start = (query.page - 1) * query.page_size
        paged = entities[start:start + query.page_size]

        result = InvestigationResult(
            query=query,
            found=len(paged) > 0,
            result_count=total,
            results=[e.to_dict() for e in paged],
            total_pages=max(1, (total + query.page_size - 1) // query.page_size),
            current_page=query.page,
        )

        if query.include_graph and paged:
            result.graph = self.global_graph.get_subgraph(paged[0].id, query.graph_depth)

        return result

    def query_fingerprints(
        self, query: InvestigationQuery,
    ) -> InvestigationResult:
        """Query infrastructure fingerprints."""
        fingerprints = self.fingerprint_engine.get_all_fingerprints()
        if query.filters.get("domain"):
            fp = self.fingerprint_engine.get_fingerprint_for_domain(query.filters["domain"])
            fingerprints = [fp] if fp else []

        total = len(fingerprints)
        start = (query.page - 1) * query.page_size
        paged = fingerprints[start:start + query.page_size]

        return InvestigationResult(
            query=query,
            found=len(paged) > 0,
            result_count=total,
            results=[fp.to_dict() for fp in paged],
            total_pages=max(1, (total + query.page_size - 1) // query.page_size),
            current_page=query.page,
        )

    def query_timeline(
        self, query: InvestigationQuery,
    ) -> InvestigationResult:
        """Query attack timeline for a domain."""
        lifecycle = self.lifecycle_engine.get_lifecycle(query.target)
        if lifecycle:
            return InvestigationResult(
                query=query, found=True, result_count=len(lifecycle.events),
                results=lifecycle.to_dict().get("events", []),
            )
        return InvestigationResult(query=query, found=False)

    def query_relationships(
        self, query: InvestigationQuery,
    ) -> InvestigationResult:
        """Query graph relationships for an entity."""
        entity = self.global_graph.find_entity(GlobalEntityType.DOMAIN, query.target)
        if not entity:
            # Try threat actor
            entity = self.global_graph.find_entity(GlobalEntityType.THREAT_ACTOR, query.target)

        if not entity:
            return InvestigationResult(query=query, found=False)

        relations = self.global_graph.get_relations_for_entity(entity.id)
        if query.filters.get("relation_type"):
            try:
                rtype = GlobalRelationType(query.filters["relation_type"])
                relations = [r for r in relations if r.relation_type == rtype]
            except (ValueError, KeyError):
                pass

        return InvestigationResult(
            query=query, found=True, result_count=len(relations),
            results=[r.to_dict() for r in relations],
        )

    def query_recommendations(
        self, query: InvestigationQuery,
    ) -> InvestigationResult:
        """Query recommendations for a domain."""
        recs = self.recommendation_engine.get_recommendations(query.target)
        if query.filters.get("priority"):
            recs = [r for r in recs if r.priority.value == query.filters["priority"]]

        return InvestigationResult(
            query=query, found=len(recs) > 0, result_count=len(recs),
            results=[r.to_dict() for r in recs],
        )

    def generate_analyst_report(self, domain: str) -> Optional[InvestigationReport]:
        """Generate an analyst report for a domain."""
        # This is a placeholder — the orchestrator fills in real data
        return self.workbench_engine.generate_investigation(
            domain=domain, collector_results={},
        )

    def query_cluster_graph(
        self, query: InvestigationQuery,
    ) -> InvestigationResult:
        """Query cluster graph visualization data."""
        clusters = self.cluster_engine.get_all_clusters()
        if query.filters.get("cluster_type"):
            clusters = [c for c in clusters if c.cluster_type == query.filters["cluster_type"]]

        # Build graph structure
        nodes = []
        edges = []
        for cluster in clusters:
            cluster_id = f"cluster_{cluster.id}"
            nodes.append({
                "id": cluster_id, "label": f"Cluster ({cluster.cluster_type})",
                "type": "cluster", "size": cluster.size, "risk": cluster.risk_score,
            })
            for member in cluster.members[:10]:
                nodes.append({
                    "id": member.entity_id, "label": member.name[:30],
                    "type": member.entity_type, "size": 10,
                })
                edges.append({
                    "source": cluster_id, "target": member.entity_id,
                    "type": "member_of", "label": "member",
                })

        return InvestigationResult(
            query=query, found=len(clusters) > 0, result_count=len(clusters),
            results=[c.to_dict() for c in clusters],
            graph={"nodes": nodes, "edges": edges, "node_count": len(nodes), "edge_count": len(edges)},
        )
