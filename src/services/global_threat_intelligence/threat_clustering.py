"""
PhishGuard AI – Threat Clustering
===================================
Part 5: Automatically cluster domains, infrastructure, campaigns,
certificates, emails, IPs, and threat actors using graph relationships.

Each cluster has:
  Cluster ID, Confidence, Size, Risk,
  Shared Indicators, Primary Infrastructure, Evolution Timeline
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple
from collections import defaultdict

from src.services.global_threat_intelligence.global_intelligence_graph import (
    GlobalIntelligenceGraph,
    GlobalEntity,
    GlobalEntityType,
    GlobalRelationType,
)

logger = logging.getLogger(__name__)


@dataclass
class ClusterMember:
    """A member entity within a cluster."""
    entity_id: str = ""
    entity_type: str = ""
    name: str = ""
    confidence: float = 0.5
    role: str = "member"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "entity_id": self.entity_id,
            "entity_type": self.entity_type,
            "name": self.name,
            "confidence": round(self.confidence, 3),
            "role": self.role,
        }


@dataclass
class ThreatCluster:
    """A cluster of related threat entities."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    cluster_type: str = "unknown"
    confidence: float = 0.5
    members: List[ClusterMember] = field(default_factory=list)
    shared_indicators: Dict[str, List[str]] = field(default_factory=dict)
    primary_infrastructure: Dict[str, str] = field(default_factory=dict)
    risk_score: float = 0.0
    size: int = 0
    first_seen: str = ""
    last_seen: str = ""
    evolution_timeline: List[Dict[str, Any]] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "cluster_type": self.cluster_type,
            "confidence": round(self.confidence, 3),
            "size": self.size,
            "members": [m.to_dict() for m in self.members[:50]],
            "shared_indicators": {k: v[:10] for k, v in self.shared_indicators.items()},
            "primary_infrastructure": self.primary_infrastructure,
            "risk_score": round(self.risk_score, 2),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "tags": self.tags,
        }


class ThreatClusteringEngine:
    """
    Automatically clusters related entities using graph relationships.

    Supports clustering by:
    - Shared IP addresses
    - Shared ASNs
    - Shared registrars
    - Shared certificates
    - Shared emails
    - Shared hosting providers
    - Shared technology stacks
    - Campaign membership
    - Threat actor association
    """

    def __init__(self, global_graph: Optional[GlobalIntelligenceGraph] = None) -> None:
        self.global_graph = global_graph or GlobalIntelligenceGraph()
        self._clusters: Dict[str, ThreatCluster] = {}
        self._entity_cluster_map: Dict[str, Set[str]] = defaultdict(set)

    def cluster_all(self) -> List[ThreatCluster]:
        """Run all clustering algorithms and return merged clusters."""
        clusters: List[ThreatCluster] = []

        clusters.extend(self.cluster_by_shared_ip())
        clusters.extend(self.cluster_by_shared_asn())
        clusters.extend(self.cluster_by_shared_registrar())
        clusters.extend(self.cluster_by_shared_certificate())
        clusters.extend(self.cluster_by_shared_hosting())
        clusters.extend(self.cluster_by_infrastructure_overlap())

        # Merge overlapping clusters
        merged = self._merge_overlapping_clusters(clusters)

        for c in merged:
            self._clusters[c.id] = c

        return merged

    def cluster_by_shared_ip(self) -> List[ThreatCluster]:
        """Cluster domains that share IP addresses."""
        ip_relations = self.global_graph.get_relations_by_type(GlobalRelationType.SHARES_IP)
        return self._build_clusters_from_relations(
            ip_relations, "shared_ip", "IP-based"
        )

    def cluster_by_shared_asn(self) -> List[ThreatCluster]:
        """Cluster domains that share ASNs."""
        asn_relations = self.global_graph.get_relations_by_type(GlobalRelationType.SHARES_ASN)
        return self._build_clusters_from_relations(
            asn_relations, "shared_asn", "ASN-based"
        )

    def cluster_by_shared_registrar(self) -> List[ThreatCluster]:
        """Cluster domains that share registrars."""
        rels = self.global_graph.get_relations_by_type(GlobalRelationType.SHARES_REGISTRAR)
        return self._build_clusters_from_relations(rels, "shared_registrar", "Registrar-based")

    def cluster_by_shared_certificate(self) -> List[ThreatCluster]:
        """Cluster domains that share certificates."""
        rels = self.global_graph.get_relations_by_type(GlobalRelationType.SHARES_CERTIFICATE)
        return self._build_clusters_from_relations(rels, "shared_certificate", "Certificate-based")

    def cluster_by_shared_hosting(self) -> List[ThreatCluster]:
        """Cluster domains that share hosting providers."""
        rels = self.global_graph.get_relations_by_type(GlobalRelationType.SHARES_HOSTING)
        return self._build_clusters_from_relations(rels, "shared_hosting", "Hosting-based")

    def cluster_by_infrastructure_overlap(self) -> List[ThreatCluster]:
        """Cluster domains with high infrastructure overlap (2+ shared indicators)."""
        clusters: List[ThreatCluster] = []
        all_rels = self.global_graph.get_all_relations()

        # Build entity-to-neighbor map
        entity_neighbors: Dict[str, Dict[str, Set[str]]] = defaultdict(lambda: defaultdict(set))
        for rel in all_rels:
            src_type = self._get_entity_type(rel.source_id)
            tgt_type = self._get_entity_type(rel.target_id)
            if src_type == "domain":
                entity_neighbors[rel.source_id][rel.relation_type.value].add(rel.target_id)
            if tgt_type == "domain":
                entity_neighbors[rel.target_id][rel.relation_type.value].add(rel.source_id)

        # Find domain pairs sharing 2+ types of infrastructure
        domain_ids = list(entity_neighbors.keys())
        visited: Set[str] = set()

        for i, dom_a in enumerate(domain_ids):
            if dom_a in visited:
                continue
            cluster_members: Set[str] = {dom_a}
            shared_indicators: Dict[str, List[str]] = defaultdict(list)

            for dom_b in domain_ids[i + 1:]:
                overlap = self._compute_relationship_overlap(
                    entity_neighbors[dom_a], entity_neighbors[dom_b]
                )
                if overlap >= 2:
                    cluster_members.add(dom_b)
                    for rel_type in (
                        set(entity_neighbors[dom_a].keys()) &
                        set(entity_neighbors[dom_b].keys())
                    ):
                        shared_indicators[rel_type].extend(
                            list(entity_neighbors[dom_a][rel_type] &
                                 entity_neighbors[dom_b][rel_type])
                        )

            if len(cluster_members) >= 2:
                visited.update(cluster_members)
                now = datetime.now(timezone.utc).isoformat()
                # Build cluster members list
                members = []
                for dom_id in cluster_members:
                    entity = self.global_graph.get_entity(dom_id)
                    if entity:
                        members.append(ClusterMember(
                            entity_id=dom_id, entity_type="domain",
                            name=entity.name, confidence=0.6,
                        ))

                clusters.append(ThreatCluster(
                    cluster_type="infrastructure_overlap",
                    confidence=min(0.9, 0.3 + overlap * 0.15),
                    members=members,
                    shared_indicators={k: list(set(v)) for k, v in shared_indicators.items()},
                    risk_score=min(100, overlap * 15),
                    size=len(cluster_members),
                    first_seen=now,
                    last_seen=now,
                    tags=["high_overlap"],
                ))

        return clusters

    def get_cluster(self, cluster_id: str) -> Optional[ThreatCluster]:
        return self._clusters.get(cluster_id)

    def get_clusters_for_entity(self, entity_id: str) -> List[ThreatCluster]:
        cluster_ids = self._entity_cluster_map.get(entity_id, set())
        return [self._clusters[cid] for cid in cluster_ids if cid in self._clusters]

    def get_all_clusters(self) -> List[ThreatCluster]:
        return list(self._clusters.values())

    def get_clusters_by_type(self, cluster_type: str) -> List[ThreatCluster]:
        return [c for c in self._clusters.values() if c.cluster_type == cluster_type]

    # ── Internal ────────────────────────────────────────────────────

    def _build_clusters_from_relations(
        self, relations: List[Any], cluster_type: str, label: str,
    ) -> List[ThreatCluster]:
        """Build clusters from shared-entity relations."""
        if not relations:
            return []

        # Find connected components via these relations
        entity_sets: List[Set[str]] = []
        for rel in relations:
            src_id = rel.source_id if hasattr(rel, 'source_id') else rel.get("source")
            tgt_id = rel.target_id if hasattr(rel, 'target_id') else rel.get("target")

            src_type = self._get_entity_type(src_id)
            tgt_type = self._get_entity_type(tgt_id)

            # Only cluster domains (not infrastructure entities together)
            if src_type != "domain" and tgt_type != "domain":
                continue

            # Find which set(s) these belong to
            found = False
            for es in entity_sets:
                if src_id in es or tgt_id in es:
                    es.add(src_id)
                    es.add(tgt_id)
                    found = True
                    break
            if not found:
                entity_sets.append({src_id, tgt_id})

        # Merge overlapping sets
        merged = self._merge_sets(entity_sets)

        clusters = []
        now = datetime.now(timezone.utc).isoformat()
        for es in merged:
            if len(es) < 2:
                continue

            members = []
            for eid in es:
                entity = self.global_graph.get_entity(eid)
                if entity:
                    members.append(ClusterMember(
                        entity_id=eid, entity_type=entity.entity_type.value,
                        name=entity.name, confidence=entity.confidence,
                    ))

            clusters.append(ThreatCluster(
                cluster_type=cluster_type,
                confidence=min(0.8, 0.3 + len(es) * 0.05),
                members=members,
                risk_score=min(100, len(es) * 10),
                size=len(es),
                first_seen=now,
                last_seen=now,
                tags=[label],
            ))

        return clusters

    def _merge_overlapping_clusters(self, clusters: List[ThreatCluster]) -> List[ThreatCluster]:
        """Merge clusters that share members."""
        if not clusters:
            return []

        merged = []
        visited = set()

        for i, c_a in enumerate(clusters):
            if i in visited:
                continue
            merged_members: Dict[str, ClusterMember] = {
                m.entity_id: m for m in c_a.members
            }
            merged_indicators: Dict[str, Set[str]] = defaultdict(set)
            for k, v in c_a.shared_indicators.items():
                merged_indicators[k].update(v)
            merged_tags = set(c_a.tags)
            visited.add(i)

            for j, c_b in enumerate(clusters):
                if j <= i or j in visited:
                    continue
                c_a_ids = set(m.entity_id for m in c_a.members)
                c_b_ids = set(m.entity_id for m in c_b.members)
                if c_a_ids & c_b_ids:
                    # Overlap found - merge
                    for m in c_b.members:
                        merged_members[m.entity_id] = m
                    for k, v in c_b.shared_indicators.items():
                        merged_indicators[k].update(v)
                    merged_tags.update(c_b.tags)
                    visited.add(j)

            members = list(merged_members.values())
            now = datetime.now(timezone.utc).isoformat()
            merged.append(ThreatCluster(
                cluster_type="merged",
                confidence=max(c_a.confidence, 0.5),
                members=members,
                shared_indicators={k: list(v) for k, v in merged_indicators.items()},
                risk_score=min(100, len(members) * 8),
                size=len(members),
                first_seen=now,
                last_seen=now,
                tags=list(merged_tags),
            ))

        return merged

    @staticmethod
    def _merge_sets(sets: List[Set[str]]) -> List[Set[str]]:
        """Merge overlapping sets."""
        merged = True
        while merged:
            merged = False
            result = []
            for s in sets:
                if not s:
                    continue
                for i, existing in enumerate(result):
                    if s & existing:
                        result[i] |= s
                        merged = True
                        break
                else:
                    result.append(s)
            sets = result
        return sets

    def _compute_relationship_overlap(
        self, neighbors_a: Dict[str, Set[str]], neighbors_b: Dict[str, Set[str]],
    ) -> int:
        """Count how many relationship types are shared between two entities."""
        overlap = 0
        common_types = set(neighbors_a.keys()) & set(neighbors_b.keys())
        for rel_type in common_types:
            if neighbors_a[rel_type] & neighbors_b[rel_type]:
                overlap += 1
        return overlap

    def _get_entity_type(self, entity_id: str) -> str:
        entity = self.global_graph.get_entity(entity_id)
        return entity.entity_type.value if entity else "unknown"
