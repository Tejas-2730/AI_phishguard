"""
PhishGuard AI – Global Intelligence Graph
===========================================
Part 1: Expand the existing Knowledge Graph into a persistent global graph.

New entities: Subdomains, IPv6, Cloud Providers, Certificate Authorities,
WHOIS Contacts, Emails, Phone Numbers, Cities, JavaScript Libraries,
Frameworks, CDNs, DNS Servers, Blacklists, Threat Feeds, Campaigns,
Threat Actors, Malware Families, Phishing Kits, Victims

New relationships: shares_ip, shares_asn, shares_javascript,
shares_tracking_code, shares_email, shares_phone, shares_hosting,
issued_by, controlled_by, targets, communicates_with, seen_with,
associated_with

Every relationship includes: confidence, source, timestamp,
supporting evidence, freshness.
"""

from __future__ import annotations

import json
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple
from collections import defaultdict

logger = logging.getLogger(__name__)


class GlobalEntityType(str, Enum):
    """Expanded entity types for the global intelligence graph."""
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    URL = "url"
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    ASN = "asn"
    HOSTING_PROVIDER = "hosting_provider"
    CLOUD_PROVIDER = "cloud_provider"
    REGISTRAR = "registrar"
    CERTIFICATE = "certificate"
    CERTIFICATE_AUTHORITY = "certificate_authority"
    ORGANIZATION = "organization"
    BUSINESS_ENTITY = "business_entity"
    WHOIS_CONTACT = "whois_contact"
    EMAIL = "email"
    PHONE_NUMBER = "phone_number"
    COUNTRY = "country"
    CITY = "city"
    TECHNOLOGY = "technology"
    JAVASCRIPT_LIBRARY = "javascript_library"
    FRAMEWORK = "framework"
    CDN = "cdn"
    DNS_SERVER = "dns_server"
    NAME_SERVER = "name_server"
    BLACKLIST = "blacklist"
    THREAT_FEED = "threat_feed"
    CAMPAIGN = "campaign"
    THREAT_ACTOR = "threat_actor"
    MALWARE_FAMILY = "malware_family"
    PHISHING_KIT = "phishing_kit"
    VICTIM = "victim"
    SCAN = "scan"
    FINGERPRINT = "fingerprint"
    ANALYTICS_ID = "analytics_id"
    TRACKING_CODE = "tracking_code"
    FAVICON_HASH = "favicon_hash"
    SSL_ISSUER = "ssl_issuer"


class GlobalRelationType(str, Enum):
    """Expanded relationship types for the global intelligence graph."""
    HOSTS = "hosts"
    SHARES_IP = "shares_ip"
    SHARES_ASN = "shares_asn"
    SHARES_CERTIFICATE = "shares_certificate"
    SHARES_JAVASCRIPT = "shares_javascript"
    SHARES_TRACKING_CODE = "shares_tracking_code"
    SHARES_EMAIL = "shares_email"
    SHARES_PHONE = "shares_phone"
    SHARES_REGISTRAR = "shares_registrar"
    SHARES_HOSTING = "shares_hosting"
    REGISTERED_BY = "registered_by"
    ISSUED_BY = "issued_by"
    BELONGS_TO = "belongs_to"
    CONTROLLED_BY = "controlled_by"
    TARGETS = "targets"
    USES = "uses"
    IMPERSONATES = "impersonates"
    COMMUNICATES_WITH = "communicates_with"
    SEEN_WITH = "seen_with"
    ASSOCIATED_WITH = "associated_with"
    RESOLVES_TO = "resolves_to"
    PART_OF = "part_of"
    MEMBER_OF = "member_of"
    ATTRIBUTED_TO = "attributed_to"
    OBSERVED_IN = "observed_in"
    DETECTED_BY = "detected_by"
    SIMILAR_TO = "similar_to"
    DERIVED_FROM = "derived_from"
    REPORTS_TO = "reports_to"


@dataclass
class GlobalEntity:
    """A single entity in the global intelligence graph."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    entity_type: GlobalEntityType = GlobalEntityType.DOMAIN
    name: str = ""
    label: str = ""
    properties: Dict[str, Any] = field(default_factory=dict)
    confidence: float = 1.0
    source: str = ""
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    times_observed: int = 1
    freshness_hours: float = 0.0
    tags: List[str] = field(default_factory=list)
    risk_score: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "entity_type": self.entity_type.value,
            "name": self.name,
            "label": self.label or self.name,
            "properties": self.properties,
            "confidence": round(self.confidence, 3),
            "source": self.source,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "times_observed": self.times_observed,
            "freshness_hours": round(self.freshness_hours, 1),
            "tags": self.tags,
            "risk_score": round(self.risk_score, 2),
        }


@dataclass
class GlobalRelation:
    """A relationship between two entities with evidence."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    source_id: str = ""
    target_id: str = ""
    relation_type: GlobalRelationType = GlobalRelationType.ASSOCIATED_WITH
    weight: float = 1.0
    confidence: float = 1.0
    source: str = ""
    first_observed: Optional[str] = None
    last_observed: Optional[str] = None
    supporting_evidence: List[Dict[str, Any]] = field(default_factory=list)
    freshness_hours: float = 0.0
    properties: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "source": self.source_id,
            "target": self.target_id,
            "relation_type": self.relation_type.value,
            "weight": round(self.weight, 3),
            "confidence": round(self.confidence, 3),
            "source": self.source,
            "first_observed": self.first_observed,
            "last_observed": self.last_observed,
            "supporting_evidence": self.supporting_evidence[:5],
            "freshness_hours": round(self.freshness_hours, 1),
            "properties": self.properties,
        }


class GlobalIntelligenceGraph:
    """
    Global Intelligence Graph — the central repository for all
    threat intelligence entities and their relationships.

    Builds on the Phase 8 Knowledge Graph with expanded entity types,
    richer relationships, evidence tracking, and freshness scoring.
    """

    def __init__(self) -> None:
        self._entities: Dict[str, GlobalEntity] = {}
        self._relations: List[GlobalRelation] = []
        self._entity_index: Dict[str, Dict[str, str]] = defaultdict(dict)
        self._relation_index: Dict[str, List[str]] = defaultdict(list)
        self._type_counts: Dict[str, int] = defaultdict(int)

    # ── Entity Management ───────────────────────────────────────────

    def add_entity(
        self,
        entity_type: GlobalEntityType,
        name: str,
        label: str = "",
        properties: Optional[Dict[str, Any]] = None,
        confidence: float = 1.0,
        source: str = "",
        tags: Optional[List[str]] = None,
        risk_score: float = 0.0,
    ) -> GlobalEntity:
        """Add or update an entity. Merges if same type+name exists."""
        existing_id = self._find_entity(entity_type, name)
        if existing_id:
            entity = self._entities[existing_id]
            now = datetime.now(timezone.utc)
            entity.last_seen = now.isoformat()
            entity.times_observed += 1
            entity.confidence = max(entity.confidence, confidence)
            entity.freshness_hours = 0.0
            if properties:
                entity.properties.update(properties or {})
            if source and source not in entity.source:
                entity.source = f"{entity.source},{source}"
            if tags:
                entity.tags.extend(t for t in tags if t not in entity.tags)
            entity.risk_score = max(entity.risk_score, risk_score)
            return entity

        now = datetime.now(timezone.utc)
        entity = GlobalEntity(
            entity_type=entity_type,
            name=name,
            label=label or name,
            properties=properties or {},
            confidence=confidence,
            source=source,
            first_seen=now.isoformat(),
            last_seen=now.isoformat(),
            tags=tags or [],
            risk_score=risk_score,
        )
        self._entities[entity.id] = entity
        self._entity_index[entity_type.value][name.lower()] = entity.id
        self._type_counts[entity_type.value] += 1
        return entity

    def get_entity(self, entity_id: str) -> Optional[GlobalEntity]:
        return self._entities.get(entity_id)

    def find_entity(self, entity_type: GlobalEntityType, name: str) -> Optional[GlobalEntity]:
        eid = self._find_entity(entity_type, name)
        return self._entities.get(eid) if eid else None

    def get_entities_by_type(self, entity_type: GlobalEntityType) -> List[GlobalEntity]:
        eids = self._entity_index.get(entity_type.value, {})
        return [self._entities[eid] for eid in eids.values() if eid in self._entities]

    def get_all_entities(self) -> List[GlobalEntity]:
        return list(self._entities.values())

    def search_entities(self, query: str, entity_type: Optional[GlobalEntityType] = None) -> List[GlobalEntity]:
        """Search entities by name (case-insensitive substring match)."""
        q = query.lower()
        results = []
        for entity in self._entities.values():
            if entity_type and entity.entity_type != entity_type:
                continue
            if q in entity.name.lower() or q in entity.label.lower():
                results.append(entity)
        return results[:20]

    # ── Relationship Management ─────────────────────────────────────

    def add_relation(
        self,
        source_id: str,
        target_id: str,
        relation_type: GlobalRelationType,
        weight: float = 1.0,
        confidence: float = 1.0,
        source: str = "",
        evidence: Optional[Dict[str, Any]] = None,
    ) -> Optional[GlobalRelation]:
        """Add a relationship with evidence. Deduplicates automatically."""
        if source_id not in self._entities or target_id not in self._entities:
            return None

        existing = self._find_relation(source_id, target_id, relation_type)
        if existing:
            now = datetime.now(timezone.utc)
            existing.last_observed = now.isoformat()
            existing.weight = max(existing.weight, weight)
            existing.confidence = max(existing.confidence, confidence)
            existing.freshness_hours = 0.0
            if evidence:
                existing.supporting_evidence.append({
                    **evidence,
                    "timestamp": now.isoformat(),
                })
            if source and source not in existing.source:
                existing.source = f"{existing.source},{source}"
            return existing

        now = datetime.now(timezone.utc)
        relation = GlobalRelation(
            source_id=source_id,
            target_id=target_id,
            relation_type=relation_type,
            weight=weight,
            confidence=confidence,
            source=source,
            first_observed=now.isoformat(),
            last_observed=now.isoformat(),
            supporting_evidence=[evidence] if evidence else [],
        )
        self._relations.append(relation)
        self._index_relation(relation)
        return relation

    def get_relations_for_entity(self, entity_id: str) -> List[GlobalRelation]:
        rids = self._relation_index.get(entity_id, [])
        return [r for r in self._relations if r.id in rids]

    def get_relations_by_type(self, relation_type: GlobalRelationType) -> List[GlobalRelation]:
        return [r for r in self._relations if r.relation_type == relation_type]

    def get_all_relations(self) -> List[GlobalRelation]:
        return self._relations.copy()

    # ── Graph Traversal ─────────────────────────────────────────────

    def get_neighbors(
        self, entity_id: str, relation_type: Optional[GlobalRelationType] = None,
    ) -> List[Tuple[GlobalEntity, GlobalRelation]]:
        neighbors: List[Tuple[GlobalEntity, GlobalRelation]] = []
        for rel in self.get_relations_for_entity(entity_id):
            if relation_type and rel.relation_type != relation_type:
                continue
            nid = rel.target_id if rel.source_id == entity_id else rel.source_id
            neighbor = self._entities.get(nid)
            if neighbor:
                neighbors.append((neighbor, rel))
        return neighbors

    def find_path(self, source_id: str, target_id: str, max_depth: int = 4) -> List[GlobalRelation]:
        """BFS shortest path between two entities."""
        if source_id not in self._entities or target_id not in self._entities:
            return []
        from collections import deque
        visited: Set[str] = {source_id}
        queue: deque = deque([(source_id, [])])
        while queue:
            current, path = queue.popleft()
            if current == target_id:
                return path
            for rel in self.get_relations_for_entity(current):
                nid = rel.target_id if rel.source_id == current else rel.source_id
                if nid not in visited:
                    visited.add(nid)
                    if len(path) < max_depth:
                        queue.append((nid, path + [rel]))
        return []

    def get_subgraph(self, entity_id: str, depth: int = 2) -> Dict[str, Any]:
        """Get a subgraph centered on an entity up to N hops."""
        visited: Set[str] = set()
        frontier: Set[str] = {entity_id}
        nodes: List[GlobalEntity] = []
        edges: List[GlobalRelation] = []

        for _ in range(depth):
            if not frontier:
                break
            new_frontier: Set[str] = set()
            for eid in frontier:
                if eid in visited:
                    continue
                visited.add(eid)
                entity = self._entities.get(eid)
                if entity:
                    nodes.append(entity)
                for rel in self.get_relations_for_entity(eid):
                    if rel not in edges:
                        edges.append(rel)
                    nid = rel.target_id if rel.source_id == eid else rel.source_id
                    if nid not in visited:
                        new_frontier.add(nid)
            frontier = new_frontier

        return {
            "nodes": [n.to_dict() for n in nodes],
            "edges": [e.to_dict() for e in edges],
            "node_count": len(nodes),
            "edge_count": len(edges),
        }

    def get_connected_component(self, entity_id: str) -> List[GlobalEntity]:
        """Get all entities in the same connected component."""
        if entity_id not in self._entities:
            return []
        visited: Set[str] = set()
        from collections import deque
        queue = deque([entity_id])
        while queue:
            current = queue.popleft()
            if current in visited:
                continue
            visited.add(current)
            for rel in self.get_relations_for_entity(current):
                nid = rel.target_id if rel.source_id == current else rel.source_id
                if nid not in visited:
                    queue.append(nid)
        return [self._entities[eid] for eid in visited if eid in self._entities]

    def find_shared_entities(
        self, entity_a_id: str, entity_b_id: str,
    ) -> List[Tuple[GlobalEntity, GlobalRelation, GlobalRelation]]:
        """Find entities shared by two entities (e.g., shared IPs, shared hosting)."""
        neighbors_a = {n.id: (n, r) for n, r in self.get_neighbors(entity_a_id)}
        neighbors_b = {n.id: (n, r) for n, r in self.get_neighbors(entity_b_id)}
        shared = set(neighbors_a.keys()) & set(neighbors_b.keys())
        return [
            (neighbors_a[eid][0], neighbors_a[eid][1], neighbors_b[eid][1])
            for eid in shared
        ]

    # ── Metrics ─────────────────────────────────────────────────────

    def get_type_counts(self) -> Dict[str, int]:
        return dict(self._type_counts)

    def size(self) -> int:
        return len(self._entities)

    def relation_count(self) -> int:
        return len(self._relations)

    # ── Serialization ───────────────────────────────────────────────

    def to_dict(self) -> Dict[str, Any]:
        return {
            "entities": [e.to_dict() for e in self._entities.values()],
            "relations": [r.to_dict() for r in self._relations],
            "metadata": {
                "entity_count": len(self._entities),
                "relation_count": len(self._relations),
                "entity_type_counts": dict(self._type_counts),
                "relation_types": list(set(r.relation_type.value for r in self._relations)),
            },
        }

    def to_visualization(self) -> Dict[str, Any]:
        return {
            "nodes": [
                {
                    "id": e.id,
                    "label": e.label[:50],
                    "type": e.entity_type.value,
                    "confidence": e.confidence,
                    "risk_score": e.risk_score,
                    "times_observed": e.times_observed,
                    "tags": e.tags,
                }
                for e in self._entities.values()
            ],
            "edges": [
                {
                    "source": r.source_id,
                    "target": r.target_id,
                    "type": r.relation_type.value,
                    "weight": r.weight,
                    "confidence": r.confidence,
                    "label": r.relation_type.value.replace("_", " ").title(),
                }
                for r in self._relations
            ],
        }

    def clear(self) -> None:
        self._entities.clear()
        self._relations.clear()
        self._entity_index.clear()
        self._relation_index.clear()
        self._type_counts.clear()

    # ── Internal ────────────────────────────────────────────────────

    def _find_entity(self, entity_type: GlobalEntityType, name: str) -> Optional[str]:
        return self._entity_index.get(entity_type.value, {}).get(name.lower())

    def _find_relation(self, src: str, tgt: str, rtype: GlobalRelationType) -> Optional[GlobalRelation]:
        for r in self._relations:
            if (r.source_id == src and r.target_id == tgt and r.relation_type == rtype):
                return r
            if (r.source_id == tgt and r.target_id == src and r.relation_type == rtype):
                return r
        return None

    def _index_relation(self, relation: GlobalRelation) -> None:
        for eid in (relation.source_id, relation.target_id):
            if relation.id not in self._relation_index[eid]:
                self._relation_index[eid].append(relation.id)
