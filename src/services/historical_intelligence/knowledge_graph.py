"""
PhishGuard AI – Knowledge Graph
=================================
Part 2: Persistent Knowledge Graph.

Entities include:
  Domains, IP addresses, Certificates, Organizations,
  Registrars, Hosting Providers, ASNs, Countries,
  Technologies, Business Entities, Threat Intelligence,
  Brands, Contacts, Reviews

Relationships include:
  owns, hosts, uses, registered_by, served_by,
  shares_certificate, shares_hosting, shares_registrar,
  belongs_to, mentions, references, observed_on, detected_in

Supports efficient traversal and serialization.
"""

from __future__ import annotations

import json
import logging
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)


class EntityType(str, Enum):
    """Types of entities in the knowledge graph."""
    DOMAIN = "domain"
    IP_ADDRESS = "ip_address"
    CERTIFICATE = "certificate"
    ORGANIZATION = "organization"
    REGISTRAR = "registrar"
    HOSTING_PROVIDER = "hosting_provider"
    ASN = "asn"
    COUNTRY = "country"
    TECHNOLOGY = "technology"
    BUSINESS_ENTITY = "business_entity"
    THREAT_INTEL = "threat_intel"
    BRAND = "brand"
    CONTACT = "contact"
    REVIEW = "review"
    URL = "url"
    SSL_ISSUER = "ssl_issuer"
    NAME_SERVER = "name_server"
    ANALYTICS_ID = "analytics_id"
    JAVASCRIPT_LIB = "javascript_lib"
    CAMPAIGN = "campaign"
    SCAN = "scan"


class RelationType(str, Enum):
    """Types of relationships between entities."""
    OWNS = "owns"
    HOSTS = "hosts"
    USES = "uses"
    REGISTERED_BY = "registered_by"
    SERVED_BY = "served_by"
    SHARES_CERTIFICATE = "shares_certificate"
    SHARES_HOSTING = "shares_hosting"
    SHARES_REGISTRAR = "shares_registrar"
    BELONGS_TO = "belongs_to"
    MENTIONS = "mentions"
    REFERENCES = "references"
    OBSERVED_ON = "observed_on"
    DETECTED_IN = "detected_in"
    RESOLVES_TO = "resolves_to"
    RELATED_TO = "related_to"
    PART_OF = "part_of"
    LINKS_TO = "links_to"
    HAS_ENTITY = "has_entity"
    SAME_AS = "same_as"
    CAMPAIGN_MEMBER = "campaign_member"
    DETAILS_OF = "details_of"


@dataclass
class KnowledgeEntity:
    """A single entity in the knowledge graph."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    entity_type: EntityType = EntityType.DOMAIN
    name: str = ""
    label: str = ""
    properties: Dict[str, Any] = field(default_factory=dict)
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    times_observed: int = 1
    confidence: float = 1.0
    source: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "entity_type": self.entity_type.value,
            "name": self.name,
            "label": self.label or self.name,
            "properties": self.properties,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "times_observed": self.times_observed,
            "confidence": round(self.confidence, 3),
            "source": self.source,
        }


@dataclass
class KnowledgeRelation:
    """A relationship between two entities."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    source_id: str = ""
    target_id: str = ""
    relation_type: RelationType = RelationType.RELATED_TO
    weight: float = 1.0
    first_observed: Optional[str] = None
    last_observed: Optional[str] = None
    properties: Dict[str, Any] = field(default_factory=dict)
    confidence: float = 1.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "source": self.source_id,
            "target": self.target_id,
            "relation_type": self.relation_type.value,
            "weight": round(self.weight, 3),
            "first_observed": self.first_observed,
            "last_observed": self.last_observed,
            "properties": self.properties,
            "confidence": round(self.confidence, 3),
        }


class KnowledgeGraphEngine:
    """
    Persistent Knowledge Graph engine.

    Manages entities and relationships between them.
    Supports efficient traversal, clustering, and serialization.
    """

    def __init__(self) -> None:
        self._entities: Dict[str, KnowledgeEntity] = {}
        self._relations: List[KnowledgeRelation] = []
        self._entity_index: Dict[EntityType, Dict[str, str]] = {}  # type -> name -> id
        self._relation_index: Dict[str, List[str]] = {}  # entity_id -> relation_ids

    # ── Entity Management ───────────────────────────────────────────

    def add_entity(
        self,
        entity_type: EntityType,
        name: str,
        label: str = "",
        properties: Optional[Dict[str, Any]] = None,
        source: str = "",
        confidence: float = 1.0,
    ) -> KnowledgeEntity:
        """Add or update an entity. If an entity with the same type+name exists, update it."""
        existing_id = self._find_entity(entity_type, name)
        if existing_id:
            entity = self._entities[existing_id]
            entity.last_seen = datetime.now(timezone.utc).isoformat()
            entity.times_observed += 1
            entity.confidence = max(entity.confidence, confidence)
            if properties:
                entity.properties.update(properties or {})
            if source and not entity.source:
                entity.source = source
            return entity

        now = datetime.now(timezone.utc).isoformat()
        entity = KnowledgeEntity(
            entity_type=entity_type,
            name=name,
            label=label or name,
            properties=properties or {},
            first_seen=now,
            last_seen=now,
            times_observed=1,
            confidence=confidence,
            source=source,
        )
        self._entities[entity.id] = entity
        self._index_entity(entity)
        return entity

    def add_entity_from_data(
        self,
        entity_type: EntityType,
        name: str,
        data: Dict[str, Any],
        source: str = "",
    ) -> Optional[KnowledgeEntity]:
        """Add an entity extracted from collector data."""
        if not name:
            return None
        return self.add_entity(
            entity_type=entity_type,
            name=str(name),
            label=str(data.get("label", name)),
            properties={k: v for k, v in data.items() if k not in ("label", "name")},
            source=source or entity_type.value,
        )

    def get_entity(self, entity_id: str) -> Optional[KnowledgeEntity]:
        return self._entities.get(entity_id)

    def find_entity(self, entity_type: EntityType, name: str) -> Optional[KnowledgeEntity]:
        entity_id = self._find_entity(entity_type, name)
        if entity_id:
            return self._entities.get(entity_id)
        return None

    def get_entities_by_type(self, entity_type: EntityType) -> List[KnowledgeEntity]:
        type_index = self._entity_index.get(entity_type, {})
        return [self._entities[eid] for eid in type_index.values() if eid in self._entities]

    def get_all_entities(self) -> List[KnowledgeEntity]:
        return list(self._entities.values())

    # ── Relationship Management ─────────────────────────────────────

    def add_relation(
        self,
        source_id: str,
        target_id: str,
        relation_type: RelationType,
        weight: float = 1.0,
        properties: Optional[Dict[str, Any]] = None,
        confidence: float = 1.0,
    ) -> Optional[KnowledgeRelation]:
        """Add a relationship between two entities."""
        if source_id not in self._entities or target_id not in self._entities:
            return None

        # Check for existing relation to avoid duplicates
        existing = self._find_relation(source_id, target_id, relation_type)
        if existing:
            existing.last_observed = datetime.now(timezone.utc).isoformat()
            existing.weight = max(existing.weight, weight)
            existing.confidence = max(existing.confidence, confidence)
            if properties:
                existing.properties.update(properties)
            return existing

        now = datetime.now(timezone.utc).isoformat()
        relation = KnowledgeRelation(
            source_id=source_id,
            target_id=target_id,
            relation_type=relation_type,
            weight=weight,
            first_observed=now,
            last_observed=now,
            properties=properties or {},
            confidence=confidence,
        )
        self._relations.append(relation)
        self._index_relation(relation)
        return relation

    def get_relations_for_entity(self, entity_id: str) -> List[KnowledgeRelation]:
        """Get all relations connected to an entity."""
        relation_ids = self._relation_index.get(entity_id, [])
        return [r for r in self._relations if r.id in relation_ids]

    def get_relations_by_type(self, relation_type: RelationType) -> List[KnowledgeRelation]:
        return [r for r in self._relations if r.relation_type == relation_type]

    def get_all_relations(self) -> List[KnowledgeRelation]:
        return self._relations.copy()

    # ── Graph Traversal ─────────────────────────────────────────────

    def get_neighbors(
        self, entity_id: str, relation_type: Optional[RelationType] = None
    ) -> List[Tuple[KnowledgeEntity, KnowledgeRelation]]:
        """Get all neighboring entities and the relations connecting them."""
        neighbors: List[Tuple[KnowledgeEntity, KnowledgeRelation]] = []
        for rel in self.get_relations_for_entity(entity_id):
            if relation_type and rel.relation_type != relation_type:
                continue
            neighbor_id = rel.target_id if rel.source_id == entity_id else rel.source_id
            neighbor = self._entities.get(neighbor_id)
            if neighbor:
                neighbors.append((neighbor, rel))
        return neighbors

    def find_path(self, source_id: str, target_id: str, max_depth: int = 5) -> List[KnowledgeRelation]:
        """BFS to find a path between two entities."""
        if source_id not in self._entities or target_id not in self._entities:
            return []

        from collections import deque
        visited: Set[str] = {source_id}
        queue: deque = deque()
        queue.append((source_id, []))

        while queue:
            current, path = queue.popleft()
            if current == target_id:
                return path

            for rel in self.get_relations_for_entity(current):
                neighbor_id = rel.target_id if rel.source_id == current else rel.source_id
                if neighbor_id not in visited:
                    visited.add(neighbor_id)
                    if len(path) < max_depth:
                        queue.append((neighbor_id, path + [rel]))

        return []

    def get_connected_entities(self, entity_id: str) -> List[KnowledgeEntity]:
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
                neighbor_id = rel.target_id if rel.source_id == current else rel.source_id
                if neighbor_id not in visited:
                    queue.append(neighbor_id)

        return [self._entities[eid] for eid in visited if eid in self._entities]

    # ── Clustering ──────────────────────────────────────────────────

    def find_clusters(self, entity_type: Optional[EntityType] = None) -> List[List[KnowledgeEntity]]:
        """Find connected components (clusters) in the graph."""
        all_entities = (
            self.get_entities_by_type(entity_type) if entity_type
            else list(self._entities.keys())
        )
        entity_ids = [e.id for e in all_entities] if entity_type else list(self._entities.keys())

        visited: Set[str] = set()
        clusters: List[List[KnowledgeEntity]] = []

        for eid in entity_ids:
            if eid in visited:
                continue
            component = self.get_connected_entities(eid)
            for entity in component:
                visited.add(entity.id)
            if len(component) > 1:
                clusters.append(component)

        return clusters

    def get_domain_infrastructure(self, domain_name: str) -> Dict[str, List[KnowledgeEntity]]:
        """Get infrastructure entities associated with a domain."""
        domain_entity = self.find_entity(EntityType.DOMAIN, domain_name)
        if not domain_entity:
            return {}

        infrastructure: Dict[str, List[KnowledgeEntity]] = {}
        for neighbor, rel in self.get_neighbors(domain_entity.id):
            etype = neighbor.entity_type.value
            if etype not in infrastructure:
                infrastructure[etype] = []
            infrastructure[etype].append(neighbor)

        return infrastructure

    # ── Serialization ───────────────────────────────────────────────

    def to_dict(self) -> Dict[str, Any]:
        return {
            "entities": [e.to_dict() for e in self._entities.values()],
            "relations": [r.to_dict() for r in self._relations],
            "metadata": {
                "entity_count": len(self._entities),
                "relation_count": len(self._relations),
                "entity_types": list(set(e.entity_type.value for e in self._entities.values())),
                "relation_types": list(set(r.relation_type.value for r in self._relations)),
            },
        }

    def to_visualization(self) -> Dict[str, Any]:
        """Frontend-ready graph structure."""
        return {
            "nodes": [
                {
                    "id": e.id,
                    "label": e.label[:60],
                    "type": e.entity_type.value,
                    "confidence": e.confidence,
                    "times_observed": e.times_observed,
                }
                for e in self._entities.values()
            ],
            "edges": [
                {
                    "source": r.source_id,
                    "target": r.target_id,
                    "type": r.relation_type.value,
                    "weight": r.weight,
                    "label": r.relation_type.value.replace("_", " "),
                }
                for r in self._relations
            ],
        }

    def clear(self) -> None:
        """Clear all entities and relations."""
        self._entities.clear()
        self._relations.clear()
        self._entity_index.clear()
        self._relation_index.clear()

    def size(self) -> int:
        return len(self._entities)

    # ── Internal ────────────────────────────────────────────────────

    def _find_entity(self, entity_type: EntityType, name: str) -> Optional[str]:
        type_index = self._entity_index.get(entity_type, {})
        return type_index.get(name.lower())

    def _find_relation(
        self, source_id: str, target_id: str, relation_type: RelationType
    ) -> Optional[KnowledgeRelation]:
        for r in self._relations:
            if (r.source_id == source_id and r.target_id == target_id
                    and r.relation_type == relation_type):
                return r
            # Also check reverse direction for undirected relations
            if (r.source_id == target_id and r.target_id == source_id
                    and r.relation_type == relation_type):
                return r
        return None

    def _index_entity(self, entity: KnowledgeEntity) -> None:
        if entity.entity_type not in self._entity_index:
            self._entity_index[entity.entity_type] = {}
        self._entity_index[entity.entity_type][entity.name.lower()] = entity.id

    def _index_relation(self, relation: KnowledgeRelation) -> None:
        for eid in (relation.source_id, relation.target_id):
            if eid not in self._relation_index:
                self._relation_index[eid] = []
            if relation.id not in self._relation_index[eid]:
                self._relation_index[eid].append(relation.id)
