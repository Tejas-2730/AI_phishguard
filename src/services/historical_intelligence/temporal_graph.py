"""
PhishGuard AI – Temporal Graph
================================
Part 3: Every entity becomes time-aware.

Tracks:
  - First Seen, Last Seen
  - Times Observed
  - Changes
  - Confidence Trend, Risk Trend, Trust Trend
  - Relationship History
  - Historical graph traversal
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from src.services.historical_intelligence.knowledge_graph import (
    KnowledgeGraphEngine,
    KnowledgeEntity,
    KnowledgeRelation,
    EntityType,
    RelationType,
)

logger = logging.getLogger(__name__)


@dataclass
class TimeAwareEntity:
    """An entity with temporal tracking metadata."""
    entity_id: str
    entity_type: EntityType
    name: str
    first_seen: datetime
    last_seen: datetime
    times_observed: int
    observations: List[Dict[str, Any]] = field(default_factory=list)
    changes: List[Dict[str, Any]] = field(default_factory=list)
    confidence_scores: List[Tuple[datetime, float]] = field(default_factory=list)
    risk_scores: List[Tuple[datetime, float]] = field(default_factory=list)
    trust_scores: List[Tuple[datetime, float]] = field(default_factory=list)


@dataclass
class TemporalEntity:
    """Temporal metadata wrapped around a KnowledgeEntity."""
    entity: KnowledgeEntity
    first_seen: datetime
    last_seen: datetime
    times_observed: int
    change_count: int = 0
    confidence_trend: str = "stable"
    risk_trend: str = "stable"
    trust_trend: str = "stable"
    relationship_changes: int = 0


@dataclass
class TemporalRelation:
    """A relationship with temporal tracking."""
    source_id: str
    target_id: str
    relation_type: RelationType
    first_observed: datetime
    last_observed: datetime
    times_observed: int
    is_active: bool = True


class TemporalGraphEngine:
    """
    Time-aware extension of the Knowledge Graph.

    Tracks how entities and relationships evolve over time,
    and supports historical graph traversal.
    """

    def __init__(self, knowledge_graph: Optional[KnowledgeGraphEngine] = None) -> None:
        self.knowledge_graph = knowledge_graph or KnowledgeGraphEngine()
        self._temporal_entities: Dict[str, TemporalEntity] = {}
        self._entity_history: Dict[str, List[Dict[str, Any]]] = {}
        self._relation_history: Dict[str, List[Dict[str, Any]]] = {}
        self._trend_cache: Dict[str, Dict[str, float]] = {}

    def observe_entity(
        self,
        entity: KnowledgeEntity,
        timestamp: Optional[datetime] = None,
    ) -> TemporalEntity:
        """Record an observation of an entity at a point in time."""
        now = timestamp or datetime.now(timezone.utc)
        if entity.id in self._temporal_entities:
            temp = self._temporal_entities[entity.id]
            if now > temp.last_seen:
                temp.last_seen = now
            temp.times_observed += 1
            # Record the observation
            if entity.id not in self._entity_history:
                self._entity_history[entity.id] = []
            self._entity_history[entity.id].append({
                "timestamp": now.isoformat(),
                "confidence": entity.confidence,
                "properties": entity.properties.copy(),
            })
            return temp

        temp = TemporalEntity(
            entity=entity,
            first_seen=now,
            last_seen=now,
            times_observed=1,
        )
        self._temporal_entities[entity.id] = temp
        self._entity_history[entity.id] = [{
            "timestamp": now.isoformat(),
            "confidence": entity.confidence,
            "properties": entity.properties.copy(),
        }]
        return temp

    def observe_relation(
        self,
        source_id: str,
        target_id: str,
        relation_type: RelationType,
        timestamp: Optional[datetime] = None,
    ) -> TemporalRelation:
        """Record an observation of a relationship."""
        now = timestamp or datetime.now(timezone.utc)
        rel_key = self._relation_key(source_id, target_id, relation_type)
        if rel_key in self._relation_history:
            self._relation_history[rel_key].append({
                "timestamp": now.isoformat(),
                "active": True,
            })
        else:
            self._relation_history[rel_key] = [{
                "timestamp": now.isoformat(),
                "active": True,
            }]

        return TemporalRelation(
            source_id=source_id,
            target_id=target_id,
            relation_type=relation_type,
            first_observed=now,
            last_observed=now,
            times_observed=1,
        )

    # ── Trend Computation ───────────────────────────────────────────

    def compute_confidence_trend(self, entity_id: str) -> str:
        """Compute the confidence trend for an entity."""
        history = self._entity_history.get(entity_id, [])
        if len(history) < 2:
            return "stable"
        return self._compute_trend_direction(
            [h["confidence"] for h in history if "confidence" in h]
        )

    def compute_trust_trend(self, entity_id: str, trust_scores: List[float]) -> str:
        """Compute trust score trend."""
        if len(trust_scores) < 2:
            return "stable"
        return self._compute_trend_direction(trust_scores)

    def compute_risk_trend(self, entity_id: str, risk_scores: List[float]) -> str:
        """Compute risk score trend."""
        if len(risk_scores) < 2:
            return "stable"
        return self._compute_trend_direction(risk_scores)

    def get_temporal_entity(self, entity_id: str) -> Optional[TemporalEntity]:
        return self._temporal_entities.get(entity_id)

    def get_entity_history(self, entity_id: str) -> List[Dict[str, Any]]:
        return self._entity_history.get(entity_id, [])

    def get_entity_history_in_range(
        self, entity_id: str, start: datetime, end: datetime
    ) -> List[Dict[str, Any]]:
        """Get entity history within a time range."""
        return [
            h for h in self._entity_history.get(entity_id, [])
            if start.isoformat() <= h.get("timestamp", "") <= end.isoformat()
        ]

    def get_entities_with_changes(self, min_changes: int = 1) -> List[str]:
        """Get entity IDs that have experienced changes."""
        return [
            eid for eid, history in self._entity_history.items()
            if len(history) > min_changes
        ]

    # ── Historical Graph Traversal ──────────────────────────────────

    def get_graph_at_time(
        self,
        timestamp: datetime,
    ) -> KnowledgeGraphEngine:
        """Reconstruct the knowledge graph as it appeared at a specific time."""
        snapshot = KnowledgeGraphEngine()
        for entity_id, temp_entity in self._temporal_entities.items():
            if temp_entity.first_seen <= timestamp:
                history = self._entity_history.get(entity_id, [])
                # Find the closest observation before or at the timestamp
                closest = None
                for obs in history:
                    obs_time = datetime.fromisoformat(obs["timestamp"])
                    if obs_time <= timestamp:
                        closest = obs
                if closest:
                    entity = temp_entity.entity
                    snapshot.add_entity(
                        entity_type=entity.entity_type,
                        name=entity.name,
                        label=entity.label,
                        properties=closest.get("properties", entity.properties),
                        source=entity.source,
                        confidence=closest.get("confidence", entity.confidence),
                    )
                else:
                    snapshot.add_entity(
                        entity_type=temp_entity.entity.entity_type,
                        name=temp_entity.entity.name,
                        label=temp_entity.entity.label,
                        properties=temp_entity.entity.properties,
                        source=temp_entity.entity.source,
                        confidence=temp_entity.entity.confidence,
                    )
        return snapshot

    def get_entity_at_time(
        self, entity_id: str, timestamp: datetime
    ) -> Optional[KnowledgeEntity]:
        """Get the state of an entity at a specific time."""
        temp = self._temporal_entities.get(entity_id)
        if not temp or temp.first_seen > timestamp:
            return None

        history = self._entity_history.get(entity_id, [])
        closest = None
        for obs in history:
            obs_time = datetime.fromisoformat(obs["timestamp"])
            if obs_time <= timestamp:
                closest = obs

        if closest:
            entity = temp.entity
            entity.properties = closest.get("properties", entity.properties)
            entity.confidence = closest.get("confidence", entity.confidence)
        return temp.entity

    def get_relationship_history(
        self, source_id: str, target_id: str, relation_type: RelationType
    ) -> List[Dict[str, Any]]:
        """Get the history of a specific relationship."""
        rel_key = self._relation_key(source_id, target_id, relation_type)
        return self._relation_history.get(rel_key, [])

    def detect_relationship_changes(self, entity_id: str) -> List[Dict[str, Any]]:
        """Detect when relationships for an entity changed."""
        changes = []
        for rel_key, history in self._relation_history.items():
            if entity_id in rel_key and len(history) > 1:
                changes.append({
                    "relationship_key": rel_key,
                    "times_changed": len(history),
                    "first_seen": history[0]["timestamp"],
                    "last_seen": history[-1]["timestamp"],
                })
        return changes

    # ── Snapshot Management ─────────────────────────────────────────

    def create_snapshot(
        self, timestamp: Optional[datetime] = None
    ) -> Dict[str, Any]:
        """Create a complete snapshot of the temporal graph."""
        now = timestamp or datetime.now(timezone.utc)
        return {
            "timestamp": now.isoformat(),
            "entity_count": len(self._temporal_entities),
            "entities": [
                {
                    "id": eid,
                    "type": te.entity.entity_type.value,
                    "name": te.entity.name,
                    "first_seen": te.first_seen.isoformat(),
                    "last_seen": te.last_seen.isoformat(),
                    "times_observed": te.times_observed,
                    "confidence_trend": self.compute_confidence_trend(eid),
                }
                for eid, te in self._temporal_entities.items()
            ],
            "relationship_count": sum(len(h) for h in self._relation_history.values()),
        }

    def clear(self) -> None:
        """Clear all temporal data."""
        self._temporal_entities.clear()
        self._entity_history.clear()
        self._relation_history.clear()
        self._trend_cache.clear()

    # ── Internal ────────────────────────────────────────────────────

    @staticmethod
    def _relation_key(source_id: str, target_id: str, relation_type: RelationType) -> str:
        return f"{source_id}:{target_id}:{relation_type.value}"

    @staticmethod
    def _compute_trend_direction(values: List[float]) -> str:
        """Compute trend direction from a series of values."""
        if len(values) < 2:
            return "stable"
        first_half = sum(values[:len(values)//2]) / max(len(values[:len(values)//2]), 1)
        second_half = sum(values[len(values)//2:]) / max(len(values[len(values)//2:]), 1)
        diff = second_half - first_half
        threshold = 0.05 * max(abs(v) for v in values) if values else 0.01
        if diff > threshold:
            return "increasing"
        elif diff < -threshold:
            return "decreasing"
        return "stable"
