"""
PhishGuard AI – Threat Security
=================================
Part 14: Security validation for the Global Threat Intelligence Platform.

Validates:
  - Graph integrity
  - Relationship consistency
  - Duplicate entities
  - Evidence poisoning resistance
  - Correlation abuse prevention
  - Confidence manipulation resistance
  - Audit logging
"""

from __future__ import annotations

import json
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

from src.services.global_threat_intelligence.global_intelligence_graph import (
    GlobalIntelligenceGraph,
    GlobalEntity,
    GlobalRelation,
    GlobalEntityType,
    GlobalRelationType,
)
from src.services.global_threat_intelligence.threat_actor_model import ThreatActorEngine, ThreatActor

logger = logging.getLogger(__name__)


@dataclass
class IntegrityCheck:
    """Result of an integrity check on the graph."""
    is_valid: bool = True
    issues: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    orphan_entities: int = 0
    dangling_relations: int = 0
    duplicate_entities: int = 0
    check_timestamp: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "is_valid": self.is_valid,
            "issues": self.issues,
            "warnings": self.warnings,
            "orphan_entities": self.orphan_entities,
            "dangling_relations": self.dangling_relations,
            "duplicate_entities": self.duplicate_entities,
            "timestamp": self.check_timestamp,
        }


@dataclass
class AuditEntry:
    """A single audit log entry."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    action: str = ""
    entity_type: str = ""
    entity_name: str = ""
    details: Dict[str, Any] = field(default_factory=dict)
    source: str = ""
    timestamp: str = ""
    confidence_before: float = 0.0
    confidence_after: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "action": self.action,
            "entity_type": self.entity_type,
            "entity_name": self.entity_name,
            "details": self.details,
            "source": self.source,
            "timestamp": self.timestamp,
        }


class ThreatSecurityEngine:
    """
    Security validation and audit logging for the Global Threat Intelligence system.

    Maintains graph integrity, prevents abuse, and provides
    comprehensive audit trails for all operations.
    """

    def __init__(self, global_graph: Optional[GlobalIntelligenceGraph] = None) -> None:
        self.global_graph = global_graph or GlobalIntelligenceGraph()
        self._audit_log: List[AuditEntry] = []
        self._confidence_threshold = 0.9  # Maximum confidence from single source
        self._max_duplicate_relations = 3  # Max relations between same entities

    def check_graph_integrity(self) -> IntegrityCheck:
        """Run comprehensive integrity checks on the global graph."""
        now = datetime.now(timezone.utc).isoformat()
        issues: List[str] = []
        warnings: List[str] = []

        entities = self.global_graph.get_all_entities()
        relations = self.global_graph.get_all_relations()
        entity_ids = {e.id for e in entities}

        # Check for dangling relations (referencing non-existent entities)
        dangling = 0
        for rel in relations:
            if rel.source_id not in entity_ids:
                dangling += 1
                if len(issues) < 5:
                    issues.append(f"Relation {rel.id}: source_id {rel.source_id} not found")
            if rel.target_id not in entity_ids:
                dangling += 1
                if len(issues) < 5:
                    issues.append(f"Relation {rel.id}: target_id {rel.target_id} not found")

        # Check for duplicate entities (same type + name)
        entity_keys: Dict[str, List[str]] = {}
        for entity in entities:
            key = f"{entity.entity_type.value}:{entity.name.lower()}"
            if key not in entity_keys:
                entity_keys[key] = []
            entity_keys[key].append(entity.id)

        duplicates = 0
        repeated_entities = [ids for ids in entity_keys.values() if len(ids) > 1]
        for ids in repeated_entities:
            duplicates += len(ids) - 1
            if len(warnings) < 5:
                conflicting = [e for e in entities if e.id in ids]
                warnings.append(
                    f"Duplicate entities: {', '.join(f'{e.name}({e.id[:8]})' for e in conflicting)}"
                )

        # Check for orphan entities (no relations)
        entities_with_relations: Set[str] = set()
        for rel in relations:
            entities_with_relations.add(rel.source_id)
            entities_with_relations.add(rel.target_id)
        orphan_count = len(entity_ids - entities_with_relations)

        # Confidence distribution check
        high_conf_entities = [e for e in entities if e.confidence > self._confidence_threshold]
        if len(high_conf_entities) > len(entities) * 0.5:
            warnings.append(
                f"More than 50% of entities have confidence > {self._confidence_threshold}"
            )

        return IntegrityCheck(
            is_valid=len(issues) == 0,
            issues=issues,
            warnings=warnings,
            orphan_entities=orphan_count,
            dangling_relations=dangling,
            duplicate_entities=duplicates,
            check_timestamp=now,
        )

    def validate_relation(self, source_id: str, target_id: str, rel_type: GlobalRelationType) -> bool:
        """Validate that a relation is safe to add."""
        if source_id == target_id:
            logger.warning("Self-relation rejected: %s -> %s", source_id, rel_type.value)
            return False

        # Check for excessive duplicate relations
        existing = self.global_graph.get_relations_for_entity(source_id)
        duplicate_count = sum(
            1 for r in existing
            if r.target_id == target_id and r.relation_type == rel_type
        )
        if duplicate_count >= self._max_duplicate_relations:
            logger.warning(
                "Excessive duplicate relations rejected: %s -> %s (%s)",
                source_id, target_id, rel_type.value,
            )
            return False

        return True

    def sanitize_confidence(
        self, confidence: float, source_count: int, source: str,
    ) -> float:
        """
        Sanitize confidence scores to prevent manipulation.

        - Single source cannot exceed threshold
        - Multiple independent sources increase confidence
        """
        capped = min(confidence, self._confidence_threshold)
        if source_count >= 3:
            capped = min(1.0, capped + 0.1)
        elif source_count >= 2:
            capped = min(0.95, capped + 0.05)
        return min(1.0, max(0.0, capped))

    def detect_abuse(self, entity_name: str, entity_type: str) -> bool:
        """Detect potential abuse patterns."""
        flood_threshold = 100
        entities = self.global_graph.get_all_entities()
        same_type = [e for e in entities if e.entity_type.value == entity_type]

        # Check for entity type flooding
        if len(same_type) > flood_threshold:
            recent = sum(
                1 for e in same_type
                if e.last_seen and (
                    datetime.fromisoformat(e.last_seen) >
                    datetime.now(timezone.utc) - timedelta(hours=1)
                )
            )
            if recent > flood_threshold * 0.5:
                logger.warning(
                    "Potential abuse: %d %s entities added in last hour",
                    recent, entity_type,
                )
                return True

        return False

    def log_audit(
        self,
        action: str,
        entity_type: str,
        entity_name: str,
        details: Optional[Dict[str, Any]] = None,
        source: str = "",
        confidence_before: float = 0.0,
        confidence_after: float = 0.0,
    ) -> AuditEntry:
        """Log an audit entry."""
        entry = AuditEntry(
            action=action,
            entity_type=entity_type,
            entity_name=entity_name,
            details=details or {},
            source=source,
            timestamp=datetime.now(timezone.utc).isoformat(),
            confidence_before=confidence_before,
            confidence_after=confidence_after,
        )
        self._audit_log.append(entry)

        # Keep only last 10000 entries
        if len(self._audit_log) > 10000:
            self._audit_log = self._audit_log[-5000:]

        return entry

    def get_audit_log(
        self, limit: int = 100, action: Optional[str] = None,
    ) -> List[AuditEntry]:
        """Get audit log entries with optional filtering."""
        entries = self._audit_log
        if action:
            entries = [e for e in entries if e.action == action]
        return entries[-limit:]

    def get_security_report(self) -> Dict[str, Any]:
        """Get a security status report."""
        integrity = self.check_graph_integrity()
        audit_count = len(self._audit_log)
        recent_entries = self._audit_log[-25:] if self._audit_log else []

        return {
            "integrity": integrity.to_dict(),
            "audit": {
                "total_entries": audit_count,
                "recent_actions": list(set(e.action for e in recent_entries)),
            },
            "security_settings": {
                "max_confidence_from_single_source": self._confidence_threshold,
                "max_duplicate_relations": self._max_duplicate_relations,
            },
        }

    @staticmethod
    def hash_entity_identity(entity_type: str, name: str) -> str:
        """Create a deterministic hash for entity identity deduplication."""
        import hashlib
        return hashlib.sha256(f"{entity_type}:{name.lower()}".encode()).hexdigest()[:16]
