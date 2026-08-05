"""
PhishGuard AI – Graph Memory
==============================
Phase 15: Persistence and snapshot management for the Cyber Knowledge Graph.

Manages snapshots, checkpoints, and serialization of the knowledge graph
state for recovery, analysis, and historical comparison.
"""

from __future__ import annotations

import json
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.threat_hunting.knowledge_models import (
    SOCKnowledgeType,
    KnowledgeNode,
    KnowledgeRelationship,
)

logger = logging.getLogger(__name__)


@dataclass
class GraphSnapshot:
    """A snapshot of the knowledge graph at a point in time."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    node_count: int = 0
    relationship_count: int = 0
    nodes: List[Dict[str, Any]] = field(default_factory=list)
    relationships: List[Dict[str, Any]] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "node_count": self.node_count,
            "relationship_count": self.relationship_count,
            "nodes": self.nodes,
            "relationships": self.relationships,
            "metadata": self.metadata,
        }


class GraphMemory:
    """
    Persistent memory for the Cyber Knowledge Graph.

    Manages:
    - Graph snapshots at configurable intervals
    - Entity change tracking
    - Growth metrics over time
    """

    def __init__(self, knowledge_graph: Any = None) -> None:
        self.knowledge_graph = knowledge_graph
        self._snapshots: Dict[str, GraphSnapshot] = {}
        self._change_log: List[Dict[str, Any]] = []
        self._peak_node_count = 0
        self._peak_rel_count = 0

    def create_snapshot(self, label: str = "") -> GraphSnapshot:
        """Create a snapshot of the current graph state."""
        if not self.knowledge_graph:
            snapshot = GraphSnapshot(
                metadata={"label": label, "error": "No graph instance"},
            )
            self._snapshots[snapshot.id] = snapshot
            return snapshot

        all_nodes = self.knowledge_graph.get_all_nodes()
        all_rels = self.knowledge_graph.get_all_relationships()

        snapshot = GraphSnapshot(
            node_count=len(all_nodes),
            relationship_count=len(all_rels),
            nodes=[n.to_dict() for n in all_nodes],
            relationships=[r.to_dict() for r in all_rels],
            metadata={
                "label": label,
                "node_types": list(set(n.entity_type.value for n in all_nodes)),
                "relation_types": list(set(r.relation_type.value for r in all_rels)),
            },
        )

        self._snapshots[snapshot.id] = snapshot
        self._peak_node_count = max(self._peak_node_count, len(all_nodes))
        self._peak_rel_count = max(self._peak_rel_count, len(all_rels))

        return snapshot

    def get_snapshot(self, snapshot_id: str) -> Optional[GraphSnapshot]:
        return self._snapshots.get(snapshot_id)

    def list_snapshots(self, limit: int = 10) -> List[GraphSnapshot]:
        snapshots = sorted(
            self._snapshots.values(),
            key=lambda s: s.timestamp,
            reverse=True,
        )
        return snapshots[:limit]

    def compare_snapshots(
        self, snapshot_a_id: str, snapshot_b_id: str,
    ) -> Dict[str, Any]:
        """Compare two snapshots and return differences."""
        snap_a = self._snapshots.get(snapshot_a_id)
        snap_b = self._snapshots.get(snapshot_b_id)
        if not snap_a or not snap_b:
            return {"error": "Snapshot not found"}

        nodes_a = {n["id"]: n for n in snap_a.nodes}
        nodes_b = {n["id"]: n for n in snap_b.nodes}

        added = [n for nid, n in nodes_b.items() if nid not in nodes_a]
        removed = [n for nid, n in nodes_a.items() if nid not in nodes_b]

        rels_a = {(r["source"], r["target"], r["relation_type"]): r for r in snap_a.relationships}
        rels_b = {(r["source"], r["target"], r["relation_type"]): r for r in snap_b.relationships}

        rel_added = [r for key, r in rels_b.items() if key not in rels_a]
        rel_removed = [r for key, r in rels_a.items() if key not in rels_b]

        return {
            "snapshot_a": {"id": snap_a.id, "timestamp": snap_a.timestamp},
            "snapshot_b": {"id": snap_b.id, "timestamp": snap_b.timestamp},
            "nodes_added": len(added),
            "nodes_removed": len(removed),
            "relationships_added": len(rel_added),
            "relationships_removed": len(rel_removed),
            "added_nodes": added[:20],
            "added_relationships": rel_added[:20],
        }

    def record_change(self, change_type: str, entity_type: str, entity_name: str, details: Optional[Dict[str, Any]] = None) -> None:
        """Record a change to the graph."""
        self._change_log.append({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "change_type": change_type,
            "entity_type": entity_type,
            "entity_name": entity_name,
            "details": details or {},
        })

    def get_growth_metrics(self) -> Dict[str, Any]:
        """Get graph growth metrics over time."""
        snapshots = sorted(
            self._snapshots.values(),
            key=lambda s: s.timestamp,
        )

        if len(snapshots) < 2:
            return {
                "current_nodes": snapshots[-1].node_count if snapshots else 0,
                "current_relationships": snapshots[-1].relationship_count if snapshots else 0,
                "peak_nodes": self._peak_node_count,
                "peak_relationships": self._peak_rel_count,
                "total_changes": len(self._change_log),
                "growth_data_points": len(snapshots),
            }

        first = snapshots[0]
        last = snapshots[-1]
        time_delta = (
            datetime.fromisoformat(last.timestamp) -
            datetime.fromisoformat(first.timestamp)
        )
        hours_diff = max(time_delta.total_seconds() / 3600, 1)

        node_growth_rate = (last.node_count - first.node_count) / hours_diff
        rel_growth_rate = (last.relationship_count - first.relationship_count) / hours_diff

        return {
            "current_nodes": last.node_count,
            "current_relationships": last.relationship_count,
            "peak_nodes": self._peak_node_count,
            "peak_relationships": self._peak_rel_count,
            "node_growth_rate_per_hour": round(node_growth_rate, 2),
            "relationship_growth_rate_per_hour": round(rel_growth_rate, 2),
            "first_snapshot": first.timestamp,
            "last_snapshot": last.timestamp,
            "total_changes": len(self._change_log),
            "growth_data_points": len(snapshots),
        }

    def clear(self) -> None:
        self._snapshots.clear()
        self._change_log.clear()
        self._peak_node_count = 0
        self._peak_rel_count = 0
