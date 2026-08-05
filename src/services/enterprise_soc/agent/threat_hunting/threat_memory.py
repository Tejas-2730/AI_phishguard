"""
PhishGuard AI – Threat Memory
===============================
Phase 15: Persistent memory of threat behaviors, patterns, and lessons learned.

Stores anonymized threat intelligence including:
- Threat actor behavior patterns
- Infrastructure reuse patterns
- Successful hunt methodologies
- IOC evolution patterns
- Response effectiveness
- Lessons learned from investigations

Never stores secrets, passwords, tokens, or PII.
"""

from __future__ import annotations

import json
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

logger = logging.getLogger(__name__)


@dataclass
class ThreatMemoryEntry:
    """A single entry in threat memory."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    memory_type: str = ""  # actor_pattern, infra_reuse, hunt_method, ioc_evolution, response_effectiveness, lesson
    title: str = ""
    description: str = ""
    tags: List[str] = field(default_factory=list)

    # Confidence and relevance
    confidence: float = 0.5
    relevance_score: float = 0.5
    times_recalled: int = 0

    # Temporal
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    last_recalled: Optional[str] = None
    expires_at: Optional[str] = None

    # Data (anonymized)
    data: Dict[str, Any] = field(default_factory=dict)
    source: str = "autonomous"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "memory_type": self.memory_type,
            "title": self.title,
            "description": self.description,
            "tags": self.tags,
            "confidence": round(self.confidence, 3),
            "relevance_score": round(self.relevance_score, 3),
            "times_recalled": self.times_recalled,
            "created_at": self.created_at,
            "last_recalled": self.last_recalled,
            "expires_at": self.expires_at,
            "source": self.source,
        }


class ThreatMemory:
    """
    Persistent threat memory for the SOC platform.

    Stores and retrieves:
    - Threat actor behavior patterns
    - Infrastructure reuse patterns
    - Successful hunt methodologies
    - IOC evolution and clustering
    - Response effectiveness scores
    - Lessons learned
    """

    def __init__(self, max_entries: int = 10000) -> None:
        self._entries: Dict[str, ThreatMemoryEntry] = {}
        self._max_entries = max_entries
        self._index: Dict[str, List[str]] = {}  # tag -> [entry_ids]
        self._type_index: Dict[str, List[str]] = {}  # memory_type -> [entry_ids]

    def store(
        self,
        memory_type: str,
        title: str,
        description: str = "",
        tags: Optional[List[str]] = None,
        confidence: float = 0.5,
        data: Optional[Dict[str, Any]] = None,
        source: str = "autonomous",
        ttl_days: Optional[int] = None,
    ) -> ThreatMemoryEntry:
        """Store a new memory entry."""
        self._evict_if_needed()

        entry = ThreatMemoryEntry(
            memory_type=memory_type,
            title=title,
            description=description,
            tags=tags or [],
            confidence=confidence,
            data=data or {},
            source=source,
        )

        if ttl_days:
            from datetime import timedelta
            entry.expires_at = (
                datetime.now(timezone.utc) + timedelta(days=ttl_days)
            ).isoformat()

        self._entries[entry.id] = entry
        self._index_entry(entry)
        return entry

    def recall(
        self, memory_type: str, query: str = "", limit: int = 20,
    ) -> List[ThreatMemoryEntry]:
        """Recall memories matching type and query."""
        entry_ids = self._type_index.get(memory_type, [])
        results: List[ThreatMemoryEntry] = []

        query_lower = query.lower()
        for eid in entry_ids:
            entry = self._entries.get(eid)
            if not entry:
                continue
            if self._is_expired(entry):
                continue
            if query and query_lower not in entry.title.lower() and query_lower not in entry.description.lower():
                continue
            results.append(entry)

            # Update recall count
            entry.times_recalled += 1
            entry.last_recalled = datetime.now(timezone.utc).isoformat()

        results.sort(key=lambda e: e.relevance_score * e.confidence, reverse=True)
        return results[:limit]

    def recall_by_tags(
        self, tags: List[str], memory_type: str = "", limit: int = 20,
    ) -> List[ThreatMemoryEntry]:
        """Recall memories matching specified tags."""
        matched_ids: Set[str] = set()
        for tag in tags:
            for eid in self._index.get(tag, []):
                if not memory_type:
                    matched_ids.add(eid)
                elif eid in self._type_index.get(memory_type, []):
                    matched_ids.add(eid)

        results: List[ThreatMemoryEntry] = []
        for eid in matched_ids:
            entry = self._entries.get(eid)
            if entry and not self._is_expired(entry):
                results.append(entry)

        results.sort(key=lambda e: e.relevance_score * e.confidence, reverse=True)
        return results[:limit]

    def get_entry(self, entry_id: str) -> Optional[ThreatMemoryEntry]:
        entry = self._entries.get(entry_id)
        if entry and not self._is_expired(entry):
            entry.times_recalled += 1
            entry.last_recalled = datetime.now(timezone.utc).isoformat()
        return entry

    def update_relevance(self, entry_id: str, delta: float) -> bool:
        """Update the relevance score of a memory."""
        entry = self._entries.get(entry_id)
        if not entry:
            return False
        entry.relevance_score = max(0.0, min(1.0, entry.relevance_score + delta))
        return True

    def forget(self, entry_id: str) -> bool:
        """Remove a memory entry."""
        entry = self._entries.pop(entry_id, None)
        if entry:
            self._deindex_entry(entry)
            return True
        return False

    def get_stats(self) -> Dict[str, Any]:
        """Get statistics about threat memory."""
        now = datetime.now(timezone.utc)
        active = sum(1 for e in self._entries.values() if not self._is_expired(e))
        expired = sum(1 for e in self._entries.values() if self._is_expired(e))

        type_counts: Dict[str, int] = {}
        for e in self._entries.values():
            type_counts[e.memory_type] = type_counts.get(e.memory_type, 0) + 1

        return {
            "total_entries": len(self._entries),
            "active_entries": active,
            "expired_entries": expired,
            "entries_by_type": type_counts,
            "unique_tags": len(self._index),
            "most_recalled": sorted(
                [e.to_dict() for e in self._entries.values()],
                key=lambda e: e["times_recalled"],
                reverse=True,
            )[:5],
        }

    def cleanup_expired(self) -> int:
        """Remove expired entries."""
        expired_ids = [
            eid for eid, entry in self._entries.items()
            if self._is_expired(entry)
        ]
        for eid in expired_ids:
            entry = self._entries.pop(eid, None)
            if entry:
                self._deindex_entry(entry)
        return len(expired_ids)

    # ── Internal ───────────────────────────────────────────────────────────

    def _index_entry(self, entry: ThreatMemoryEntry) -> None:
        for tag in entry.tags:
            if tag not in self._index:
                self._index[tag] = []
            self._index[tag].append(entry.id)

        mtype = entry.memory_type
        if mtype not in self._type_index:
            self._type_index[mtype] = []
        self._type_index[mtype].append(entry.id)

    def _deindex_entry(self, entry: ThreatMemoryEntry) -> None:
        for tag in entry.tags:
            if tag in self._index:
                self._index[tag] = [eid for eid in self._index[tag] if eid != entry.id]
        mtype = entry.memory_type
        if mtype in self._type_index:
            self._type_index[mtype] = [eid for eid in self._type_index[mtype] if eid != entry.id]

    def _evict_if_needed(self) -> None:
        if len(self._entries) >= self._max_entries:
            sorted_entries = sorted(
                self._entries.values(),
                key=lambda e: e.relevance_score * e.confidence,
            )
            self.forget(sorted_entries[0].id)

    @staticmethod
    def _is_expired(entry: ThreatMemoryEntry) -> bool:
        if not entry.expires_at:
            return False
        return datetime.fromisoformat(entry.expires_at) < datetime.now(timezone.utc)
