"""
PhishGuard AI – Multi-Agent Shared Memory
============================================
Phase 17: Maintain shared context, current investigation state,
campaign state, threat state, task state, temporary reasoning.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Set

logger = logging.getLogger(__name__)


@dataclass
class SharedContext:
    """A shared context object accessible by all agents."""
    context_id: str = ""
    context_type: str = ""  # investigation, campaign, threat, task, reasoning
    data: Dict[str, Any] = field(default_factory=dict)
    tags: List[str] = field(default_factory=list)
    ttl_seconds: int = 3600
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    readers: Set[str] = field(default_factory=set)
    writers: Set[str] = field(default_factory=set)


class SharedMemory:
    """
    Shared Memory — enables agents to share context and state.

    Maintains:
      - Shared investigation state
      - Campaign state
      - Threat state
      - Task state
      - Temporary reasoning

    Context objects auto-expire based on TTL.
    """

    def __init__(self) -> None:
        self._contexts: Dict[str, SharedContext] = {}
        self._type_index: Dict[str, Set[str]] = {}
        self._tag_index: Dict[str, Set[str]] = {}
        self._max_contexts: int = 500
        logger.info("SharedMemory initialized")

    def store(self, context: SharedContext) -> str:
        """Store a shared context object."""
        if len(self._contexts) >= self._max_contexts:
            self._evict_oldest()

        self._contexts[context.context_id] = context

        if context.context_type not in self._type_index:
            self._type_index[context.context_type] = set()
        self._type_index[context.context_type].add(context.context_id)

        for tag in context.tags:
            if tag not in self._tag_index:
                self._tag_index[tag] = set()
            self._tag_index[tag].add(context.context_id)

        return context.context_id

    def get(self, context_id: str) -> Optional[SharedContext]:
        """Get a shared context by ID. Returns None if expired."""
        context = self._contexts.get(context_id)
        if not context:
            return None
        if self._is_expired(context):
            self._delete(context_id)
            return None
        return context

    def get_by_type(self, context_type: str) -> List[SharedContext]:
        """Get all contexts of a given type."""
        ids = self._type_index.get(context_type, set())
        return [self._contexts[cid] for cid in ids if cid in self._contexts and not self._is_expired(self._contexts[cid])]

    def get_by_tag(self, tag: str) -> List[SharedContext]:
        """Get all contexts with a given tag."""
        ids = self._tag_index.get(tag, set())
        return [self._contexts[cid] for cid in ids if cid in self._contexts and not self._is_expired(self._contexts[cid])]

    def update(self, context_id: str, data: Dict[str, Any]) -> Optional[SharedContext]:
        """Update a shared context with new data."""
        context = self._contexts.get(context_id)
        if not context:
            return None
        context.data.update(data)
        context.updated_at = datetime.now(timezone.utc).isoformat()
        return context

    def _delete(self, context_id: str) -> None:
        context = self._contexts.pop(context_id, None)
        if context:
            type_set = self._type_index.get(context.context_type, set())
            type_set.discard(context_id)
            for tag in context.tags:
                tag_set = self._tag_index.get(tag, set())
                tag_set.discard(tag)

    def _is_expired(self, context: SharedContext) -> bool:
        if context.ttl_seconds <= 0:
            return False
        created = datetime.fromisoformat(context.created_at)
        return datetime.now(timezone.utc) - created > timedelta(seconds=context.ttl_seconds)

    def _evict_oldest(self) -> None:
        if not self._contexts:
            return
        oldest = min(self._contexts.values(), key=lambda c: c.updated_at)
        self._delete(oldest.context_id)

    def cleanup_expired(self) -> int:
        """Remove all expired contexts. Returns count removed."""
        expired = [cid for cid, ctx in self._contexts.items() if self._is_expired(ctx)]
        for cid in expired:
            self._delete(cid)
        return len(expired)

    def get_stats(self) -> Dict[str, Any]:
        return {
            "total_contexts": len(self._contexts),
            "by_type": {t: len(ids) for t, ids in self._type_index.items()},
            "expired_cleaned": self.cleanup_expired(),
        }
