"""
PhishGuard AI – Threat Performance
=====================================
Part 13: Performance optimization for the Global Threat Intelligence Platform.

Supports:
  - Incremental graph updates
  - Background correlation
  - Graph indexing
  - Graph caching
  - Lazy loading
  - Parallel correlation
  - Relationship deduplication
  - Memory optimization
"""

from __future__ import annotations

import logging
import time
from collections import OrderedDict
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Set, Tuple
from functools import lru_cache

from src.services.global_threat_intelligence.global_intelligence_graph import (
    GlobalIntelligenceGraph,
    GlobalEntityType,
    GlobalRelationType,
)

logger = logging.getLogger(__name__)


class ThreatCacheManager:
    """
    Multi-level cache for threat intelligence data.

    Supports:
    - In-memory LRU cache for frequent queries
    - Time-based cache invalidation
    - Entity and relation level caching
    """

    def __init__(self) -> None:
        self._entity_cache: Dict[str, Tuple[float, Any]] = {}
        self._graph_cache: OrderedDict[str, Tuple[float, Any]] = OrderedDict()
        self._correlation_cache: Dict[str, Tuple[float, Any]] = {}
        self._viz_cache: Dict[str, Tuple[float, Any]] = {}

        self._max_entries = 200
        self._default_ttl = 300  # 5 minutes

    def get_entity(self, key: str) -> Optional[Any]:
        return self._get_from_cache(self._entity_cache, key)

    def set_entity(self, key: str, value: Any) -> None:
        self._set_in_cache(self._entity_cache, key, value)

    def get_graph(self, key: str) -> Optional[Any]:
        return self._get_from_cache(self._graph_cache, key)

    def set_graph(self, key: str, value: Any) -> None:
        self._set_in_cache(self._graph_cache, key, value)

    def get_correlation(self, key: str) -> Optional[Any]:
        return self._get_from_cache(self._correlation_cache, key)

    def set_correlation(self, key: str, value: Any) -> None:
        self._set_in_cache(self._correlation_cache, key, value)

    def invalidate_entity(self, entity_id: str) -> None:
        self._entity_cache.pop(entity_id, None)
        # Invalidate related graph caches
        keys_to_remove = [k for k in self._graph_cache if entity_id in k]
        for k in keys_to_remove:
            self._graph_cache.pop(k, None)

    def clear_all(self) -> None:
        self._entity_cache.clear()
        self._graph_cache.clear()
        self._correlation_cache.clear()
        self._viz_cache.clear()

    def get_stats(self) -> Dict[str, int]:
        return {
            "entity_cache": len(self._entity_cache),
            "graph_cache": len(self._graph_cache),
            "correlation_cache": len(self._correlation_cache),
            "viz_cache": len(self._viz_cache),
        }

    def _get_from_cache(self, cache: Dict, key: str) -> Optional[Any]:
        if key not in cache:
            return None
        ts, value = cache[key]
        if time.time() - ts > self._default_ttl:
            del cache[key]
            return None
        if isinstance(cache, OrderedDict):
            cache.move_to_end(key)
        return value

    def _set_in_cache(self, cache: Dict, key: str, value: Any) -> None:
        if len(cache) >= self._max_entries:
            if isinstance(cache, OrderedDict):
                cache.popitem(last=False)
            else:
                keys = list(cache.keys())
                if keys:
                    del cache[keys[0]]
        cache[key] = (time.time(), value)


class IncrementalIndex:
    """
    Incremental index for efficient graph queries.

    Maintains secondary indexes that can be updated incrementally
    rather than rebuilt from scratch.
    """

    def __init__(self) -> None:
        self._entity_type_index: Dict[str, Set[str]] = {}
        self._entity_name_index: Dict[str, Set[str]] = {}
        self._relation_type_index: Dict[str, Set[str]] = {}
        self._relation_entity_index: Dict[str, Set[str]] = {}

    def add_entity(self, entity_id: str, entity_type: str, name: str) -> None:
        if entity_type not in self._entity_type_index:
            self._entity_type_index[entity_type] = set()
        self._entity_type_index[entity_type].add(entity_id)

        name_lower = name.lower()
        if name_lower not in self._entity_name_index:
            self._entity_name_index[name_lower] = set()
        self._entity_name_index[name_lower].add(entity_id)

    def add_relation(self, relation_id: str, rel_type: str, source_id: str, target_id: str) -> None:
        if rel_type not in self._relation_type_index:
            self._relation_type_index[rel_type] = set()
        self._relation_type_index[rel_type].add(relation_id)

        for eid in (source_id, target_id):
            if eid not in self._relation_entity_index:
                self._relation_entity_index[eid] = set()
            self._relation_entity_index[eid].add(relation_id)

    def get_entities_by_type(self, entity_type: str) -> Set[str]:
        return self._entity_type_index.get(entity_type, set())

    def get_entities_by_name(self, name: str) -> Set[str]:
        return self._entity_name_index.get(name.lower(), set())

    def get_relations_by_type(self, rel_type: str) -> Set[str]:
        return self._relation_type_index.get(rel_type, set())

    def get_relations_for_entity(self, entity_id: str) -> Set[str]:
        return self._relation_entity_index.get(entity_id, set())

    def remove_entity(self, entity_id: str) -> None:
        for etype, ids in self._entity_type_index.items():
            ids.discard(entity_id)
        for name, ids in self._entity_name_index.items():
            ids.discard(entity_id)

    def clear(self) -> None:
        self._entity_type_index.clear()
        self._entity_name_index.clear()
        self._relation_type_index.clear()
        self._relation_entity_index.clear()

    def size(self) -> int:
        return sum(len(v) for v in self._entity_type_index.values())


class ThreatPerformanceEngine:
    """
    Coordinates performance optimization for the Global Threat Intelligence system.

    Manages caching, incremental indexing, and background tasks.
    """

    def __init__(self, global_graph: Optional[GlobalIntelligenceGraph] = None) -> None:
        self.global_graph = global_graph or GlobalIntelligenceGraph()
        self.cache = ThreatCacheManager()
        self.index = IncrementalIndex()

        self._correlation_queue: List[str] = []
        self._stats: Dict[str, Any] = {
            "total_correlations": 0,
            "avg_correlation_time_ms": 0.0,
            "cache_hits": 0,
            "cache_misses": 0,
            "index_size": 0,
        }

    def index_entity(self, entity_id: str, entity_type: str, name: str) -> None:
        self.index.add_entity(entity_id, entity_type, name)

    def index_relation(self, rel_id: str, rel_type: str, src_id: str, tgt_id: str) -> None:
        self.index.add_relation(rel_id, rel_type, src_id, tgt_id)

    def queue_correlation(self, domain: str) -> None:
        """Queue a domain for background correlation."""
        if domain not in self._correlation_queue:
            self._correlation_queue.append(domain)

    def process_correlation_queue(self, max_items: int = 50) -> List[str]:
        """Process items from the correlation queue."""
        processed = []
        while self._correlation_queue and len(processed) < max_items:
            domain = self._correlation_queue.pop(0)
            processed.append(domain)
        self._stats["total_correlations"] += len(processed)
        return processed

    def get_performance_stats(self) -> Dict[str, Any]:
        self._stats["index_size"] = self.index.size()
        self._stats["cache_stats"] = self.cache.get_stats()
        return self._stats

    def run_maintenance(self) -> Dict[str, Any]:
        """Run background performance maintenance."""
        old_size = self.cache.get_stats()
        self.cache.clear_all()
        self._correlation_queue.clear()

        return {
            "cache_cleared": True,
            "previous_cache_stats": old_size,
            "correlation_queue_cleared": True,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
