"""
PhishGuard AI – Performance
=============================
Part 14: Performance optimization for historical queries.

Supports:
  - Indexes
  - Caching
  - Graph traversal optimization
  - Incremental updates
  - Background graph maintenance
"""

from __future__ import annotations

import json
import logging
import time
from collections import OrderedDict
from datetime import datetime, timezone, timedelta
from functools import lru_cache
from typing import Any, Dict, List, Optional, Tuple, Callable

from src.services.historical_intelligence.historical_db import (
    ScanRecord,
    HistoricalScan,
    HistoricalScanStore,
)
from src.services.historical_intelligence.knowledge_graph import KnowledgeGraphEngine

logger = logging.getLogger(__name__)


class LRUCache:
    """Simple LRU cache for historical query results."""

    def __init__(self, max_size: int = 100, ttl_seconds: int = 300) -> None:
        self._cache: OrderedDict[str, Tuple[float, Any]] = OrderedDict()
        self.max_size = max_size
        self.ttl_seconds = ttl_seconds

    def get(self, key: str) -> Optional[Any]:
        if key not in self._cache:
            return None
        timestamp, value = self._cache[key]
        if time.time() - timestamp > self.ttl_seconds:
            del self._cache[key]
            return None
        # Move to end (most recently used)
        self._cache.move_to_end(key)
        return value

    def set(self, key: str, value: Any) -> None:
        if len(self._cache) >= self.max_size:
            self._cache.popitem(last=False)
        self._cache[key] = (time.time(), value)

    def invalidate(self, key: str) -> None:
        self._cache.pop(key, None)

    def invalidate_pattern(self, pattern: str) -> None:
        keys_to_delete = [k for k in self._cache if pattern in k]
        for k in keys_to_delete:
            del self._cache[k]

    def clear(self) -> None:
        self._cache.clear()

    @property
    def size(self) -> int:
        return len(self._cache)


class IndexManager:
    """
    Manages database indexes for efficient historical queries.

    NOTE: In production, these would be managed via Alembic migrations.
    This class provides the index definitions and helper methods.
    """

    # Required indexes for historical_scans table
    REQUIRED_INDEXES = [
        "ix_historical_scans_domain",
        "ix_historical_scans_url",
        "ix_historical_scans_timestamp",
        "ix_historical_scans_trust_score",
        "ix_historical_scans_domain_timestamp",
        "ix_historical_scans_final_verdict",
    ]

    # Composite indexes for common query patterns
    COMPOSITE_INDEXES = [
        ("domain", "scan_timestamp", "trust_score"),
        ("domain", "final_verdict"),
        ("final_verdict", "trust_score"),
        ("scan_timestamp", "trust_score"),
    ]

    @staticmethod
    def get_optimization_suggestions() -> List[str]:
        """Get index optimization suggestions."""
        return [
            "Ensure all required indexes are created on historical_scans table",
            "Consider partial indexes for active domains (scanned in last 30 days)",
            "Use composite indexes for common query patterns",
            "Consider BRIN indexes for timestamp columns in very large tables",
        ]

    @staticmethod
    def monitor_query_performance(
        store: HistoricalScanStore,
        sample_queries: List[Tuple[str, Dict]],
    ) -> Dict[str, Any]:
        """Monitor performance of sample queries."""
        results = []
        for query_name, params in sample_queries:
            start = time.time()
            try:
                if query_name == "get_scans_for_domain":
                    store.get_scans_for_domain(**params)
                elif query_name == "get_scans_in_time_range":
                    start_dt = params.get("start", datetime.now(timezone.utc) - timedelta(days=30))
                    end_dt = params.get("end", datetime.now(timezone.utc))
                    store.get_scans_in_time_range(start_dt, end_dt)
                elif query_name == "count_scans":
                    store.count_scans()
            except Exception as e:
                logger.warning("Query %s failed: %s", query_name, e)
            elapsed = (time.time() - start) * 1000
            results.append({
                "query": query_name,
                "params": params,
                "duration_ms": round(elapsed, 2),
            })
        return {"query_results": results}


class CacheManager:
    """
    Multi-level cache for historical intelligence.

    Supports:
    - In-memory LRU cache for fast query results
    - Query result caching
    - Graph computation caching
    - Automatic invalidation
    """

    def __init__(self) -> None:
        self.domain_scans = LRUCache(max_size=200, ttl_seconds=60)
        self.domain_summaries = LRUCache(max_size=100, ttl_seconds=300)
        self.graph_snapshots = LRUCache(max_size=50, ttl_seconds=600)
        self.timeline_cache = LRUCache(max_size=50, ttl_seconds=120)
        self.forecast_cache = LRUCache(max_size=50, ttl_seconds=600)
        self.search_cache = LRUCache(max_size=100, ttl_seconds=60)

    def get_cached_scans(self, domain: str) -> Optional[List[ScanRecord]]:
        return self.domain_scans.get(domain)

    def set_cached_scans(self, domain: str, scans: List[ScanRecord]) -> None:
        self.domain_scans.set(domain, scans)

    def invalidate_domain(self, domain: str) -> None:
        """Invalidate all caches for a domain."""
        self.domain_scans.invalidate(domain)
        self.domain_summaries.invalidate(domain)
        self.timeline_cache.invalidate(domain)
        self.forecast_cache.invalidate(domain)

    def clear_all(self) -> None:
        """Clear all caches."""
        self.domain_scans.clear()
        self.domain_summaries.clear()
        self.graph_snapshots.clear()
        self.timeline_cache.clear()
        self.forecast_cache.clear()
        self.search_cache.clear()


class HistoricalPerformanceEngine:
    """
    Coordinates performance optimization for the historical intelligence system.

    Manages:
    - Cache warming
    - Index maintenance
    - Query optimization
    - Background maintenance tasks
    """

    def __init__(
        self,
        scan_store: Optional[HistoricalScanStore] = None,
        cache_manager: Optional[CacheManager] = None,
    ) -> None:
        self.scan_store = scan_store
        self.cache = cache_manager or CacheManager()

    def warm_domain_cache(self, domain: str) -> None:
        """Pre-load and cache data for a domain."""
        if not self.scan_store:
            return
        scans = self.scan_store.get_scans_for_domain(domain, limit=100)
        self.cache.set_cached_scans(domain, scans)
        logger.debug("Warmed cache for domain %s (%d scans)", domain, len(scans))

    def warm_popular_domains(self, limit: int = 50) -> None:
        """Warm cache for most-scanned domains."""
        if not self.scan_store:
            return
        domains = self.scan_store.get_domains_with_multiple_scans(min_scans=2)
        for domain in domains[:limit]:
            self.warm_domain_cache(domain)

    def run_maintenance(self) -> Dict[str, Any]:
        """Run background maintenance tasks."""
        results = {"tasks": []}

        # Cache cleanup (handled automatically by LRU eviction)
        self.cache.clear_all()
        results["tasks"].append({
            "task": "cache_clear",
            "status": "completed",
        })

        # Performance stats
        results["stats"] = {
            "domain_scans_cache_size": self.cache.domain_scans.size,
            "domain_summaries_cache_size": self.cache.domain_summaries.size,
            "timeline_cache_size": self.cache.timeline_cache.size,
        }

        return results

    def get_optimization_report(self) -> Dict[str, Any]:
        """Get a report of optimization status."""
        return {
            "cache_stats": {
                "domain_scans": self.cache.domain_scans.size,
                "domain_summaries": self.cache.domain_summaries.size,
                "graph_snapshots": self.cache.graph_snapshots.size,
                "timeline": self.cache.timeline_cache.size,
                "forecasts": self.forecast_cache.size,
                "search": self.search_cache.size,
            },
            "index_suggestions": IndexManager.get_optimization_suggestions(),
            "recommendations": [
                "Increase cache TTL for frequently queried domains",
                "Schedule cache warming during low-traffic periods",
                "Monitor cache hit rates and adjust sizes accordingly",
            ],
        }

    @property
    def forecast_cache(self) -> LRUCache:
        return self.cache.forecast_cache
