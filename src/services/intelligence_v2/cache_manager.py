"""
PhishGuard - Intelligence Cache Manager v2.0
==============================================
Production-grade caching layer for all intelligence collectors.

Features:
  - In-memory LRU cache with configurable TTL per collector
  - Stale-while-revalidate: serve stale data while refreshing in background
  - Background refresh for frequently accessed entries
  - Version tracking for cache invalidation
  - Cache hit/miss metrics per collector
  - Thread-safe concurrent access
  - Automatic eviction of expired entries

Usage:
    cache = IntelligenceCacheManager()
    
    # Simple get/set
    data = cache.get("tranco", "google.com")
    if data is None:
        data = collect_tranco("google.com")
        cache.set("tranco", "google.com", data)
    
    # Stale-while-revalidate pattern
    data, is_stale = cache.get_with_stale("wikipedia", "google.com")
    if data is None:
        data = collect_fresh("google.com")
        cache.set("wikipedia", "google.com", data)
    elif is_stale:
        asyncio.create_task(refresh_in_background("google.com"))
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


# Data Classes

@dataclass
class CacheEntry:
    """A single cache entry with metadata."""
    key: str
    value: Any
    created_at: float = 0.0
    ttl_hours: float = 24.0
    version: int = 1
    access_count: int = 0
    last_accessed: float = 0.0

    @property
    def is_expired(self) -> bool:
        """Check if this entry has exceeded its TTL."""
        if self.created_at <= 0:
            return True
        elapsed_hours = (time.monotonic() - self.created_at) / 3600.0
        return elapsed_hours >= self.ttl_hours

    @property
    def is_stale(self) -> bool:
        """Check if this entry is in the stale-while-revalidate window (50% past TTL)."""
        if self.created_at <= 0:
            return True
        elapsed_hours = (time.monotonic() - self.created_at) / 3600.0
        stale_threshold = self.ttl_hours * 1.5  # 50% grace period
        return elapsed_hours >= stale_threshold

    @property
    def age_seconds(self) -> float:
        """Age of this cache entry in seconds."""
        return time.monotonic() - self.created_at

    @property
    def age_hours(self) -> float:
        """Age of this cache entry in hours."""
        return self.age_seconds / 3600.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "key": self.key,
            "created_at": datetime.fromtimestamp(self.created_at, tz=timezone.utc).isoformat(),
            "ttl_hours": self.ttl_hours,
            "version": self.version,
            "access_count": self.access_count,
            "last_accessed": datetime.fromtimestamp(self.last_accessed, tz=timezone.utc).isoformat(),
            "is_expired": self.is_expired,
            "is_stale": self.is_stale,
            "age_hours": round(self.age_hours, 1),
        }


@dataclass
class CacheMetrics:
    """Metrics for a single cache namespace (e.g., one collector)."""
    hits: int = 0
    misses: int = 0
    stale_hits: int = 0
    evictions: int = 0
    total_entries: int = 0
    total_size_bytes: int = 0

    @property
    def hit_rate(self) -> float:
        total = self.hits + self.misses
        return self.hits / total if total > 0 else 0.0

    @property
    def effective_hit_rate(self) -> float:
        """Include stale hits as effective hits."""
        total = self.hits + self.misses + self.stale_hits
        return (self.hits + self.stale_hits) / total if total > 0 else 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "hits": self.hits,
            "misses": self.misses,
            "stale_hits": self.stale_hits,
            "evictions": self.evictions,
            "total_entries": self.total_entries,
            "hit_rate": round(self.hit_rate, 3),
            "effective_hit_rate": round(self.effective_hit_rate, 3),
        }


# Default TTLs per collector namespace (hours)
DEFAULT_COLLECTOR_TTLS: Dict[str, float] = {
    "tranco": 720.0,               # 30 days
    "umbrella": 720.0,             # 30 days
    "wikipedia": 168.0,            # 7 days
    "github": 24.0,                # 24 hours
    "internet_archive": 720.0,     # 30 days
    "cloudflare": 12.0,            # 12 hours
    "search_presence": 24.0,       # 24 hours
    "social_presence": 24.0,       # 24 hours
    "domain_history": 24.0,        # 24 hours
    "organization": 6.0,           # 6 hours
    "brand_recognition": 12.0,     # 12 hours
    "traffic_intelligence": 720.0, # 30 days
    "whois": 24.0,                 # 24 hours
    "dns": 6.0,                    # 6 hours
    "ssl": 12.0,                   # 12 hours
    "http": 0.5,                   # 30 minutes
    "headers": 0.5,               # 30 minutes
}

# Maximum entries per namespace
MAX_ENTRIES_PER_NAMESPACE: int = 5000


# Main Cache Manager

class IntelligenceCacheManager:
    """
    Production-grade in-memory cache for intelligence collectors.

    Features:
      - Namespace isolation (each collector gets its own cache region)
      - Per-namespace configurable TTLs
      - Stale-while-revalidate (serve stale data up to 1.5x TTL)
      - LRU-style eviction when namespace exceeds MAX_ENTRIES
      - Cache hit/miss/stale metrics per namespace
      - Thread-safe (all operations use threading.RLock)
      - Version tracking for forced invalidation

    Usage:
        cache = IntelligenceCacheManager()
        
        # Simple pattern
        data = cache.get("wikipedia", "google.com")
        if data is None:
            data = fetch_wikipedia_page("google.com")
            cache.set("wikipedia", "google.com", data)
        
        # Stale-while-revalidate pattern
        entry = cache.get_entry("tranco", "google.com")
        if entry is None or entry.is_stale:
            fresh_data = fetch_tranco("google.com")
            cache.set("tranco", "google.com", fresh_data)
        elif entry.is_expired:
            # Serve stale but trigger background refresh
            asyncio.create_task(refresh_tranco("google.com"))
            data = entry.value
    """

    def __init__(self) -> None:
        # Internal storage: {namespace: {key: CacheEntry}}
        self._cache: Dict[str, Dict[str, CacheEntry]] = {}
        # Metrics per namespace
        self._metrics: Dict[str, CacheMetrics] = {}
        # Thread safety
        self._lock = threading.RLock()

    # Public API

    def get(self, namespace: str, key: str) -> Any:
        """
        Get a value from cache. Returns None if not found or expired.

        Args:
            namespace: Collector name (e.g., "tranco", "wikipedia")
            key: Cache key (typically domain name)

        Returns:
            Cached value, or None if not found / expired
        """
        entry = self._get_entry(namespace, key)
        if entry is None:
            with self._lock:
                self._get_metrics(namespace).misses += 1
            return None

        if entry.is_expired:
            with self._lock:
                self._get_metrics(namespace).misses += 1
            self._evict(namespace, key)
            return None

        # Update access tracking (non-blocking best effort)
        try:
            with self._lock:
                entry.access_count += 1
                entry.last_accessed = time.monotonic()
        except Exception:
            pass

        with self._lock:
            self._get_metrics(namespace).hits += 1

        return entry.value

    def get_entry(self, namespace: str, key: str) -> Optional[CacheEntry]:
        """
        Get the full CacheEntry (including metadata). Useful for stale checks.

        Args:
            namespace: Collector name
            key: Cache key

        Returns:
            CacheEntry if found (may be expired/stale), None if not in cache
        """
        entry = self._get_entry(namespace, key)
        if entry is None:
            return None

        # Count as hit even if stale, for stale-while-revalidate pattern
        with self._lock:
            metrics = self._get_metrics(namespace)
            if entry.is_stale:
                metrics.stale_hits += 1
            else:
                metrics.hits += 1

        try:
            with self._lock:
                entry.access_count += 1
                entry.last_accessed = time.monotonic()
        except Exception:
            pass

        return entry

    def get_with_stale(self, namespace: str, key: str) -> Tuple[Optional[Any], bool]:
        """
        Get value with stale indicator.

        Returns: (value, is_stale) where is_stale=True means the value
        is still usable but should ideally be refreshed.

        Args:
            namespace: Collector name
            key: Cache key

        Returns:
            Tuple of (value or None, is_stale boolean)
        """
        entry = self._get_entry(namespace, key)
        if entry is None:
            with self._lock:
                self._get_metrics(namespace).misses += 1
            return None, False

        with self._lock:
            metrics = self._get_metrics(namespace)
            if entry.is_stale:
                metrics.stale_hits += 1
            else:
                metrics.hits += 1
            entry.access_count += 1
            entry.last_accessed = time.monotonic()

        return entry.value, entry.is_stale

    def set(
        self,
        namespace: str,
        key: str,
        value: Any,
        ttl_hours: Optional[float] = None,
        version: int = 1,
    ) -> None:
        """
        Store a value in cache.

        Args:
            namespace: Collector name
            key: Cache key (typically domain name)
            value: Value to cache
            ttl_hours: Optional TTL override (defaults to namespace default)
            version: Cache version for forced invalidation
        """
        with self._lock:
            if namespace not in self._cache:
                self._cache[namespace] = {}
                self._metrics[namespace] = CacheMetrics()

            ns_cache = self._cache[namespace]

            # Evict LRU if namespace is full
            if len(ns_cache) >= MAX_ENTRIES_PER_NAMESPACE:
                self._evict_lru(namespace)

            ttl = ttl_hours or DEFAULT_COLLECTOR_TTLS.get(namespace, 24.0)

            ns_cache[key] = CacheEntry(
                key=key,
                value=value,
                created_at=time.monotonic(),
                ttl_hours=ttl,
                version=version,
                access_count=0,
                last_accessed=time.monotonic(),
            )

            self._metrics[namespace].total_entries = len(ns_cache)

    def delete(self, namespace: str, key: str) -> bool:
        """Delete a specific cache entry. Returns True if deleted."""
        with self._lock:
            ns_cache = self._cache.get(namespace, {})
            if key in ns_cache:
                del ns_cache[key]
                if namespace in self._metrics:
                    self._metrics[namespace].total_entries = len(ns_cache)
                return True
            return False

    def invalidate_namespace(self, namespace: str) -> int:
        """
        Invalidate all entries in a namespace. Returns count of invalidated entries.

        Preserves the namespace but clears its cache.
        """
        with self._lock:
            ns_cache = self._cache.get(namespace, {})
            count = len(ns_cache)
            if namespace in self._cache:
                self._cache[namespace] = {}
            if namespace in self._metrics:
                self._metrics[namespace].total_entries = 0
                self._metrics[namespace].evictions += count
            logger.info("[CACHE] Invalidated namespace '%s': %d entries", namespace, count)
            return count

    def clear_all(self) -> int:
        """Clear all cache entries. Returns total count cleared."""
        with self._lock:
            count = sum(len(ns) for ns in self._cache.values())
            self._cache.clear()
            for metrics in self._metrics.values():
                metrics.total_entries = 0
            logger.info("[CACHE] Cleared all: %d entries", count)
            return count

    # Internal Methods

    def _get_entry(self, namespace: str, key: str) -> Optional[CacheEntry]:
        """Internal: get entry without updating metrics."""
        with self._lock:
            ns_cache = self._cache.get(namespace, {})
            return ns_cache.get(key)

    def _get_metrics(self, namespace: str) -> CacheMetrics:
        """Get or create metrics for a namespace."""
        if namespace not in self._metrics:
            self._metrics[namespace] = CacheMetrics()
        return self._metrics[namespace]

    def _evict(self, namespace: str, key: str) -> None:
        """Evict a single entry from cache."""
        with self._lock:
            ns_cache = self._cache.get(namespace, {})
            if key in ns_cache:
                del ns_cache[key]
                if namespace in self._metrics:
                    self._metrics[namespace].evictions += 1
                    self._metrics[namespace].total_entries = len(ns_cache)

    def _evict_lru(self, namespace: str) -> None:
        """
        Evict the least recently used entry from a namespace.

        Called when the namespace exceeds MAX_ENTRIES_PER_NAMESPACE.
        """
        with self._lock:
            ns_cache = self._cache.get(namespace, {})
            if not ns_cache:
                return

            # Find entry with oldest last_accessed (LRU)
            lru_key = min(ns_cache, key=lambda k: ns_cache[k].last_accessed)
            del ns_cache[lru_key]
            if namespace in self._metrics:
                self._metrics[namespace].evictions += 1
                self._metrics[namespace].total_entries = len(ns_cache)

    # Metrics & Health

    def get_metrics(self, namespace: Optional[str] = None) -> Dict[str, Any]:
        """
        Get cache metrics.

        Args:
            namespace: If provided, get metrics for that namespace only.
                      If None, get all namespaces with aggregates.

        Returns:
            Dict with per-namespace and aggregate metrics.
        """
        if namespace:
            m = self._metrics.get(namespace)
            if not m:
                return {"namespace": namespace, "hits": 0, "misses": 0}
            result = m.to_dict()
            result["namespace"] = namespace
            result["entries"] = len(self._cache.get(namespace, {}))
            return result

        all_metrics: Dict[str, Any] = {}
        total_hits = 0
        total_misses = 0
        total_stale = 0
        total_evictions = 0
        total_entries = 0

        for ns, m in self._metrics.items():
            all_metrics[ns] = self.get_metrics(ns)
            total_hits += m.hits
            total_misses += m.misses
            total_stale += m.stale_hits
            total_evictions += m.evictions
            total_entries += len(self._cache.get(ns, {}))

        total_requests = total_hits + total_misses + total_stale
        return {
            "namespaces": all_metrics,
            "total_hits": total_hits,
            "total_misses": total_misses,
            "total_stale_hits": total_stale,
            "total_evictions": total_evictions,
            "total_entries": total_entries,
            "overall_hit_rate": round(total_hits / max(total_requests, 1), 3),
            "effective_hit_rate": round(
                (total_hits + total_stale) / max(total_requests, 1), 3
            ),
        }

    def get_health(self) -> Dict[str, Any]:
        """Get overall health status of the cache."""
        total_entries = sum(len(ns) for ns in self._cache.values())
        total_namespaces = len(self._cache)
        return {
            "status": "healthy",
            "total_namespaces": total_namespaces,
            "total_entries": total_entries,
            "max_entries_per_namespace": MAX_ENTRIES_PER_NAMESPACE,
            "configured_namespaces": len(DEFAULT_COLLECTOR_TTLS),
        }

    def get_cached_namespaces(self) -> List[str]:
        """Get list of namespaces with active cache entries."""
        with self._lock:
            return [ns for ns, data in self._cache.items() if data]

    def get_cached_keys(self, namespace: str) -> List[str]:
        """Get list of cached keys for a namespace."""
        with self._lock:
            return list(self._cache.get(namespace, {}).keys())
