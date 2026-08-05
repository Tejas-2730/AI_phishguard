"""
PhishGuard – Cache Manager V2
===============================
Per-module caching with configurable TTL, async support, and cache stats.

Uses IntelligenceCacheManager from cache_manager.py as the unified backend.
This file provides a convenience wrapper with module-specific TTLs.

Each module (WHOIS, SSL, DNS, HTTP, Popularity, Business, etc.)
gets its own cache namespace with an appropriate TTL.
"""

from __future__ import annotations

import hashlib
import logging
import threading
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from src.services.intelligence_v2.cache_manager import IntelligenceCacheManager

logger = logging.getLogger(__name__)


# Default TTLs in seconds for each module
DEFAULT_TTLS: Dict[str, int] = {
    "whois": 86400,        # 24 hours
    "ssl": 3600,           # 1 hour
    "dns": 1800,           # 30 minutes
    "http": 300,           # 5 minutes
    "security_headers": 300,  # 5 minutes
    "popularity": 86400,   # 24 hours
    "business": 86400,     # 24 hours
    "threat_intel": 1800,  # 30 minutes
    "evidence_quality": 300,  # 5 minutes
}

# Max entries per module
MAX_ENTRIES_PER_MODULE = 500


class CacheManagerV2:
    """
    Per-module cache manager with configurable TTL.

    Delegates to IntelligenceCacheManager (the unified cache backend)
    for all storage operations. Provides module-specific TTL defaults
    and SHA256-hashed cache keys.

    Thread-safe. Singleton pattern.

    Example:
        cache = CacheManagerV2()
        cache.set("whois", "google.com", {"registrar": "MarkMonitor"})
        data = cache.get("whois", "google.com")  # Returns dict or None
    """

    _instance = None
    _lock = threading.RLock()

    def __new__(cls) -> "CacheManagerV2":
        with cls._lock:
            if cls._instance is None:
                cls._instance = super().__new__(cls)
                cls._instance._initialized = False
            return cls._instance

    def __init__(self) -> None:
        with self._lock:
            if self._initialized:
                return
            self._initialized = True

        # Use the unified IntelligenceCacheManager as backend
        self._cache = IntelligenceCacheManager()

        logger.info(
            "CacheManagerV2 initialized with %d modules (backend: IntelligenceCacheManager)",
            len(DEFAULT_TTLS),
        )

    # ── Public API ─────────────────────────────────────────────────

    def get(self, module: str, key: str) -> Optional[Any]:
        """
        Get a cached value.

        Args:
            module: Module name (whois, ssl, dns, http, etc.)
            key: Cache key (usually domain/URL)

        Returns:
            Cached value or None if not found/expired
        """
        if not module or not key:
            return None

        cache_key = self._make_key(key)
        return self._cache.get(module, cache_key)

    def set(
        self,
        module: str,
        key: str,
        value: Any,
        ttl_seconds: Optional[int] = None,
    ) -> None:
        """
        Set a cached value.

        Args:
            module: Module name
            key: Cache key
            value: Value to cache
            ttl_seconds: TTL in seconds (defaults to module default)
        """
        if not module or not key or value is None:
            return

        cache_key = self._make_key(key)
        ttl_seconds = ttl_seconds if ttl_seconds is not None else DEFAULT_TTLS.get(module, 3600)
        ttl_hours = ttl_seconds / 3600.0
        self._cache.set(module, cache_key, value, ttl_hours=ttl_hours)

    def delete(self, module: str, key: str) -> bool:
        """
        Delete a cached entry.

        Args:
            module: Module name
            key: Cache key

        Returns:
            True if entry was found and deleted
        """
        cache_key = self._make_key(key)
        return self._cache.delete(module, cache_key)

    def clear_module(self, module: str) -> int:
        """
        Clear all entries for a module.

        Args:
            module: Module name

        Returns:
            Number of cleared entries
        """
        return self._cache.invalidate_namespace(module)

    def clear_all(self) -> int:
        """Clear all cached entries across all modules."""
        return self._cache.clear_all()

    # ── Stats & Monitoring ─────────────────────────────────────────

    def get_stats(self, module: Optional[str] = None) -> Dict[str, Any]:
        """
        Get cache statistics.

        Args:
            module: Optional module name for per-module stats

        Returns:
            Dict with cache statistics
        """
        return self._cache.get_metrics(module)

    def get_module_ttls(self) -> Dict[str, int]:
        """Get default TTLs for all modules."""
        return dict(DEFAULT_TTLS)

    # ── Internal Methods ───────────────────────────────────────────

    @staticmethod
    def _make_key(key: str) -> str:
        """Normalize a cache key via SHA256."""
        return hashlib.sha256(key.lower().encode()).hexdigest()
