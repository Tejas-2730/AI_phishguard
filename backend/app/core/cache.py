"""
PhishGuard – Redis Cache Service
==================================
Namespaced JSON cache with TTL management, pattern invalidation, and an
automatic in-memory fallback when Redis is unreachable.

Use cases (Phase 3):
  - Threat-intelligence caching  (per-URL results, 6 h TTL)
  - ML prediction caching        (per-URL inference, configurable TTL)
  - API response caching         (dashboard aggregates, short TTL)
  - Session storage              (WebSocket session registry, TTL)

Design decisions:
  - Keys are namespaced: ``phishguard:cache:{namespace}:{key}``.
  - Values are JSON-serialised; ``None`` is never stored (a miss returns None).
  - Fail-open: any Redis error degrades to a per-process in-memory cache with
    the same TTL semantics. A Redis outage never raises into the caller.
  - ``delete_pattern`` uses SCAN (non-blocking) so invalidation stays cheap
    on large namespaces; the fallback uses prefix matching.

Usage:
    cache = get_cache()
    await cache.set("intel:google.com", data, ttl=21600)
    data = await cache.get("intel:google.com")      # dict | None
    await cache.delete_pattern("intel:*")           # invalidate namespace
"""

from __future__ import annotations

import json
import logging
import time
from typing import Any

from app.core.config import get_settings

logger = logging.getLogger(__name__)
settings = get_settings()

try:
    import redis.asyncio as aioredis
    REDIS_AVAILABLE = True
except ImportError:  # pragma: no cover - redis is in requirements
    aioredis = None
    REDIS_AVAILABLE = False

_PREFIX = "phishguard:cache"


def _key(namespace: str, *parts: str) -> str:
    """Build a namespaced cache key."""
    return f"{_PREFIX}:{namespace}:" + ":".join(str(p) for p in parts)


class _MemoryCache:
    """Per-process TTL cache used when Redis is unavailable."""

    def __init__(self) -> None:
        self._data: dict[str, tuple[float, str]] = {}

    def _get(self, key: str) -> str | None:
        item = self._data.get(key)
        if item is None:
            return None
        expires_at, value = item
        if time.time() > expires_at:
            self._data.pop(key, None)
            return None
        return value

    def _set(self, key: str, value: str, ttl: int) -> None:
        self._data[key] = (time.time() + ttl, value)

    def _delete(self, key: str) -> None:
        self._data.pop(key, None)

    def _delete_pattern(self, pattern: str) -> int:
        # Pattern like "phishguard:cache:intel:*" → prefix up to the last ":"
        prefix = pattern.rsplit(":", 1)[0] + ":"
        keys = [k for k in self._data if k.startswith(prefix)]
        for k in keys:
            self._data.pop(k, None)
        return len(keys)


class CacheService:
    """
    Namespaced JSON cache over Redis with in-memory fallback.

    All public methods are async so the interface is identical whether the
    backing store is Redis or memory.
    """

    _COOLDOWN_SECONDS = 10.0

    def __init__(self, redis_url: str | None = None) -> None:
        self._redis = None
        self._memory = _MemoryCache()
        self._cooldown_until = 0.0
        if REDIS_AVAILABLE and redis_url:
            try:
                self._redis = aioredis.from_url(
                    redis_url,
                    socket_connect_timeout=1.0,
                    socket_timeout=1.0,
                    decode_responses=True,
                )
            except Exception:  # pragma: no cover - surfaces at call time
                self._redis = None

    # ── Public API ────────────────────────────────────────────────────────

    async def get(self, namespace: str, *parts: str) -> Any | None:
        """Return the JSON-decoded value or None on miss/expiry."""
        key = _key(namespace, *parts)
        raw = await self._get_raw(key)
        if raw is None:
            return None
        try:
            return json.loads(raw)
        except (ValueError, TypeError):
            return None

    async def set(self, namespace: str, value: Any, ttl: int, *parts: str) -> None:
        """Store a JSON-serialisable value with a TTL in seconds."""
        if ttl <= 0:
            return
        key = _key(namespace, *parts)
        raw = json.dumps(value, default=str)
        await self._set_raw(key, raw, ttl)

    async def delete(self, namespace: str, *parts: str) -> None:
        """Delete a single key."""
        await self._delete_raw(_key(namespace, *parts))

    async def delete_pattern(self, namespace: str, pattern: str = "*") -> int:
        """Delete all keys matching ``phishguard:cache:{namespace}:{pattern}``."""
        full = _key(namespace, pattern)
        return await self._delete_pattern_raw(full)

    # ── Backend implementations (Redis with fail-open) ────────────────────

    async def _get_raw(self, key: str) -> str | None:
        if self._redis is None:
            return self._memory._get(key)
        if time.time() < self._cooldown_until:
            return self._memory._get(key)
        try:
            return await self._redis.get(key)
        except Exception as exc:
            logger.debug("Redis GET failed: %s", exc)
            self._cooldown_until = time.time() + self._COOLDOWN_SECONDS
            return self._memory._get(key)

    async def _set_raw(self, key: str, value: str, ttl: int) -> None:
        # Always mirror into memory so reads stay correct during Redis outages.
        self._memory._set(key, value, ttl)
        if self._redis is None:
            return
        if time.time() < self._cooldown_until:
            return
        try:
            await self._redis.set(key, value, ex=ttl)
        except Exception as exc:
            logger.debug("Redis SET failed: %s", exc)
            self._cooldown_until = time.time() + self._COOLDOWN_SECONDS

    async def _delete_raw(self, key: str) -> None:
        self._memory._delete(key)
        if self._redis is None:
            return
        if time.time() < self._cooldown_until:
            return
        try:
            await self._redis.delete(key)
        except Exception as exc:
            logger.debug("Redis DEL failed: %s", exc)
            self._cooldown_until = time.time() + self._COOLDOWN_SECONDS

    async def _delete_pattern_raw(self, pattern: str) -> int:
        memory_deleted = self._memory._delete_pattern(pattern)
        if self._redis is None:
            return memory_deleted
        if time.time() < self._cooldown_until:
            return memory_deleted
        try:
            cursor = 0
            deleted = 0
            while True:
                cursor, keys = await self._redis.scan(
                    cursor=cursor, match=pattern, count=200
                )
                if keys:
                    deleted += await self._redis.delete(*keys)
                if cursor == 0:
                    break
            return deleted
        except Exception as exc:
            logger.debug("Redis SCAN/DEL failed: %s", exc)
            self._cooldown_until = time.time() + self._COOLDOWN_SECONDS
            return memory_deleted

    async def close(self) -> None:
        if self._redis is not None:
            try:
                await self._redis.aclose()
            except Exception:  # pragma: no cover
                pass
            self._redis = None


_cache: CacheService | None = None


def get_cache() -> CacheService:
    """Return the shared cache singleton."""
    global _cache
    if _cache is None:
        _cache = CacheService(redis_url=str(settings.REDIS_URL))
    return _cache


async def close_cache() -> None:
    """Release the Redis pool on application shutdown."""
    global _cache
    if _cache is not None:
        await _cache.close()
        _cache = None


# ---------------------------------------------------------------------------
# Convenience: get-or-set helper
# ---------------------------------------------------------------------------

async def cache_get_or_set(
    namespace: str,
    key_parts: tuple[str, ...],
    producer,
    ttl: int,
) -> Any:
    """
    Return the cached value or compute it via ``producer()`` (async) and store.

    Usage:
        data = await cache_get_or_set("dashboard", (str(user.id),), load, ttl=60)
    """
    cache = get_cache()
    cached = await cache.get(namespace, *key_parts)
    if cached is not None:
        return cached
    value = await producer()
    if value is not None:
        await cache.set(namespace, value, ttl, *key_parts)
    return value
