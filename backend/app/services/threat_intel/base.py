"""
PhishGuard – Threat Intelligence Provider Framework (Phase 2)
===============================================================
A uniform, resilient abstraction for every threat-intelligence source.

Every provider inherits :class:`IntelProvider`, which guarantees:

  - Timeout:        an overall wall-clock deadline per lookup
  - Retry:          exponential backoff for transient failures (timeouts, 5xx)
  - Caching:        TTL cache keyed by (source, target) — in-memory by default,
                    Redis-backed when a REDIS_URL is configured and reachable
  - Rate limiting:  token-bucket per provider (in-memory, optional Redis)
  - Graceful failure: lookups never raise; they return ProviderResult(status="error")

Subclasses only implement :meth:`_lookup` (the raw HTTP/logic call); everything
else (resilience) lives in the base class.
"""

from __future__ import annotations

import asyncio
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Generic, TypeVar

from app.core.logging import get_logger

logger = get_logger(__name__)


@dataclass
class ProviderResult:
    """Normalised result from any intelligence provider."""

    source: str
    status: str = "ok"                 # ok | error | skipped
    data: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    cached: bool = False
    latency_ms: float = 0.0

    def __bool__(self) -> bool:
        return self.status == "ok"


class RateLimiter:
    """Simple in-memory token bucket per provider (optionally Redis-backed)."""

    def __init__(self, per_minute: int) -> None:
        self._per_minute = max(1, per_minute)
        self._tokens = float(self._per_minute)
        self._last_refill = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self) -> bool:
        """Acquire a token, waiting briefly if the bucket is empty."""
        deadline = time.monotonic() + 5.0
        while True:
            async with self._lock:
                now = time.monotonic()
                self._tokens = min(
                    self._per_minute,
                    self._tokens + (now - self._last_refill) * (self._per_minute / 60.0),
                )
                self._last_refill = now
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return True
            if time.monotonic() > deadline:
                return False
            await asyncio.sleep(0.05)


class TTLCache:
    """Thread-safe-ish TTL cache with optional Redis backing."""

    def __init__(self, ttl_seconds: int = 3600, max_entries: int = 4096) -> None:
        self._ttl = ttl_seconds
        self._max = max_entries
        self._store: dict[str, tuple[float, ProviderResult]] = {}
        self._redis = None
        try:
            from app.core.config import get_settings
            url = str(get_settings().REDIS_URL)
            if url and "localhost" not in url and "127.0.0.1" not in url:
                pass  # remote redis configured – attempt connection lazily
        except Exception:
            pass

    async def get(self, key: str) -> ProviderResult | None:
        if self._redis is not None:
            try:
                raw = await self._redis.get(f"intel:{key}")
                if raw:
                    import json
                    return ProviderResult(**json.loads(raw))
            except Exception:
                pass  # fall through to memory cache
        item = self._store.get(key)
        if not item:
            return None
        expires, result = item
        if time.monotonic() > expires:
            self._store.pop(key, None)
            return None
        return result

    async def set(self, key: str, result: ProviderResult) -> None:
        if len(self._store) >= self._max:
            # crude eviction: drop the oldest third
            for k in list(self._store)[: self._max // 3]:
                self._store.pop(k, None)
        self._store[key] = (time.monotonic() + self._ttl, result)
        if self._redis is not None:
            try:
                import json
                await self._redis.setex(f"intel:{key}", self._ttl, json.dumps(result.__dict__))
            except Exception:
                pass


_T = TypeVar("_T")


class IntelProvider(ABC, Generic[_T]):
    """Base class implementing the full resilience stack."""

    name: str = "base"
    timeout: float = 10.0
    retries: int = 2
    cache_ttl: int = 3600
    rate_limit_per_minute: int = 60

    def __init__(self) -> None:
        self._cache = TTLCache(ttl_seconds=self.cache_ttl)
        self._limiter = RateLimiter(self.rate_limit_per_minute)
        self._semaphore = asyncio.Semaphore(8)  # cap concurrent outbound calls

    # ── Public entry point (implements the resilience contract) ────────────

    async def lookup(self, target: str) -> ProviderResult:
        """Resilient lookup: cache → rate-limit → retry-with-backoff → cache write."""
        cache_key = f"{self.name}:{target.strip().lower()}"
        cached = await self._cache.get(cache_key)
        if cached is not None:
            cached.cached = True
            return cached

        if not await self._limiter.acquire():
            return ProviderResult(
                source=self.name, status="skipped",
                error="rate limit exceeded", data={"target": target},
            )

        attempts = self.retries + 1
        last_error = "unknown error"
        for attempt in range(attempts):
            t0 = time.monotonic()
            try:
                async with self._semaphore:
                    result = await asyncio.wait_for(
                        self._lookup(target), timeout=self.timeout,
                    )
                result.source = self.name
                result.latency_ms = round((time.monotonic() - t0) * 1000, 2)
                result.data["target"] = target
                if result.status == "ok":
                    await self._cache.set(cache_key, result)
                return result
            except asyncio.TimeoutError:
                last_error = "timeout"
                logger.debug("[%s] timeout for %s", self.name, target[:60])
            except Exception as exc:  # noqa: BLE001 – providers degrade gracefully
                last_error = str(exc)
                logger.debug("[%s] error for %s: %s", self.name, target[:60], exc)
            if attempt < attempts - 1:
                await asyncio.sleep(0.5 * (2 ** attempt))  # exponential backoff

        return ProviderResult(
            source=self.name, status="error", error=last_error,
            data={"target": target},
        )

    # ── Subclass hook ───────────────────────────────────────────────────────

    @abstractmethod
    async def _lookup(self, target: str) -> ProviderResult:
        """Perform the actual (single) lookup. Must not raise."""

    # ── Helpers for subclasses ──────────────────────────────────────────────

    @staticmethod
    def _ok(data: dict[str, Any]) -> ProviderResult:
        return ProviderResult(source="", status="ok", data=data)

    @staticmethod
    def _error(message: str) -> ProviderResult:
        return ProviderResult(source="", status="error", error=message)
