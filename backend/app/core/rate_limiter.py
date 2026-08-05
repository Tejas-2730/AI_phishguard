"""
PhishGuard – Distributed Rate Limiting
=======================================
Redis-backed fixed-window rate limiter with automatic in-memory fallback.

Architecture:
  - When Redis is reachable, rate-limit state is shared across ALL worker
    processes (true distributed limiting). A per-IP fixed-window counter is
    implemented with atomic INCR + EXPIRE so concurrent workers stay in sync
    without locks or race conditions.
  - When Redis is unavailable (local dev without Docker, test runners, or a
    transient Redis outage), the limiter transparently falls back to a
    per-process in-memory sliding-window log. The API never fails closed:
    a Redis outage degrades to per-process limiting instead of blocking
    requests.

Usage (middleware is async; the fallback path is synchronous so the
interface is async-awaitable everywhere):
    limiter = get_rate_limiter()
    if not await limiter.is_allowed(client_ip):
        return JSONResponse(status_code=429, ...)
"""

from __future__ import annotations

import time
from collections import defaultdict

from app.core.config import get_settings

settings = get_settings()

try:
    import redis.asyncio as aioredis
    REDIS_AVAILABLE = True
except ImportError:  # pragma: no cover - redis is in requirements
    aioredis = None
    REDIS_AVAILABLE = False

_log_prefix = "phishguard:ratelimit"


class InMemoryRateLimiter:
    """Per-process sliding-window log used when Redis is unreachable."""

    def __init__(self, limit: int, window: int):
        self.limit = limit
        self.window = window
        self._requests: dict[str, list[float]] = defaultdict(list)

    def is_allowed(self, ip: str) -> bool:
        now = time.time()
        window = self._requests[ip]
        self._requests[ip] = [t for t in window if now - t < self.window]
        if len(self._requests[ip]) >= self.limit:
            return False
        self._requests[ip].append(now)
        return True


class DistributedRateLimiter:
    """
    Redis fixed-window rate limiter with graceful degradation.

    The window counter key is ``phishguard:ratelimit:{ip}:{window_start}``.
    ``INCR`` atomically bumps the count, ``EXPIRE`` bounds memory usage, and
    a single pipelined round-trip keeps overhead at ~1 Redis call per
    request.

    Failure handling: on any Redis error the request is served by the
    in-memory fallback limiter, and further Redis attempts are paused for
    ``_cooldown_until`` seconds. This avoids paying a per-request socket
    connect timeout every time while Redis is down, while still re-arming
    Redis automatically once the cooldown expires.
    """

    # Seconds to keep using the fallback after a Redis failure, so a
    # downed Redis doesn't stall every request with a connect timeout.
    _COOLDOWN_SECONDS = 10.0

    def __init__(self, limit: int, window: int, redis_url: str | None = None):
        self.limit = limit
        self.window = window
        self._redis = None
        self._fallback = InMemoryRateLimiter(limit, window)
        self._cooldown_until = 0.0
        if REDIS_AVAILABLE and redis_url:
            try:
                self._redis = aioredis.from_url(
                    redis_url,
                    socket_connect_timeout=1.0,
                    socket_timeout=1.0,
                    decode_responses=True,
                )
            except Exception:  # pragma: no cover - connection errors surface at call time
                self._redis = None

    async def is_allowed(self, ip: str) -> bool:
        # Fast path: no Redis configured/importable → in-memory limiting.
        if self._redis is None:
            return self._fallback.is_allowed(ip)

        # Respect the failure cooldown: skip Redis entirely while it is
        # known to be unavailable, avoiding a 1s connect timeout per request.
        if time.time() < self._cooldown_until:
            return self._fallback.is_allowed(ip)

        try:
            now = time.time()
            # Fixed window: all requests in the current window share one key,
            # so the per-window cap (limit) is enforced across all workers.
            key = f"{_log_prefix}:{ip}:{int(now // self.window)}"
            async with self._redis.pipeline(transaction=True) as pipe:
                count, _ = await pipe.incr(key).expire(key, self.window + 1).execute()
            return int(count) <= self.limit
        except Exception:
            # Redis failure → arm the cooldown and serve via the fallback.
            self._cooldown_until = time.time() + self._COOLDOWN_SECONDS
            return self._fallback.is_allowed(ip)

    async def close(self) -> None:
        if self._redis is not None:
            try:
                await self._redis.aclose()
            except Exception:  # pragma: no cover
                pass
            self._redis = None


# Module-level singleton (mirrors the previous InMemoryRateLimiter usage).
_rate_limiter: DistributedRateLimiter | None = None


def get_rate_limiter() -> DistributedRateLimiter:
    """Return the lazily-initialized shared limiter instance."""
    global _rate_limiter
    if _rate_limiter is None:
        _rate_limiter = DistributedRateLimiter(
            limit=settings.RATE_LIMIT_PER_MINUTE,
            window=60,
            redis_url=str(settings.REDIS_URL),
        )
    return _rate_limiter


async def close_rate_limiter() -> None:
    """Release the Redis pool on application shutdown."""
    global _rate_limiter
    if _rate_limiter is not None:
        await _rate_limiter.close()
        _rate_limiter = None
