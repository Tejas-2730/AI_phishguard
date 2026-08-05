"""
PhishGuard – Distributed Rate Limiter Tests
=============================================
Verifies the three distinct behaviors of the Redis-backed rate limiter:

  1. In-memory fallback window cap (no Redis configured) – the first N
     requests pass, the next are blocked until the window rolls.
  2. Cooldown skip – after a Redis failure, requests are served by the
     fallback without touching Redis for the cooldown duration.
  3. Redis re-arm after cooldown – Redis is attempted again once the
     cooldown expires.

The redis pipeline is mocked with an AsyncMock so ``async with`` and
``await ...execute()`` behave like the real client. No real Redis
connection is ever created (``redis_url=None`` + mock assignment).
"""

from __future__ import annotations

import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.core.rate_limiter import (
    DistributedRateLimiter,
    get_rate_limiter,
    close_rate_limiter,
)
from app.core import rate_limiter as rate_limiter_module


def _fake_redis(execute_side_effect=None, execute_return=None):
    """
    Build a redis.asyncio client mock whose pipeline mirrors the real API:

      - ``pipeline()`` returns the pipeline object synchronously (chaining).
      - ``incr()`` / ``expire()`` return the pipeline (for chaining).
      - ``execute()`` is awaitable and returns the configured value(s).
      - ``async with pipeline`` enters/exits cleanly.
    """
    redis = AsyncMock()
    pipeline = MagicMock()
    # The real redis.asyncio client returns the pipeline object synchronously
    # from pipeline() (only __aenter__ is awaited). Using an AsyncMock for
    # pipeline() would return a coroutine that `async with` can never await.
    redis.pipeline = MagicMock(return_value=pipeline)
    pipeline.incr.return_value = pipeline
    pipeline.expire.return_value = pipeline
    pipeline.execute = AsyncMock(
        side_effect=execute_side_effect,
        return_value=execute_return,
    )
    pipeline.__aenter__ = AsyncMock(return_value=pipeline)
    pipeline.__aexit__ = AsyncMock(return_value=False)
    return redis


class TestFallbackWindowCap:
    """Fixed-window cap enforced by the in-memory fallback."""

    @pytest.mark.asyncio
    async def test_allows_up_to_limit_then_blocks(self):
        limiter = DistributedRateLimiter(limit=3, window=60, redis_url=None)
        results = [await limiter.is_allowed("1.2.3.4") for _ in range(5)]
        assert results == [True, True, True, False, False]
        await limiter.close()

    @pytest.mark.asyncio
    async def test_window_rolls_after_expiry(self):
        limiter = DistributedRateLimiter(limit=1, window=60, redis_url=None)
        assert await limiter.is_allowed("ip-a") is True
        assert await limiter.is_allowed("ip-a") is False
        # Simulate the window elapsing; the bucket is rebuilt lazily.
        with patch.object(time, "time", return_value=time.time() + 61):
            assert await limiter.is_allowed("ip-a") is True
        await limiter.close()

    @pytest.mark.asyncio
    async def test_distinct_ips_have_independent_buckets(self):
        limiter = DistributedRateLimiter(limit=1, window=60, redis_url=None)
        assert await limiter.is_allowed("ip-1") is True
        assert await limiter.is_allowed("ip-2") is True
        assert await limiter.is_allowed("ip-1") is False
        await limiter.close()


class TestRedisCooldown:
    """Cooldown skips Redis after a failure; Redis re-arms afterwards."""

    @pytest.mark.asyncio
    async def test_redis_error_arms_cooldown_and_falls_back(self):
        limiter = DistributedRateLimiter(limit=2, window=60)
        limiter._redis = _fake_redis(execute_side_effect=ConnectionError("redis down"))
        # First call fails against Redis → cooldown armed, fallback serves it.
        assert await limiter.is_allowed("ip-x") is True
        assert limiter._cooldown_until > time.time()
        # During cooldown, Redis is skipped entirely (fallback continues).
        assert await limiter.is_allowed("ip-x") is True
        assert limiter._redis.pipeline.call_count == 1
        await limiter.close()

    @pytest.mark.asyncio
    async def test_redis_reattempted_after_cooldown(self):
        limiter = DistributedRateLimiter(limit=2, window=60)
        redis = _fake_redis(execute_side_effect=ConnectionError("redis down"))
        limiter._redis = redis
        # Failure arms cooldown; force it to have already expired.
        assert await limiter.is_allowed("ip-y") is True
        limiter._cooldown_until = time.time() - 1
        # Next call attempts Redis again (pipeline called a second time).
        await limiter.is_allowed("ip-y")
        assert redis.pipeline.call_count == 2
        await limiter.close()

    @pytest.mark.asyncio
    async def test_redis_success_does_not_arm_cooldown(self):
        limiter = DistributedRateLimiter(limit=2, window=60)
        limiter._redis = _fake_redis(execute_return=[1, True])  # 1st in window
        assert await limiter.is_allowed("ip-z") is True
        assert limiter._cooldown_until == 0.0
        await limiter.close()


class TestRedisWindowCap:
    """Fixed-window cap enforced by Redis when available."""

    @pytest.mark.asyncio
    async def test_redis_count_enforces_limit(self):
        limiter = DistributedRateLimiter(limit=2, window=60)
        # Counts climb: 1 → allow, 2 → allow, 3 → block.
        limiter._redis = _fake_redis(
            execute_side_effect=[[1, True], [2, True], [3, True]]
        )
        results = [await limiter.is_allowed("ip-w") for _ in range(3)]
        assert results == [True, True, False]
        await limiter.close()


class TestSingletonLifecycle:
    """The production entry points used by the middleware."""

    @pytest.fixture(autouse=True)
    def _restore_singleton(self):
        """
        Snapshot and restore the module-level singleton.

        main.py calls get_rate_limiter() at import time, so in a shared test
        session (e.g. test_auth_change_password imports ``from main import
        app``) closing the singleton here would leave main's captured
        reference with ``_redis=None`` and silently degrade app-level rate
        limiting to the in-memory fallback for the rest of the session.
        close_rate_limiter() both nulls the module global AND calls
        close() on the instance (setting its ``_redis`` to None), so the
        instance state must be restored too.
        """
        previous = rate_limiter_module._rate_limiter
        previous_redis = previous._redis if previous is not None else None
        yield
        if previous is not None:
            previous._redis = previous_redis
        rate_limiter_module._rate_limiter = previous

    @pytest.mark.asyncio
    async def test_get_returns_same_instance(self):
        try:
            assert get_rate_limiter() is get_rate_limiter()
        finally:
            await close_rate_limiter()

    @pytest.mark.asyncio
    async def test_close_resets_singleton(self):
        first = get_rate_limiter()
        await close_rate_limiter()
        assert get_rate_limiter() is not first
        await close_rate_limiter()
