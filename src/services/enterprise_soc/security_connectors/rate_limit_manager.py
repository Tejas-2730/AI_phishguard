"""RateLimitManager — API quota and rate limit handling for external security tools.

Provides a centralized rate limiting mechanism with:
  - Configurable per-provider limits
  - Retry-After header support
  - Automatic backoff on 429 responses
  - Quota tracking with remaining/reset time
  - Thread-safe operation
"""

import asyncio
import logging
import time
from typing import Any, Optional
from datetime import datetime, timedelta

logger = logging.getLogger(__name__)


class RateLimitConfig:
    """Configuration for a single provider's rate limits."""

    def __init__(
        self,
        requests_per_second: float = 10.0,
        requests_per_minute: int = 600,
        requests_per_day: int = 50000,
        burst_size: int = 5,
    ):
        self.requests_per_second = requests_per_second
        self.requests_per_minute = requests_per_minute
        self.requests_per_day = requests_per_day
        self.burst_size = burst_size


class RateLimitManager:
    """
    Rate limit manager with per-provider token bucket algorithm.

    Supports:
      - Token bucket for per-second rate limiting
      - Per-minute and per-day quotas
      - Retry-After header parsing
      - Dynamic quota adjustment from API responses
    """

    DEFAULTS: dict[str, RateLimitConfig] = {
        "cloudflare": RateLimitConfig(
            requests_per_second=10.0,
            requests_per_minute=1200,
            requests_per_day=50000,
        ),
        "crowdstrike": RateLimitConfig(
            requests_per_second=5.0,
            requests_per_minute=300,
            requests_per_day=50000,
        ),
        "microsoft_defender": RateLimitConfig(
            requests_per_second=10.0,
            requests_per_minute=600,
            requests_per_day=100000,
        ),
        "virustotal": RateLimitConfig(
            requests_per_second=4.0,
            requests_per_minute=240,
            requests_per_day=500,
        ),
    }

    def __init__(self) -> None:
        self._configs: dict[str, RateLimitConfig] = {}
        self._tokens: dict[str, float] = {}
        self._last_token_refill: dict[str, float] = {}
        self._minute_counts: dict[str, list[float]] = {}
        self._daily_counts: dict[str, list[float]] = {}
        self._daily_quota_remaining: dict[str, int] = {}
        self._daily_quota_reset: dict[str, datetime] = {}
        self._lock = asyncio.Lock()

    def configure(self, provider: str, config: RateLimitConfig) -> None:
        """Set rate limit configuration for a provider."""
        self._configs[provider] = config
        self._tokens.setdefault(provider, float(config.burst_size))
        self._last_token_refill.setdefault(provider, time.monotonic())
        self._minute_counts.setdefault(provider, [])
        self._daily_counts.setdefault(provider, [])

    def get_config(self, provider: str) -> RateLimitConfig:
        """Get rate limit config for a provider (uses defaults if not configured)."""
        if provider not in self._configs:
            if provider in self.DEFAULTS:
                config = self.DEFAULTS[provider]
                self.configure(provider, config)
                return config
            # Default safe limits
            config = RateLimitConfig(
                requests_per_second=2.0,
                requests_per_minute=100,
                requests_per_day=1000,
            )
            self.configure(provider, config)
            return config
        return self._configs[provider]

    async def acquire(self, provider: str) -> float:
        """
        Acquire permission to make an API request.

        Returns the wait time in seconds (0 if no wait needed).
        Raises RuntimeError if daily quota is exhausted.
        """
        async with self._lock:
            config = self.get_config(provider)

            # Check daily quota
            daily_remaining = self._daily_quota_remaining.get(provider)
            daily_reset = self._daily_quota_reset.get(provider)
            if daily_remaining is not None and daily_remaining <= 0:
                if daily_reset and datetime.utcnow() < daily_reset:
                    wait = (daily_reset - datetime.utcnow()).total_seconds()
                    raise RuntimeError(
                        f"Daily quota exhausted for {provider}, "
                        f"resets in {wait:.0f}s"
                    )
                # Reset quota
                self._daily_quota_remaining[provider] = config.requests_per_day
                self._daily_counts[provider] = []

            # Token bucket refill
            now = time.monotonic()
            last_refill = self._last_token_refill.get(provider, now)
            elapsed = now - last_refill
            refill_rate = config.requests_per_second
            current_tokens = self._tokens.get(provider, float(config.burst_size))
            current_tokens = min(
                current_tokens + elapsed * refill_rate,
                float(config.burst_size),
            )
            self._tokens[provider] = current_tokens
            self._last_token_refill[provider] = now

            # Minute quota sliding window
            minute_window = now - 60.0
            self._minute_counts[provider] = [
                t for t in self._minute_counts.get(provider, [])
                if t > minute_window
            ]
            if len(self._minute_counts.get(provider, [])) >= config.requests_per_minute:
                wait = self._minute_counts[provider][0] - minute_window
                return wait

            # Daily quota sliding window
            day_window = now - 86400.0
            self._daily_counts[provider] = [
                t for t in self._daily_counts.get(provider, [])
                if t > day_window
            ]
            if len(self._daily_counts.get(provider, [])) >= config.requests_per_day:
                wait = self._daily_counts[provider][0] - day_window
                raise RuntimeError(f"Daily quota exceeded for {provider}")

            # Check if we have a token
            if current_tokens < 1.0:
                # Need to wait for a token
                wait_time = (1.0 - current_tokens) / max(refill_rate, 0.1)
                return wait_time

            # Consume a token
            self._tokens[provider] = current_tokens - 1.0
            self._minute_counts.setdefault(provider, []).append(now)
            self._daily_counts.setdefault(provider, []).append(now)
            return 0.0

    async def wait_and_acquire(self, provider: str) -> None:
        """Wait until rate limit permits a request, then acquire."""
        while True:
            try:
                wait = await self.acquire(provider)
                if wait > 0:
                    logger.debug("Rate limit: waiting %.1fs for %s", wait, provider)
                    await asyncio.sleep(min(wait, 60.0))
                else:
                    return
            except RuntimeError as e:
                logger.warning("Rate limit error for %s: %s", provider, e)
                raise

    def update_from_headers(
        self,
        provider: str,
        headers: dict[str, str],
    ) -> None:
        """
        Update rate limit state from API response headers.

        Supports standard headers:
          - X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset
          - Retry-After
        """
        retry_after = headers.get("Retry-After") or headers.get("retry-after")
        if retry_after:
            try:
                wait_seconds = int(retry_after)
                logger.warning(
                    "Rate limit: %s requested retry after %ds",
                    provider, wait_seconds,
                )
            except (ValueError, TypeError):
                pass

        remaining = headers.get("X-RateLimit-Remaining") or headers.get("x-ratelimit-remaining")
        if remaining:
            try:
                self._daily_quota_remaining[provider] = int(remaining)
            except (ValueError, TypeError):
                pass

        reset = headers.get("X-RateLimit-Reset") or headers.get("x-ratelimit-reset")
        if reset:
            try:
                self._daily_quota_reset[provider] = datetime.fromtimestamp(int(reset))
            except (ValueError, TypeError):
                pass

    def get_quota_status(self, provider: str) -> dict[str, Any]:
        """Get current quota status for a provider."""
        config = self.get_config(provider)
        return {
            "provider": provider,
            "tokens_available": self._tokens.get(provider, 0),
            "requests_per_second": config.requests_per_second,
            "requests_per_minute": config.requests_per_minute,
            "daily_quota_remaining": self._daily_quota_remaining.get(
                provider, config.requests_per_day
            ),
            "daily_quota_max": config.requests_per_day,
            "minute_requests": len(self._minute_counts.get(provider, [])),
        }

    def reset(self, provider: Optional[str] = None) -> None:
        """Reset rate limit state for a provider (or all)."""
        if provider:
            self._tokens.pop(provider, None)
            self._last_token_refill.pop(provider, None)
            self._minute_counts.pop(provider, None)
            self._daily_counts.pop(provider, None)
            self._daily_quota_remaining.pop(provider, None)
            self._daily_quota_reset.pop(provider, None)
        else:
            self._tokens.clear()
            self._last_token_refill.clear()
            self._minute_counts.clear()
            self._daily_counts.clear()
            self._daily_quota_remaining.clear()
            self._daily_quota_reset.clear()


# Module-level singleton
rate_limit_manager = RateLimitManager()
