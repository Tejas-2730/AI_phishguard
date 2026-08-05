"""
PhishGuard AI – Circuit Breaker
==================================
Phase 12.7: Circuit breaker pattern for external API call handling.

States:
  - CLOSED:   Normal operation, requests pass through
  - OPEN:     Failures exceed threshold, requests are rejected immediately
  - HALF_OPEN: Trial state after timeout, limited requests allowed

When a circuit opens:
  - All subsequent requests fail fast (no API call made)
  - After cooldown_period, circuit transitions to HALF_OPEN
  - If test request succeeds, circuit closes
  - If test request fails, circuit re-opens
"""

from __future__ import annotations

import logging
import time
from enum import Enum
from datetime import datetime
from typing import Any, Callable, Optional

logger = logging.getLogger(__name__)


class CircuitBreakerState(str, Enum):
    """Circuit breaker states."""
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitBreaker:
    """
    Circuit breaker for external API calls.

    Prevents cascading failures by failing fast when an API
    is experiencing degradation.

    Usage:
        breaker = CircuitBreaker(name="cloudflare", failure_threshold=5)
        async with breaker:
            result = await api_call()
    """

    def __init__(
        self,
        name: str = "",
        failure_threshold: int = 5,
        recovery_timeout: float = 30.0,
        half_open_max_requests: int = 1,
    ) -> None:
        self.name = name
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.half_open_max_requests = half_open_max_requests

        self._state = CircuitBreakerState.CLOSED
        self._failure_count: int = 0
        self._last_failure_time: float = 0.0
        self._half_open_requests: int = 0
        self._total_failures: int = 0
        self._total_successes: int = 0

    @property
    def state(self) -> CircuitBreakerState:
        """Get current state, with automatic transition from OPEN to HALF_OPEN."""
        if self._state == CircuitBreakerState.OPEN:
            if time.time() - self._last_failure_time >= self.recovery_timeout:
                self._state = CircuitBreakerState.HALF_OPEN
                self._half_open_requests = 0
                logger.info("Circuit breaker %s: OPEN → HALF_OPEN", self.name)
        return self._state

    @property
    def is_available(self) -> bool:
        """Check if requests are allowed through."""
        state = self.state
        if state == CircuitBreakerState.CLOSED:
            return True
        if state == CircuitBreakerState.HALF_OPEN:
            return self._half_open_requests < self.half_open_max_requests
        return False

    def on_success(self) -> None:
        """Record a successful call."""
        self._total_successes += 1
        if self._state == CircuitBreakerState.HALF_OPEN:
            logger.info("Circuit breaker %s: HALF_OPEN → CLOSED (test passed)", self.name)
            self._state = CircuitBreakerState.CLOSED
            self._failure_count = 0
            self._half_open_requests = 0
        elif self._state == CircuitBreakerState.CLOSED:
            self._failure_count = 0  # Reset on consecutive success

    def on_failure(self) -> None:
        """Record a failed call."""
        self._total_failures += 1
        self._failure_count += 1
        self._last_failure_time = time.time()

        if self._state == CircuitBreakerState.HALF_OPEN:
            logger.warning("Circuit breaker %s: HALF_OPEN → OPEN (test failed)", self.name)
            self._state = CircuitBreakerState.OPEN
        elif self._failure_count >= self.failure_threshold:
            logger.warning(
                "Circuit breaker %s: CLOSED → OPEN (%d failures)",
                self.name, self._failure_count,
            )
            self._state = CircuitBreakerState.OPEN

    async def execute(
        self,
        action: Callable,
        fallback: Optional[Callable] = None,
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        """
        Execute an action with circuit breaker protection.

        Args:
            action: Async callable to execute
            fallback: Optional fallback if circuit is open
            *args, **kwargs: Passed to action or fallback

        Returns:
            Result from action or fallback

        Raises:
            CircuitBreakerOpenError if circuit is open and no fallback
        """
        if not self.is_available:
            if fallback:
                return await fallback(*args, **kwargs)
            raise CircuitBreakerOpenError(
                f"Circuit breaker '{self.name}' is {self.state.value}. "
                f"Retry after {self._remaining_cooldown():.0f}s"
            )

        if self._state == CircuitBreakerState.HALF_OPEN:
            self._half_open_requests += 1

        try:
            result = await action(*args, **kwargs)
            self.on_success()
            return result
        except Exception as e:
            self.on_failure()
            if fallback:
                return await fallback(*args, **kwargs)
            raise

    def _remaining_cooldown(self) -> float:
        """Seconds remaining until HALF_OPEN transition."""
        return max(0.0, self.recovery_timeout - (time.time() - self._last_failure_time))

    def reset(self) -> None:
        """Manually reset the circuit breaker to CLOSED."""
        self._state = CircuitBreakerState.CLOSED
        self._failure_count = 0
        self._half_open_requests = 0
        logger.info("Circuit breaker %s: Manually reset to CLOSED", self.name)

    def get_stats(self) -> dict:
        """Get circuit breaker statistics."""
        return {
            "name": self.name,
            "state": self.state.value,
            "failure_count": self._failure_count,
            "failure_threshold": self.failure_threshold,
            "total_failures": self._total_failures,
            "total_successes": self._total_successes,
            "is_available": self.is_available,
            "cooldown_remaining": round(self._remaining_cooldown(), 1),
        }

    def get_status(self) -> dict:
        """
        Get circuit breaker status for SOC dashboard visibility.

        Returns:
            {
                "provider": "cloudflare",
                "circuit_state": "CLOSED",
                "failures": 0,
                "availability": true,
                "last_failure": null
            }
        """
        return {
            "provider": self.name,
            "circuit_state": self.state.value.upper(),
            "failures": self._failure_count,
            "availability": self.is_available,
            "last_failure": (
                datetime.utcfromtimestamp(self._last_failure_time).isoformat()
                if self._last_failure_time > 0 else None
            ),
        }


class CircuitBreakerOpenError(Exception):
    """Raised when a circuit breaker is open and no fallback is available."""
    pass
