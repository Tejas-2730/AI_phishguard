"""
PhishGuard – Intelligence HTTP Client v2.2
============================================
Production-grade central async HTTP client for all intelligence collectors.

Provides:
  - Shared connection pool (reuse httpx.AsyncClient across collectors)
  - Retry policy with exponential backoff
  - Rate limiting (per-domain and per-API)
  - Configurable timeouts with connect/read/pool separation
  - Compression support (gzip, deflate, brotli if available)
  - Error normalization into IntelligenceHTTPError
  - Request/response metrics per API domain
  - User-Agent rotation
  - Graceful degradation (returns None on failure, never crashes)

Thread-safe for both sync and async usage.

Usage:
    client = IntelligenceHttpClient()
    data = await client.get_json("https://en.wikipedia.org/w/api.php?...")
    # or synchronous wrappers for backward compat:
    data = client.get_json_sync("https://api.github.com/...")
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

try:
    import httpx
except ImportError:
    httpx = None  # type: ignore[assignment]
    logger.error(
        "httpx is not installed! Install with: pip install httpx>=0.27.0.\n"
        "Synchronous urllib fallback is NOT supported — all collectors will report 'unavailable'."
    )


# ── Rate Limiter ─────────────────────────────────────────────────────────────

class RateLimiter:
    """Token-bucket rate limiter for a single API domain. Thread-safe."""

    def __init__(self, max_per_second: float) -> None:
        self.max_per_second = max(max_per_second, 0.1)
        self._tokens = 0.0
        self._last_refill = time.monotonic()
        self._lock = threading.Lock()

    def acquire(self) -> float:
        """Return the wait time needed before making a request. Thread-safe."""
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_refill
            self._tokens = min(self.max_per_second, self._tokens + elapsed * self.max_per_second)
            self._last_refill = now
            if self._tokens >= 1.0:
                self._tokens -= 1.0
                return 0.0
            wait = (1.0 - self._tokens) / self.max_per_second
            return wait


# ── HTTP Client Error ────────────────────────────────────────────────────────

class IntelligenceHTTPError(Exception):
    """Wrapped HTTP error with status, message, and source."""

    def __init__(self, status: int, message: str, source: str, url: str) -> None:
        self.status = status
        self.message = message
        self.source = source
        self.url = url
        super().__init__(f"[{source}] HTTP {status}: {message[:200]}")


# ── Default Configuration ────────────────────────────────────────────────────

# Rate limits per API domain (requests per second)
DEFAULT_RATE_LIMITS: Dict[str, float] = {
    "en.wikipedia.org": 10.0,
    "api.github.com": 2.0,              # Unauthenticated: 60/hr; burst ok with 2 rps
    "radar.cloudflare.com": 5.0,
    "web.archive.org": 5.0,
}

# Timeout configuration (seconds)
DEFAULT_TIMEOUT: float = 10.0
DEFAULT_CONNECT_TIMEOUT: float = 5.0
DEFAULT_POOL_TIMEOUT: float = 5.0

# Retry configuration
MAX_RETRIES: int = 2
BACKOFF_BASE: float = 1.0
BACKOFF_MAX: float = 15.0

# User agents for rotation
USER_AGENTS = [
    "PhishGuard/2.2 (Security Analysis Tool; +https://phishguard.app)",
    "PhishGuard/2.2 (compatible; PhishGuard Intelligence; +https://phishguard.app)",
    "PhishGuard/2.2 (Website Trust Intelligence Platform)",
]


# ── Metrics ──────────────────────────────────────────────────────────────────

@dataclass
class RequestMetrics:
    """Metrics for HTTP requests to a single API."""
    total_requests: int = 0
    successful: int = 0
    failed: int = 0
    rate_limited: int = 0
    timeouts: int = 0
    total_duration_ms: float = 0.0
    last_request_at: Optional[str] = None

    @property
    def success_rate(self) -> float:
        total = self.successful + self.failed
        return self.successful / total if total > 0 else 1.0

    @property
    def avg_duration_ms(self) -> float:
        return self.total_duration_ms / max(self.total_requests, 1)


# ═══════════════════════════════════════════════════════════════════════════════
# MAIN HTTP CLIENT (singleton)
# ═══════════════════════════════════════════════════════════════════════════════

class IntelligenceHttpClient:
    """
    Central async HTTP client for intelligence collectors (singleton).

    Features:
      - Shared httpx.AsyncClient with connection pooling
      - Automatic retry with exponential backoff (429, 5xx, connection errors)
      - Per-domain rate limiting (token bucket, thread-safe)
      - Configurable timeouts per request
      - Error normalization into IntelligenceHTTPError
      - Request metrics tracking per API domain
      - User-Agent rotation across requests
      - Graceful degradation (returns None on failure)
      - Thread-safe for both async and sync wrappers

    Usage:
        client = IntelligenceHttpClient.get_instance()
        data = await client.get_json("https://api.github.com/...", source="github")
        # Sync:
        data = client.get_json_sync("https://en.wikipedia.org/...", source="wikipedia")
    """

    _instance: Optional["IntelligenceHttpClient"] = None
    _singleton_lock = threading.Lock()

    # Class-level locks for client creation (avoids asyncio.Lock at class level)
    _async_client_lock = threading.Lock()
    _sync_client_lock = threading.Lock()

    def __new__(cls) -> "IntelligenceHttpClient":
        if cls._instance is None:
            with cls._singleton_lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._initialized = False
        return cls._instance

    def __init__(self) -> None:
        if self._initialized:
            return
        with self._singleton_lock:
            if self._initialized:
                return
            self._initialized = True

            # Validate httpx availability once at init
            if httpx is None:
                logger.critical(
                    "IntelligenceHttpClient cannot function without httpx. "
                    "Run: pip install httpx>=0.27.0"
                )

            # Shared async client (lazily created)
            self._client: Optional[httpx.AsyncClient] = None
            self._sync_client: Optional[httpx.Client] = None

            # Rate limiters per domain (thread-safe)
            self._rate_limiters: Dict[str, RateLimiter] = {
                domain: RateLimiter(rate) for domain, rate in DEFAULT_RATE_LIMITS.items()
            }

            # Metrics per domain
            self._metrics: Dict[str, RequestMetrics] = {}
            self._metrics_lock = threading.Lock()

            # User-Agent rotation index
            self._ua_index = 0
            self._ua_lock = threading.Lock()

            logger.info(
                "IntelligenceHttpClient initialized with %d rate limiters (httpx: %s)",
                len(DEFAULT_RATE_LIMITS), "available" if httpx else "NOT AVAILABLE",
            )

    # ── Singleton Access ─────────────────────────────────────────────────────

    @classmethod
    def get_instance(cls) -> "IntelligenceHttpClient":
        """Get or create the singleton instance."""
        return cls()

    # ── Async Client ─────────────────────────────────────────────────────────

    async def _get_client(self) -> httpx.AsyncClient:
        """Get or create the shared async client. Thread-safe via lock."""
        if self._client is None or self._client.is_closed:
            # Use threading lock since this can be called from async context
            with self._async_client_lock:
                if self._client is None or self._client.is_closed:
                    limits = httpx.Limits(
                        max_keepalive_connections=10,
                        max_connections=50,
                        keepalive_expiry=30.0,
                    )
                    self._client = httpx.AsyncClient(
                        limits=limits,
                        timeout=httpx.Timeout(
                            DEFAULT_TIMEOUT,
                            connect=DEFAULT_CONNECT_TIMEOUT,
                            pool=DEFAULT_POOL_TIMEOUT,
                        ),
                        follow_redirects=True,
                        headers={"Accept-Encoding": "gzip, deflate"},
                    )
        return self._client

    def _get_sync_client(self) -> httpx.Client:
        """Get or create the shared sync client. Thread-safe."""
        if self._sync_client is None:
            with self._sync_client_lock:
                if self._sync_client is None:
                    limits = httpx.Limits(
                        max_keepalive_connections=10,
                        max_connections=30,
                        keepalive_expiry=30.0,
                    )
                    self._sync_client = httpx.Client(
                        limits=limits,
                        timeout=httpx.Timeout(
                            DEFAULT_TIMEOUT,
                            connect=DEFAULT_CONNECT_TIMEOUT,
                            pool=DEFAULT_POOL_TIMEOUT,
                        ),
                        follow_redirects=True,
                        headers={"Accept-Encoding": "gzip, deflate"},
                    )
        return self._sync_client

    # ── Rate Limiting ────────────────────────────────────────────────────────

    @staticmethod
    def _get_domain(url: str) -> str:
        """Extract the domain from a URL for rate limiting."""
        try:
            parsed = urlparse(url)
            return parsed.netloc.lower()
        except Exception:
            return "unknown"

    async def _wait_for_rate_limit(self, domain: str) -> None:
        """Wait if rate limited for the given domain (async)."""
        limiter = self._rate_limiters.get(domain)
        if limiter is None:
            return
        wait = limiter.acquire()
        if wait > 0:
            logger.debug("Rate limited %s: waiting %.2fs (async)", domain, wait)
            await asyncio_sleep(wait)

    def _wait_for_rate_limit_sync(self, domain: str) -> None:
        """Wait if rate limited for the given domain (sync)."""
        limiter = self._rate_limiters.get(domain)
        if limiter is None:
            return
        wait = limiter.acquire()
        if wait > 0:
            logger.debug("Rate limited %s: waiting %.2fs (sync)", domain, wait)
            time.sleep(wait)

    # ── User-Agent Rotation ──────────────────────────────────────────────────

    def _get_user_agent(self) -> str:
        """Rotate through available user agents for each request."""
        with self._ua_lock:
            ua = USER_AGENTS[self._ua_index % len(USER_AGENTS)]
            self._ua_index += 1
            return ua

    def _build_headers(self, extra_headers: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        """Build request headers with rotated User-Agent."""
        headers = {"User-Agent": self._get_user_agent()}
        if extra_headers:
            headers.update(extra_headers)
        return headers

    # ── Metrics ───────────────────────────────────────────────────────────────

    def _get_metrics(self, domain: str) -> RequestMetrics:
        """Get or create metrics for a domain. Thread-safe."""
        if domain not in self._metrics:
            with self._metrics_lock:
                if domain not in self._metrics:
                    self._metrics[domain] = RequestMetrics()
        return self._metrics[domain]

    def _record_request(
        self, domain: str, duration_ms: float, success: bool,
        status: Optional[int] = None, timeout: bool = False,
    ) -> None:
        """Record a request metric. Thread-safe."""
        metrics = self._get_metrics(domain)
        with self._metrics_lock:
            metrics.total_requests += 1
            metrics.total_duration_ms += duration_ms
            metrics.last_request_at = datetime.now(timezone.utc).isoformat()
            if success:
                metrics.successful += 1
            else:
                metrics.failed += 1
                if status == 429:
                    metrics.rate_limited += 1
                if timeout:
                    metrics.timeouts += 1

    # ── Retry Logic ──────────────────────────────────────────────────────────

    @staticmethod
    def _should_retry(status: int, attempt: int) -> bool:
        """Determine if a request should be retried."""
        if attempt >= MAX_RETRIES:
            return False
        # Retry on 429 (rate limit), 5xx (server errors)
        return status in (429, 500, 502, 503, 504)

    @staticmethod
    def _get_retry_delay(attempt: int) -> float:
        """Calculate exponential backoff delay with jitter."""
        import random
        delay = BACKOFF_BASE * (2 ** attempt)
        jitter = random.uniform(0, 0.5 * delay)
        return min(delay + jitter, BACKOFF_MAX)

    # ── Error Normalization ──────────────────────────────────────────────────

    def _normalize_error(self, exc: Exception, source: str, url: str) -> IntelligenceHTTPError:
        """Normalize various exception types into IntelligenceHTTPError."""
        if isinstance(exc, IntelligenceHTTPError):
            return exc
        if isinstance(exc, httpx.TimeoutException):
            return IntelligenceHTTPError(408, f"Timeout: {exc}", source, url)
        if isinstance(exc, httpx.HTTPStatusError):
            return IntelligenceHTTPError(exc.response.status_code, str(exc), source, url)
        if isinstance(exc, httpx.ConnectError):
            return IntelligenceHTTPError(503, f"Connection failed: {exc}", source, url)
        if isinstance(exc, httpx.RemoteProtocolError):
            return IntelligenceHTTPError(502, f"Protocol error: {exc}", source, url)
        if isinstance(exc, httpx.TooManyRedirects):
            return IntelligenceHTTPError(508, f"Too many redirects: {exc}", source, url)
        return IntelligenceHTTPError(0, str(exc)[:200], source, url)

    # ── Core Async Request ───────────────────────────────────────────────────

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        params: Optional[Dict[str, Any]] = None,
        json: Optional[Dict[str, Any]] = None,
        data: Optional[Dict[str, Any]] = None,
        timeout: Optional[float] = None,
        source: str = "unknown",
        retry_on_failure: bool = True,
    ) -> Optional[httpx.Response]:
        """
        Make an async HTTP request with retry, backoff, rate limiting.

        Args:
            method: HTTP method (GET, POST, etc.)
            url: Full URL
            headers: Optional extra headers
            params: Optional query parameters
            json: Optional JSON body (for POST/PUT)
            data: Optional form data body (for POST/PUT)
            timeout: Optional request-specific timeout (seconds)
            source: Collector name for logging/error reporting
            retry_on_failure: Whether to retry on 429/5xx/connection errors

        Returns:
            httpx.Response on success, None on failure after all retries
        """
        if httpx is None:
            logger.error("[%s] httpx not available, cannot request %s", source, url[:80])
            return None

        domain = self._get_domain(url)
        t_start = time.monotonic()
        last_error: Optional[Exception] = None

        for attempt in range(MAX_RETRIES + 1):
            try:
                await self._wait_for_rate_limit(domain)
                client = await self._get_client()
                request_headers = self._build_headers(headers)

                response = await client.request(
                    method=method,
                    url=url,
                    headers=request_headers,
                    params=params,
                    json=json,
                    data=data,
                    timeout=timeout or DEFAULT_TIMEOUT,
                )

                duration_ms = (time.monotonic() - t_start) * 1000
                self._record_request(
                    domain, duration_ms, response.is_success, response.status_code
                )
                logger.info(
                    "[%s] %s %s -> %d (%.1fms)",
                    source, method, url[:80], response.status_code, duration_ms,
                )

                if response.is_error:
                    if self._should_retry(response.status_code, attempt) and retry_on_failure:
                        delay = self._get_retry_delay(attempt)
                        logger.warning(
                            "[%s] Retry %d in %.1fs (status %d): %s",
                            source, attempt + 1, delay, response.status_code, url[:60],
                        )
                        await asyncio_sleep(delay)
                        continue
                    # Return error responses but caller should check
                    return response

                return response

            except (httpx.TimeoutException,) as e:
                last_error = e
                duration_ms = (time.monotonic() - t_start) * 1000
                self._record_request(domain, duration_ms, False, timeout=True)
                if retry_on_failure and attempt < MAX_RETRIES:
                    delay = self._get_retry_delay(attempt)
                    logger.warning("[%s] Timeout retry %d in %.1fs", source, attempt + 1, delay)
                    await asyncio_sleep(delay)
                    continue
                break

            except (httpx.ConnectError, httpx.RemoteProtocolError, httpx.TooManyRedirects) as e:
                last_error = e
                duration_ms = (time.monotonic() - t_start) * 1000
                self._record_request(domain, duration_ms, False)
                if retry_on_failure and attempt < MAX_RETRIES:
                    delay = self._get_retry_delay(attempt)
                    logger.warning("[%s] Connection retry %d in %.1fs: %s", source, attempt + 1, delay, e)
                    await asyncio_sleep(delay)
                    continue
                break

            except Exception as e:
                last_error = e
                duration_ms = (time.monotonic() - t_start) * 1000
                self._record_request(domain, duration_ms, False)
                break

        # All retries exhausted
        error = self._normalize_error(last_error or Exception("Unknown error"), source, url)
        logger.warning(
            "[%s] Request failed after %d attempts: %s",
            source, MAX_RETRIES + 1, error,
        )
        return None

    # ── Convenience Methods ──────────────────────────────────────────────────

    async def get(
        self,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        params: Optional[Dict[str, Any]] = None,
        timeout: Optional[float] = None,
        source: str = "unknown",
    ) -> Optional[httpx.Response]:
        """Convenience async GET."""
        return await self.request("GET", url, headers=headers, params=params,
                                  timeout=timeout, source=source)

    async def post(
        self,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        params: Optional[Dict[str, Any]] = None,
        json: Optional[Dict[str, Any]] = None,
        data: Optional[Dict[str, Any]] = None,
        timeout: Optional[float] = None,
        source: str = "unknown",
    ) -> Optional[httpx.Response]:
        """Convenience async POST."""
        return await self.request("POST", url, headers=headers, params=params,
                                  json=json, data=data, timeout=timeout, source=source)

    async def post_json(
        self,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        params: Optional[Dict[str, Any]] = None,
        json: Optional[Dict[str, Any]] = None,
        data: Optional[Dict[str, Any]] = None,
        timeout: Optional[float] = None,
        source: str = "unknown",
    ) -> Optional[Any]:
        """Convenience async POST returning parsed JSON or None."""
        response = await self.post(url, headers=headers, params=params,
                                   json=json, data=data, timeout=timeout, source=source)
        if response is None:
            return None
        try:
            return response.json()
        except Exception as e:
            logger.debug("[%s] JSON parse failed for %s: %s", source, url[:60], e)
            return None

    async def get_json(self,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        params: Optional[Dict[str, Any]] = None,
        timeout: Optional[float] = None,
        source: str = "unknown",
    ) -> Optional[Any]:
        """Convenience async GET returning parsed JSON or None."""
        response = await self.get(url, headers=headers, params=params,
                                  timeout=timeout, source=source)
        if response is None:
            return None
        try:
            return response.json()
        except Exception as e:
            logger.debug("[%s] JSON parse failed for %s: %s", source, url[:60], e)
            return None

    # ── Synchronous Wrappers ─────────────────────────────────────────────────

    def request_sync(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        params: Optional[Dict[str, Any]] = None,
        json: Optional[Dict[str, Any]] = None,
        data: Optional[Dict[str, Any]] = None,
        timeout: Optional[float] = None,
        source: str = "unknown",
        retry_on_failure: bool = True,
    ) -> Optional[httpx.Response]:
        """Synchronous HTTP request (backward compatible wrapper)."""
        if httpx is None:
            logger.error("[%s] httpx not available, cannot request %s", source, url[:80])
            return None

        domain = self._get_domain(url)
        t_start = time.monotonic()

        for attempt in range(MAX_RETRIES + 1):
            try:
                self._wait_for_rate_limit_sync(domain)
                client = self._get_sync_client()
                request_headers = self._build_headers(headers)

                response = client.request(
                    method=method,
                    url=url,
                    headers=request_headers,
                    params=params,
                    json=json,
                    data=data,
                    timeout=timeout or DEFAULT_TIMEOUT,
                )

                duration_ms = (time.monotonic() - t_start) * 1000
                self._record_request(domain, duration_ms, response.is_success, response.status_code)

                if response.is_error:
                    if self._should_retry(response.status_code, attempt) and retry_on_failure:
                        delay = self._get_retry_delay(attempt)
                        logger.warning(
                            "[%s] Sync retry %d in %.1fs (status %d)",
                            source, attempt + 1, delay, response.status_code,
                        )
                        time.sleep(delay)
                        continue
                    return response

                return response

            except (httpx.TimeoutException,) as e:
                duration_ms = (time.monotonic() - t_start) * 1000
                self._record_request(domain, duration_ms, False, timeout=True)
                if retry_on_failure and attempt < MAX_RETRIES:
                    delay = self._get_retry_delay(attempt)
                    time.sleep(delay)
                    continue
                break

            except (httpx.ConnectError, httpx.RemoteProtocolError, httpx.TooManyRedirects) as e:
                duration_ms = (time.monotonic() - t_start) * 1000
                self._record_request(domain, duration_ms, False)
                if retry_on_failure and attempt < MAX_RETRIES:
                    delay = self._get_retry_delay(attempt)
                    logger.warning("[%s] Sync retry %d in %.1fs: %s", source, attempt + 1, delay, e)
                    time.sleep(delay)
                    continue
                break

            except Exception as e:
                duration_ms = (time.monotonic() - t_start) * 1000
                self._record_request(domain, duration_ms, False)
                break

        return None

    def get_sync(
        self,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        params: Optional[Dict[str, Any]] = None,
        timeout: Optional[float] = None,
        source: str = "unknown",
    ) -> Optional[httpx.Response]:
        """Synchronous GET."""
        return self.request_sync("GET", url, headers=headers, params=params,
                                 timeout=timeout, source=source)

    def post_sync(
        self,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        params: Optional[Dict[str, Any]] = None,
        json: Optional[Dict[str, Any]] = None,
        data: Optional[Dict[str, Any]] = None,
        timeout: Optional[float] = None,
        source: str = "unknown",
    ) -> Optional[httpx.Response]:
        """Synchronous POST."""
        return self.request_sync("POST", url, headers=headers, params=params,
                                 json=json, data=data, timeout=timeout, source=source)

    def post_json_sync(
        self,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        params: Optional[Dict[str, Any]] = None,
        json: Optional[Dict[str, Any]] = None,
        data: Optional[Dict[str, Any]] = None,
        timeout: Optional[float] = None,
        source: str = "unknown",
    ) -> Optional[Any]:
        """Synchronous POST returning parsed JSON or None."""
        response = self.post_sync(url, headers=headers, params=params,
                                  json=json, data=data, timeout=timeout, source=source)
        if response is None:
            return None
        try:
            return response.json()
        except Exception:
            return None

    def get_json_sync(self,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        params: Optional[Dict[str, Any]] = None,
        timeout: Optional[float] = None,
        source: str = "unknown",
    ) -> Optional[Any]:
        """Synchronous GET returning parsed JSON or None."""
        response = self.get_sync(url, headers=headers, params=params,
                                 timeout=timeout, source=source)
        if response is None:
            return None
        try:
            return response.json()
        except Exception:
            return None

    # ── Health & Metrics ─────────────────────────────────────────────────────

    def get_metrics(self, domain: Optional[str] = None) -> Dict[str, Any]:
        """
        Get request metrics. Thread-safe.

        Args:
            domain: If provided, get metrics for that domain only.
                    If None, get all domains with aggregates.

        Returns:
            Dict with per-domain metrics and/or aggregates.
        """
        if domain:
            m = self._metrics.get(domain)
            if not m:
                return {"domain": domain, "total_requests": 0}
            return {
                "domain": domain,
                "total_requests": m.total_requests,
                "successful": m.successful,
                "failed": m.failed,
                "rate_limited": m.rate_limited,
                "timeouts": m.timeouts,
                "success_rate": round(m.success_rate, 3),
                "avg_duration_ms": round(m.avg_duration_ms, 1),
                "last_request_at": m.last_request_at,
            }

        all_metrics: Dict[str, Any] = {}
        total_requests = 0
        total_success = 0
        total_failed = 0
        for dom, m in self._metrics.items():
            all_metrics[dom] = self.get_metrics(dom)
            total_requests += m.total_requests
            total_success += m.successful
            total_failed += m.failed

        return {
            "apis": all_metrics,
            "total_requests": total_requests,
            "total_success": total_success,
            "total_failed": total_failed,
            "overall_success_rate": round(total_success / max(total_requests, 1), 3),
            "tracked_domains": list(self._rate_limiters.keys()),
        }

    def get_health(self) -> Dict[str, Any]:
        """Get overall health status of the HTTP client."""
        total_requests = sum(m.total_requests for m in self._metrics.values())
        total_failed = sum(m.failed for m in self._metrics.values())
        failure_rate = total_failed / max(total_requests, 1)
        return {
            "status": "healthy" if total_requests == 0 or failure_rate < 0.5 else "degraded",
            "total_requests": total_requests,
            "total_failures": total_failed,
            "success_rate": round(1.0 - failure_rate, 3),
            "rate_limiters_active": len(self._rate_limiters),
            "metrics_available": len(self._metrics),
            "httpx_available": httpx is not None,
        }

    async def close(self) -> None:
        """Close the async client and release resources."""
        if self._client and not self._client.is_closed:
            await self._client.aclose()
        if self._sync_client:
            self._sync_client.close()

    async def __aenter__(self) -> "IntelligenceHttpClient":
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self.close()


# ── Utility for async sleep ──────────────────────────────────────────────────

async def asyncio_sleep(delay: float) -> None:
    """Shim for asyncio.sleep to avoid import at module top level."""
    import asyncio
    await asyncio.sleep(delay)
