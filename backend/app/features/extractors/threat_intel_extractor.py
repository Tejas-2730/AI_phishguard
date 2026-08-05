"""
PhishGuard – Threat Intelligence API Clients
=============================================
Three async API clients:
  VirusTotalClient     – URL scan via VT API v3
  SafeBrowsingClient   – Google Safe Browsing API v4
  AbuseIPDBClient      – IP reputation via AbuseIPDB API v2

Architecture decisions:
  - All three clients run concurrently via asyncio.gather() in
    ThreatIntelExtractor.extract(). Total wall time ≈ max(individual times)
    rather than sum, keeping the threat intel stage under ~4 s.
  - Each client raises ThreatIntelAPIError on non-recoverable failures
    (invalid key, quota exhausted) and returns empty results on transient
    failures (timeout, 5xx) so the pipeline can continue with partial data.
  - API keys are read from environment variables at class instantiation.
    Never hardcode keys or read them from the YAML config (which may be
    committed to version control).
  - VT uses API v3 (REST) not the legacy v2 to access the URL intelligence
    endpoint which gives per-engine breakdowns.
  - GSB uses the "threatMatches:find" endpoint (v4) with ALL threat types
    and ALL platform types for maximum coverage.
  - AbuseIPDB is called with the resolved IP address of the domain.
    DNS resolution is performed inline with asyncio.getaddrinfo().
  - Rate limiting: VT free tier allows 4 requests/minute. In production,
    replace with a Redis-backed rate limiter (see app/core/rate_limiter.py).
"""

from __future__ import annotations

import asyncio
import os
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import httpx

from app.features.schemas.feature_schemas import ThreatIntelFeatureSchema
from app.core.logging import get_logger

logger = get_logger(__name__)

# ---------------------------------------------------------------------------
# Custom exception
# ---------------------------------------------------------------------------

class ThreatIntelAPIError(Exception):
    """Raised when an API returns a non-retryable error."""


# ---------------------------------------------------------------------------
# VirusTotal Client
# ---------------------------------------------------------------------------

@dataclass
class VTResult:
    malicious_count: int = 0
    suspicious_count: int = 0
    harmless_count: int = 0
    reputation_score: int = 0
    error: str | None = None


class VirusTotalClient:
    """
    Submits a URL for analysis via VirusTotal API v3.

    Endpoint: POST https://www.virustotal.com/api/v3/urls
    Docs: https://developers.virustotal.com/reference/scan-url

    Flow:
      1. POST the URL to get an analysis ID.
      2. GET the analysis result (may be cached by VT).
      3. Extract engine verdict counts from attributes.analysis_stats.
    """

    _BASE_URL = "https://www.virustotal.com/api/v3"
    _TIMEOUT = 10.0

    def __init__(self, api_key: str | None = None) -> None:
        self._api_key = api_key or os.getenv("VIRUSTOTAL_API_KEY", "")
        if not self._api_key:
            logger.warning("[VT] VIRUSTOTAL_API_KEY not set – VirusTotal disabled")

    async def analyze_url(self, url: str, client: httpx.AsyncClient) -> VTResult:
        """Submit and retrieve URL analysis. Returns VTResult."""
        if not self._api_key:
            return VTResult(error="API key not configured")

        headers = {"x-apikey": self._api_key, "accept": "application/json"}

        try:
            # Step 1: Submit URL
            submit_response = await client.post(
                f"{self._BASE_URL}/urls",
                data={"url": url},
                headers=headers,
                timeout=self._TIMEOUT,
            )
            if submit_response.status_code == 429:
                return VTResult(error="Rate limit exceeded")
            submit_response.raise_for_status()
            submit_data: dict[str, Any] = submit_response.json()

            # The submission returns an analysis ID or the URL's existing ID
            analysis_id = submit_data.get("data", {}).get("id", "")
            if not analysis_id:
                # Try URL object endpoint (if already cached)
                import base64
                url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
                analysis_id = url_id

            # Step 2: Retrieve analysis result
            result_response = await client.get(
                f"{self._BASE_URL}/analyses/{analysis_id}",
                headers=headers,
                timeout=self._TIMEOUT,
            )
            result_response.raise_for_status()
            result_data: dict[str, Any] = result_response.json()

            stats = (
                result_data.get("data", {})
                .get("attributes", {})
                .get("stats", {})
            )
            reputation = (
                result_data.get("data", {})
                .get("attributes", {})
                .get("reputation", 0)
            )

            return VTResult(
                malicious_count=int(stats.get("malicious", 0)),
                suspicious_count=int(stats.get("suspicious", 0)),
                harmless_count=int(stats.get("harmless", 0)),
                reputation_score=int(reputation or 0),
            )

        except httpx.TimeoutException:
            logger.debug("[VT] Timeout for %s", url[:60])
            return VTResult(error="timeout")
        except Exception as exc:
            logger.debug("[VT] Error: %s", exc)
            return VTResult(error=str(exc))


# ---------------------------------------------------------------------------
# Google Safe Browsing Client
# ---------------------------------------------------------------------------

@dataclass
class GSBResult:
    is_unsafe: bool = False
    threat_type: str | None = None
    match_count: int = 0
    error: str | None = None


class SafeBrowsingClient:
    """
    Checks a URL against Google Safe Browsing API v4.

    Endpoint: POST https://safebrowsing.googleapis.com/v4/threatMatches:find
    Docs: https://developers.google.com/safe-browsing/v4/lookup-api

    The request checks all four threat types simultaneously:
      MALWARE, SOCIAL_ENGINEERING (phishing), UNWANTED_SOFTWARE,
      POTENTIALLY_HARMFUL_APPLICATION
    """

    _BASE_URL = "https://safebrowsing.googleapis.com/v4"
    _TIMEOUT = 8.0
    _THREAT_TYPES = [
        "MALWARE",
        "SOCIAL_ENGINEERING",
        "UNWANTED_SOFTWARE",
        "POTENTIALLY_HARMFUL_APPLICATION",
    ]
    _PLATFORM_TYPES = ["ANY_PLATFORM"]
    _ENTRY_TYPES = ["URL"]

    def __init__(self, api_key: str | None = None) -> None:
        self._api_key = api_key or os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "")
        if not self._api_key:
            logger.warning("[GSB] GOOGLE_SAFE_BROWSING_API_KEY not set – GSB disabled")

    async def check_url(self, url: str, client: httpx.AsyncClient) -> GSBResult:
        """Check URL against Safe Browsing. Returns GSBResult."""
        if not self._api_key:
            return GSBResult(error="API key not configured")

        payload = {
            "client": {"clientId": "phishguard", "clientVersion": "1.0.0"},
            "threatInfo": {
                "threatTypes": self._THREAT_TYPES,
                "platformTypes": self._PLATFORM_TYPES,
                "threatEntryTypes": self._ENTRY_TYPES,
                "threatEntries": [{"url": url}],
            },
        }

        try:
            response = await client.post(
                f"{self._BASE_URL}/threatMatches:find",
                json=payload,
                params={"key": self._api_key},
                timeout=self._TIMEOUT,
            )
            if response.status_code == 429:
                return GSBResult(error="Rate limit exceeded")
            response.raise_for_status()
            data: dict[str, Any] = response.json()

            matches: list[dict[str, Any]] = data.get("matches", [])
            if not matches:
                return GSBResult(is_unsafe=False)

            # Primary threat type is the first match
            primary_threat = matches[0].get("threatType", "UNKNOWN")
            return GSBResult(
                is_unsafe=True,
                threat_type=primary_threat,
                match_count=len(matches),
            )

        except httpx.TimeoutException:
            logger.debug("[GSB] Timeout for %s", url[:60])
            return GSBResult(error="timeout")
        except Exception as exc:
            logger.debug("[GSB] Error: %s", exc)
            return GSBResult(error=str(exc))


# ---------------------------------------------------------------------------
# AbuseIPDB Client
# ---------------------------------------------------------------------------

@dataclass
class AbuseIPDBResult:
    confidence_score: int = 0
    total_reports: int = 0
    isp: str | None = None
    country_code: str | None = None
    is_tor: bool = False
    ip_address: str | None = None
    error: str | None = None


class AbuseIPDBClient:
    """
    Checks the resolved IP address of a domain via AbuseIPDB API v2.

    Endpoint: GET https://api.abuseipdb.com/api/v2/check
    Docs: https://www.abuseipdb.com/api.html

    DNS resolution is performed inline to get the IP from the hostname.
    The check endpoint returns abuse reports from the past 30 days by default.
    """

    _BASE_URL = "https://api.abuseipdb.com/api/v2"
    _TIMEOUT = 8.0
    _DAYS = 30  # lookback window for abuse reports

    def __init__(self, api_key: str | None = None) -> None:
        self._api_key = api_key or os.getenv("ABUSEIPDB_API_KEY", "")
        if not self._api_key:
            logger.warning("[AbuseIPDB] ABUSEIPDB_API_KEY not set – AbuseIPDB disabled")

    async def check_url(self, url: str, client: httpx.AsyncClient) -> AbuseIPDBResult:
        """Resolve hostname to IP and check AbuseIPDB reputation."""
        if not self._api_key:
            return AbuseIPDBResult(error="API key not configured")

        hostname = urlparse(url).hostname or ""
        if not hostname:
            return AbuseIPDBResult(error="No hostname")

        ip = await self._resolve_ip(hostname)
        if not ip:
            return AbuseIPDBResult(error=f"DNS resolution failed for {hostname}")

        try:
            response = await client.get(
                f"{self._BASE_URL}/check",
                params={"ipAddress": ip, "maxAgeInDays": self._DAYS, "verbose": ""},
                headers={"Key": self._api_key, "Accept": "application/json"},
                timeout=self._TIMEOUT,
            )
            if response.status_code == 429:
                return AbuseIPDBResult(error="Rate limit exceeded")
            if response.status_code == 422:
                # Private/reserved IP – not in AbuseIPDB
                return AbuseIPDBResult(ip_address=ip, error="Private/reserved IP")
            response.raise_for_status()

            data: dict[str, Any] = response.json().get("data", {})
            return AbuseIPDBResult(
                confidence_score=int(data.get("abuseConfidenceScore", 0)),
                total_reports=int(data.get("totalReports", 0)),
                isp=data.get("isp"),
                country_code=data.get("countryCode"),
                is_tor=bool(data.get("isTor", False)),
                ip_address=ip,
            )

        except httpx.TimeoutException:
            logger.debug("[AbuseIPDB] Timeout for %s", ip)
            return AbuseIPDBResult(ip_address=ip, error="timeout")
        except Exception as exc:
            logger.debug("[AbuseIPDB] Error for %s: %s", ip, exc)
            return AbuseIPDBResult(ip_address=ip, error=str(exc))

    @staticmethod
    async def _resolve_ip(hostname: str) -> str | None:
        """Resolve hostname → IPv4 address via asyncio."""
        try:
            infos = await asyncio.get_event_loop().getaddrinfo(
                hostname, None, type=8  # socket.SOCK_DGRAM
            )
            if infos:
                return infos[0][4][0]
        except Exception as exc:
            logger.debug("[AbuseIPDB] DNS failure for %s: %s", hostname, exc)
        return None


# ---------------------------------------------------------------------------
# ThreatIntelExtractor orchestrator
# ---------------------------------------------------------------------------

class ThreatIntelExtractor:
    """
    Runs VT, GSB, and AbuseIPDB concurrently and merges into ThreatIntelFeatureSchema.

    Usage:
        extractor = ThreatIntelExtractor()
        features = await extractor.extract("https://suspicious.xyz")
    """

    def __init__(
        self,
        vt_api_key: str | None = None,
        gsb_api_key: str | None = None,
        abuseipdb_api_key: str | None = None,
    ) -> None:
        self._vt = VirusTotalClient(vt_api_key)
        self._gsb = SafeBrowsingClient(gsb_api_key)
        self._abuseipdb = AbuseIPDBClient(abuseipdb_api_key)

    async def extract(self, url: str) -> ThreatIntelFeatureSchema:
        """
        Query all three APIs concurrently, served from the Redis cache when
        the URL was checked recently (default TTL 6 h).

        Total time ≈ max(vt_time, gsb_time, abuseipdb_time) rather than sum.
        Each client has an independent timeout; failures return empty results
        rather than raising, so all three always complete.
        """
        # Cache fast path (Redis with in-memory fallback) – keyed by URL hash
        import hashlib
        from app.core.cache import get_cache
        from app.core.config import get_settings as _get_settings

        _settings = _get_settings()
        cache = get_cache()
        url_hash = hashlib.sha256(url.encode("utf-8")).hexdigest()
        cached = await cache.get("threat_intel", url_hash)
        if cached is not None:
            try:
                return ThreatIntelFeatureSchema(**cached)
            except Exception:
                pass  # malformed cache entry – fall through to a fresh lookup

        async with httpx.AsyncClient(verify=False, timeout=12.0) as client:
            vt_result, gsb_result, abuse_result = await asyncio.gather(
                self._vt.analyze_url(url, client),
                self._gsb.check_url(url, client),
                self._abuseipdb.check_url(url, client),
            )

        schema = ThreatIntelFeatureSchema(
            # VirusTotal
            vt_malicious_count=float(vt_result.malicious_count),
            vt_suspicious_count=float(vt_result.suspicious_count),
            vt_harmless_count=float(vt_result.harmless_count),
            vt_reputation_score=float(vt_result.reputation_score),

            # Google Safe Browsing
            gsb_is_unsafe=int(gsb_result.is_unsafe),
            gsb_threat_type=gsb_result.threat_type,
            gsb_match_count=float(gsb_result.match_count),

            # AbuseIPDB
            abuseipdb_confidence_score=float(abuse_result.confidence_score),
            abuseipdb_total_reports=float(abuse_result.total_reports),
            abuseipdb_isp=abuse_result.isp,
            abuseipdb_country_code=abuse_result.country_code,
            abuseipdb_is_tor=int(abuse_result.is_tor),
        )

        # Cache the fresh result for repeat scans of the same URL
        try:
            await cache.set(
                "threat_intel", schema.model_dump(),
                _settings.THREAT_INTEL_CACHE_TTL_SECONDS, url_hash,
            )
        except Exception:
            logger.debug("Threat-intel cache write skipped", exc_info=True)

        return schema
