"""VirusTotal API client with CircuitBreaker rate limiting.

Implements the VirusTotal API v3 for URL scanning, IP/domain/hash reputation.
"""

import time
import logging
from typing import Any, Optional
from datetime import datetime

import httpx

from src.services.enterprise_soc.security_connectors.circuit_breaker import (
    CircuitBreaker,
)
from src.services.enterprise_soc.security_connectors.providers.virustotal.models import (
    VirusTotalAnalysis,
    VirusTotalDomainReport,
    VirusTotalIPReport,
)

logger = logging.getLogger(__name__)

VT_API_BASE = "https://www.virustotal.com/api/v3"


class VirusTotalClient:
    """HTTP client for VirusTotal API v3 with circuit breaker and quota management."""

    def __init__(
        self,
        api_key: str,
        timeout: float = 30.0,
        failure_threshold: int = 5,
        recovery_timeout: float = 30.0,
        verify_tls: bool = True,
    ):
        self._api_key = api_key
        self._timeout = timeout
        self._verify_tls = verify_tls
        self._breaker = CircuitBreaker(
            name="virustotal",
            failure_threshold=failure_threshold,
            recovery_timeout=recovery_timeout,
        )
        self._client: Optional[httpx.AsyncClient] = None
        self._daily_quota_remaining: int = 500
        self._daily_quota_reset: Optional[datetime] = None

    async def _get_client(self) -> httpx.AsyncClient:
        """Get or create HTTP client with auth headers."""
        if self._client is None:
            self._client = httpx.AsyncClient(
                base_url=VT_API_BASE,
                headers={
                    "x-apikey": self._api_key,
                    "User-Agent": "PhishGuard-SOAR/1.0",
                },
                timeout=self._timeout,
                verify=self._verify_tls,
            )
        return self._client

    async def close(self) -> None:
        """Close the HTTP client."""
        if self._client:
            await self._client.aclose()
            self._client = None

    def _check_quota(self) -> None:
        """Check if API quota is exceeded."""
        if self._daily_quota_remaining <= 0:
            if self._daily_quota_reset and datetime.utcnow() < self._daily_quota_reset:
                raise RuntimeError(
                    f"VirusTotal daily quota exhausted, resets at {self._daily_quota_reset}"
                )
            self._daily_quota_remaining = 500

    def _update_quota(self, resp: httpx.Response) -> None:
        """Update quota tracking from response headers."""
        remaining = resp.headers.get("x-ratelimit-remaining")
        if remaining:
            self._daily_quota_remaining = int(remaining)
        reset = resp.headers.get("x-ratelimit-reset")
        if reset:
            self._daily_quota_reset = datetime.fromtimestamp(int(reset))

    async def _request(
        self, method: str, path: str, **kwargs: Any
    ) -> httpx.Response:
        """Execute an API request through the circuit breaker."""
        self._check_quota()

        async def api_call() -> httpx.Response:
            client = await self._get_client()
            resp = await client.request(method, path, **kwargs)
            self._update_quota(resp)
            resp.raise_for_status()
            return resp

        return await self._breaker.execute(api_call)

    # ──────────────────────────────────────────────
    # URL analysis
    # ──────────────────────────────────────────────

    async def scan_url(self, url: str) -> VirusTotalAnalysis:
        """Submit a URL for analysis and get results."""
        # URL encode and get analysis
        url_id = self._encode_url(url)
        try:
            resp = await self._request("GET", f"/urls/{url_id}")
            data = resp.json()
            return self._parse_url_analysis(data, url)
        except httpx.HTTPStatusError as e:
            if e.response.status_code == 404:
                # URL not yet analyzed, submit it
                submit_resp = await self._request(
                    "POST", "/urls",
                    data={"url": url},
                )
                submit_data = submit_resp.json()
                analysis_id = submit_data.get("data", {}).get("id", "")
                return VirusTotalAnalysis(
                    resource=url,
                    resource_type="url",
                    total_vendors=0,
                    scan_date=datetime.utcnow().isoformat(),
                )
            raise

    async def get_url_analysis(self, url: str) -> VirusTotalAnalysis:
        """Get analysis results for a URL."""
        url_id = self._encode_url(url)
        resp = await self._request("GET", f"/urls/{url_id}")
        data = resp.json()
        return self._parse_url_analysis(data, url)

    def _encode_url(self, url: str) -> str:
        """Encode a URL for VirusTotal API v3."""
        import base64
        url_bytes = url.encode("utf-8")
        base64_bytes = base64.urlsafe_b64encode(url_bytes)
        return base64_bytes.decode("utf-8").rstrip("=")

    def _parse_url_analysis(self, data: dict, url: str) -> VirusTotalAnalysis:
        """Parse a VirusTotal URL analysis response."""
        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        return VirusTotalAnalysis(
            resource=url,
            resource_type="url",
            malicious=stats.get("malicious", 0),
            suspicious=stats.get("suspicious", 0),
            undetected=stats.get("undetected", 0),
            harmless=stats.get("harmless", 0),
            total_vendors=sum(stats.values()) if stats else 0,
            scan_date=attrs.get("last_analysis_date"),
            categories=attrs.get("categories", []),
            vendors_analysis=attrs.get("last_analysis_results", {}),
            last_analysis_stats=stats,
        )

    # ──────────────────────────────────────────────
    # Domain analysis
    # ──────────────────────────────────────────────

    async def get_domain_report(self, domain: str) -> VirusTotalDomainReport:
        """Get comprehensive domain intelligence report."""
        resp = await self._request("GET", f"/domains/{domain}")
        data = resp.json()
        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})

        malicious = stats.get("malicious", 0)
        return VirusTotalDomainReport(
            domain=domain,
            malicious=malicious,
            suspicious=stats.get("suspicious", 0),
            undetected=stats.get("undetected", 0),
            harmless=stats.get("harmless", 0),
            categories=attrs.get("categories", []),
            subdomains=attrs.get("subdomains", []),
            resolutions=attrs.get("resolutions", []),
            detected_urls=attrs.get("detected_urls", []),
            detected_downloaded_files=attrs.get("detected_downloaded_samples", []),
            whois=attrs.get("whois"),
            reputation_score=malicious / max(sum(stats.values()), 1) * 100 if stats else 0,
            threat_score="malicious" if malicious > 3 else "suspicious" if malicious > 0 else "clean",
            is_malicious=malicious > 0,
            vendors_analysis=attrs.get("last_analysis_results", {}),
        )

    # ──────────────────────────────────────────────
    # IP analysis
    # ──────────────────────────────────────────────

    async def get_ip_report(self, ip_address: str) -> VirusTotalIPReport:
        """Get IP address intelligence report."""
        resp = await self._request("GET", f"/ip_addresses/{ip_address}")
        data = resp.json()
        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})

        malicious = stats.get("malicious", 0)
        return VirusTotalIPReport(
            ip_address=ip_address,
            malicious=malicious,
            suspicious=stats.get("suspicious", 0),
            undetected=stats.get("undetected", 0),
            harmless=stats.get("harmless", 0),
            country=attrs.get("country"),
            asn=attrs.get("asn"),
            detected_urls=attrs.get("detected_urls", []),
            detected_downloaded_files=attrs.get("detected_downloaded_samples", []),
            resolutions=attrs.get("resolutions", []),
            reputation_score=malicious / max(sum(stats.values()), 1) * 100 if stats else 0,
            is_malicious=malicious > 0,
        )

    # ──────────────────────────────────────────────
    # Hash/file analysis
    # ──────────────────────────────────────────────

    async def get_hash_report(self, file_hash: str) -> VirusTotalAnalysis:
        """Get file hash (MD5, SHA1, SHA256) analysis report."""
        resp = await self._request("GET", f"/files/{file_hash}")
        data = resp.json()
        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})

        malicious = stats.get("malicious", 0)
        return VirusTotalAnalysis(
            resource=file_hash,
            resource_type="hash",
            malicious=malicious,
            suspicious=stats.get("suspicious", 0),
            undetected=stats.get("undetected", 0),
            harmless=stats.get("harmless", 0),
            total_vendors=sum(stats.values()) if stats else 0,
            scan_date=attrs.get("last_analysis_date"),
            categories=attrs.get("categories", []) if isinstance(attrs.get("categories"), list) else [],
            vendors_analysis=attrs.get("last_analysis_results", {}),
            last_analysis_stats=stats,
            reputation_score=malicious / max(sum(stats.values()), 1) * 100 if stats else 0,
        )

    async def health_check(self) -> dict[str, Any]:
        """
        Check VirusTotal API connectivity without consuming API quota.

        Returns cached state including breaker status and quota info.
        No external API call is made — quota is preserved for real analysis.
        """
        state = self._breaker.state.value
        return {
            "connected": (
                self._client is not None
                and state != "open"
            ),
            "authenticated": self._client is not None,
            "status": "healthy" if state == "closed" else state,
            "quota_remaining": self._daily_quota_remaining,
            "circuit_state": state.upper(),
        }
