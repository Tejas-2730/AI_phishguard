"""
PhishGuard - Threat Intelligence Service
==========================================
Production-grade threat intelligence using shared IntelligenceHttpClient.

Migrated from requests to shared HTTP client for:
  - Connection pooling (shared across all services)
  - Retry with exponential backoff
  - Rate limiting (per-domain token bucket)
  - Request metrics tracking
  - Error normalization
  - User-Agent rotation

All original functionality preserved.
Backward compatible: same API, same results.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from functools import lru_cache
from typing import Any
from urllib.parse import urlparse
import bz2
import concurrent.futures
import json
import os

from src.services.intelligence_v2.http_client import IntelligenceHttpClient, IntelligenceHTTPError

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class ThreatIntelResult:
    overall_verdict: str | None = None
    threat_count: int = 0
    virustotal_malicious: int | None = None
    virustotal_suspicious: int | None = None
    virustotal_harmless: int | None = None
    virustotal_reputation: int | None = None
    gsb_unsafe: bool | None = None
    gsb_threat_type: str | None = None
    abuseipdb_confidence: float | None = None
    abuseipdb_country: str | None = None
    abuseipdb_is_tor: bool | None = None
    phishtank_match: bool | None = None
    openphish_match: bool | None = None
    urlhaus_match: bool | None = None
    sources_queried: int = 0


class ThreatIntelService:
    """
    Aggregated threat intelligence from multiple sources.

    Uses the shared IntelligenceHttpClient for all network requests,
    providing automatic retry, rate limiting, and metrics tracking.
    """

    _vt_base_url = "https://www.virustotal.com/api/v3"
    _gsb_base_url = "https://safebrowsing.googleapis.com/v4"
    _abuseipdb_base_url = "https://api.abuseipdb.com/api/v2"
    _phishtank_feed_url = "http://data.phishtank.com/data/online-valid.json.bz2"
    _openphish_feed_url = "https://openphish.com/feed.txt"

    def __init__(self) -> None:
        self._http = IntelligenceHttpClient.get_instance()

    def analyze(self, url: str, ip_address: str | None = None) -> ThreatIntelResult:
        parsed = urlparse(url)
        hostname = (parsed.hostname or "").lower()
        root_domain = self._root_domain(hostname)

        vt_key = os.getenv("VIRUSTOTAL_API_KEY")
        gsb_key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY")
        abuse_key = os.getenv("ABUSEIPDB_API_KEY")

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as executor:
            futures = {
                "vt": executor.submit(self._check_virustotal, url, vt_key),
                "gsb": executor.submit(self._check_safe_browsing, url, gsb_key),
                "abuse": executor.submit(self._check_abuseipdb, ip_address, abuse_key),
                "phishtank": executor.submit(self._check_phishtank, url, root_domain),
                "openphish": executor.submit(self._check_openphish, url, root_domain),
                "urlhaus": executor.submit(self._check_urlhaus, url),
            }

            vt_result = futures["vt"].result() or {}
            gsb_result = futures["gsb"].result() or {}
            abuse_result = futures["abuse"].result() or {}
            phishtank_result = futures["phishtank"].result()
            openphish_result = futures["openphish"].result()
            urlhaus_result = futures["urlhaus"].result()

        threat_count = sum(
            [
                int((vt_result.get("malicious_count") or 0) > 0),
                int(bool(gsb_result.get("is_unsafe"))),
                int((abuse_result.get("confidence_score") or 0) >= 50),
                int(bool(phishtank_result)),
                int(bool(openphish_result)),
                int(bool(urlhaus_result)),
            ]
        )

        overall_verdict = "clean"
        if threat_count >= 3:
            overall_verdict = "high_risk"
        elif threat_count == 2:
            overall_verdict = "suspicious"
        elif threat_count == 1:
            overall_verdict = "watch"

        res = ThreatIntelResult(
            overall_verdict=overall_verdict,
            threat_count=threat_count,
            virustotal_malicious=vt_result.get("malicious_count"),
            virustotal_suspicious=vt_result.get("suspicious_count"),
            virustotal_harmless=vt_result.get("harmless_count"),
            virustotal_reputation=vt_result.get("reputation_score"),
            gsb_unsafe=gsb_result.get("is_unsafe"),
            gsb_threat_type=gsb_result.get("threat_type"),
            abuseipdb_confidence=abuse_result.get("confidence_score"),
            abuseipdb_country=abuse_result.get("country_code"),
            abuseipdb_is_tor=abuse_result.get("is_tor"),
            phishtank_match=phishtank_result,
            openphish_match=openphish_result,
            urlhaus_match=urlhaus_result,
            sources_queried=sum(
                1
                for value in (vt_key, gsb_key, abuse_key, self._phishtank_feed_url, self._openphish_feed_url, "urlhaus")
                if value
            ),
        )

        return res

    def _check_virustotal(self, url: str, api_key: str | None) -> dict[str, Any]:
        """Check URL against VirusTotal API. Uses POST to submit, GET to retrieve analysis."""
        if not api_key:
            return {}
        headers = {"x-apikey": api_key, "accept": "application/json"}
        try:
            # Submit URL for analysis
            response = self._http.post_sync(
                f"{self._vt_base_url}/urls",
                data={"url": url},
                headers=headers,
                timeout=8,
                source="virustotal",
            )
            if response is None:
                return {}
            try:
                submit_data = response.json()
            except Exception:
                return {}

            analysis_id = submit_data.get("data", {}).get("id")
            if not analysis_id:
                return {}

            # Retrieve analysis results
            result = self._http.get_sync(
                f"{self._vt_base_url}/analyses/{analysis_id}",
                headers=headers,
                timeout=8,
                source="virustotal",
            )
            if result is None:
                return {}
            try:
                result_data = result.json()
            except Exception:
                return {}

            stats = result_data.get("data", {}).get("attributes", {}).get("stats", {})
            reputation = result_data.get("data", {}).get("attributes", {}).get("reputation", 0)
            return {
                "malicious_count": int(stats.get("malicious", 0)),
                "suspicious_count": int(stats.get("suspicious", 0)),
                "harmless_count": int(stats.get("harmless", 0)),
                "reputation_score": int(reputation or 0),
            }
        except Exception:
            return {}

    def _check_safe_browsing(self, url: str, api_key: str | None) -> dict[str, Any]:
        """Check URL against Google Safe Browsing API."""
        if not api_key:
            return {}
        payload = {
            "client": {"clientId": "phishguard", "clientVersion": "1.0.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }
        try:
            response = self._http.post_sync(
                f"{self._gsb_base_url}/threatMatches:find",
                params={"key": api_key},
                json=payload,
                timeout=8,
                source="safe_browsing",
            )
            if response is None:
                return {}
            try:
                matches = response.json().get("matches", []) or []
            except Exception:
                return {}
            if not matches:
                return {"is_unsafe": False, "threat_type": None}
            return {"is_unsafe": True, "threat_type": matches[0].get("threatType") or "UNKNOWN"}
        except Exception:
            return {}

    def _check_abuseipdb(self, ip_address: str | None, api_key: str | None) -> dict[str, Any]:
        """Check IP against AbuseIPDB."""
        if not api_key or not ip_address:
            return {}
        headers = {"Key": api_key, "Accept": "application/json"}
        try:
            response = self._http.get_sync(
                f"{self._abuseipdb_base_url}/check",
                params={"ipAddress": ip_address, "maxAgeInDays": 90},
                headers=headers,
                timeout=8,
                source="abuseipdb",
            )
            if response is None:
                return {}
            try:
                data = response.json().get("data", {})
            except Exception:
                return {}
            return {
                "confidence_score": float(data.get("abuseConfidenceScore") or 0),
                "country_code": data.get("countryCode"),
                "is_tor": bool(data.get("isTor")),
            }
        except Exception:
            return {}

    def _check_urlhaus(self, url: str) -> bool | None:
        """Check URL against URLhaus."""
        try:
            response = self._http.post_sync(
                "https://urlhaus-api.abuse.ch/v1/url/",
                data={"url": url},
                timeout=8,
                source="urlhaus",
            )
            if response is None:
                return None
            if response.status_code == 200:
                try:
                    data = response.json()
                except Exception:
                    return None
                if data.get("query_status") == "ok":
                    return data.get("url_status") in ("online", "offline")
                elif data.get("query_status") == "no_match":
                    return False
            return None
        except Exception:
            return None

    @lru_cache(maxsize=1)
    def _load_phishtank_feed(self) -> set[str]:
        """Load PhishTank feed (cached)."""
        try:
            response = self._http.get_sync(
                self._phishtank_feed_url,
                timeout=12,
                source="phishtank",
            )
            if response is None:
                return set()
            data = response.content
            payload = json.loads(bz2.decompress(data).decode("utf-8", errors="ignore"))
            entries = payload if isinstance(payload, list) else payload.get("results", []) if isinstance(payload, dict) else []
            urls: set[str] = set()
            for entry in entries:
                if isinstance(entry, dict) and entry.get("url"):
                    urls.add(str(entry["url"]).strip().lower())
            return urls
        except Exception:
            return set()

    @lru_cache(maxsize=1)
    def _load_openphish_feed(self) -> set[str]:
        """Load OpenPhish feed (cached)."""
        try:
            response = self._http.get_sync(
                self._openphish_feed_url,
                timeout=12,
                source="openphish",
            )
            if response is None:
                return set()
            return {line.strip().lower() for line in response.text.splitlines() if line.strip()}
        except Exception:
            return set()

    def _check_phishtank(self, url: str, root_domain: str | None) -> bool | None:
        entries = self._load_phishtank_feed()
        if not entries:
            return None
        normalized_url = url.strip().lower()
        return any(normalized_url == entry or (root_domain and root_domain in entry) for entry in entries)

    def _check_openphish(self, url: str, root_domain: str | None) -> bool | None:
        entries = self._load_openphish_feed()
        if not entries:
            return None
        normalized_url = url.strip().lower()
        return any(normalized_url == entry or (root_domain and root_domain in entry) for entry in entries)

    @staticmethod
    def _root_domain(hostname: str) -> str | None:
        if not hostname:
            return None
        labels = [label for label in hostname.split(".") if label]
        if len(labels) < 2:
            return hostname
        return ".".join(labels[-2:])
