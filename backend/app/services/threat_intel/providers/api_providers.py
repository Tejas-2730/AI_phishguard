"""
PhishGuard – API-keyed Threat Intelligence Providers (Phase 2)
================================================================
Providers that call vendor REST APIs:

  - VirusTotal        – URL/domain analysis (API v3)
  - GoogleSafeBrowsing– threat matches (API v4)
  - AbuseIPDB         – IP reputation (API v2)
  - AlienVaultOTX     – domain/indicator pulses (API v1)
  - URLhaus           – malware URL/host lookups (POST API)
  - ThreatFox         – IOC search (POST API)

All inherit IntelProvider → timeout / retry / cache / rate-limit /
graceful failure are handled by the base class. API keys come from
PHISHGUARD_* settings; providers with missing keys return "skipped"
instead of failing the pipeline.
"""

from __future__ import annotations

import base64
import os
from typing import Any
from urllib.parse import urlparse

import httpx

from app.core.config import get_settings
from app.services.threat_intel.base import IntelProvider, ProviderResult

_settings = get_settings()


class VirusTotalProvider(IntelProvider):
    """VirusTotal URL analysis via API v3 (submit + poll once)."""

    name = "virustotal"
    timeout = 12.0
    retries = 1
    rate_limit_per_minute = 4          # free tier: 4 req/min

    def __init__(self) -> None:
        super().__init__()
        self._api_key = _settings.VIRUSTOTAL_API_KEY or os.getenv("VIRUSTOTAL_API_KEY", "")

    async def _lookup(self, target: str) -> ProviderResult:
        if not self._api_key:
            return self._error("api key not configured")
        headers = {"x-apikey": self._api_key, "accept": "application/json"}
        try:
            async with httpx.AsyncClient(verify=False) as client:
                submit = await client.post(
                    "https://www.virustotal.com/api/v3/urls",
                    data={"url": target}, headers=headers, timeout=self.timeout,
                )
                if submit.status_code in (401, 403):
                    return self._error(f"auth failed ({submit.status_code})")
                if submit.status_code == 429:
                    return self._error("rate limit exceeded")
                submit.raise_for_status()
                analysis_id = submit.json().get("data", {}).get("id", "")
                if not analysis_id:
                    url_id = base64.urlsafe_b64encode(target.encode()).decode().rstrip("=")
                    analysis_id = url_id
                result = await client.get(
                    f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
                    headers=headers, timeout=self.timeout,
                )
                result.raise_for_status()
                stats = result.json().get("data", {}).get("attributes", {}).get("stats", {})
                return self._ok({
                    "malicious": int(stats.get("malicious", 0)),
                    "suspicious": int(stats.get("suspicious", 0)),
                    "harmless": int(stats.get("harmless", 0)),
                    "undetected": int(stats.get("undetected", 0)),
                    "verdict": "malicious" if int(stats.get("malicious", 0)) > 0 else "clean",
                })
        except httpx.TimeoutException:
            return self._error("timeout")
        except Exception as exc:
            return self._error(str(exc))


class GoogleSafeBrowsingProvider(IntelProvider):
    """Google Safe Browsing v4 threatMatches lookup."""

    name = "google_safe_browsing"
    timeout = 8.0
    retries = 1
    rate_limit_per_minute = 100

    _THREAT_TYPES = ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"]

    def __init__(self) -> None:
        super().__init__()
        self._api_key = _settings.GOOGLE_SAFE_BROWSING_API_KEY or os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "")

    async def _lookup(self, target: str) -> ProviderResult:
        if not self._api_key:
            return self._error("api key not configured")
        payload = {
            "client": {"clientId": "phishguard", "clientVersion": "1.0.0"},
            "threatInfo": {
                "threatTypes": self._THREAT_TYPES,
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": target}],
            },
        }
        try:
            async with httpx.AsyncClient(verify=False) as client:
                resp = await client.post(
                    "https://safebrowsing.googleapis.com/v4/threatMatches:find",
                    json=payload, params={"key": self._api_key}, timeout=self.timeout,
                )
                if resp.status_code in (401, 403):
                    return self._error(f"auth failed ({resp.status_code})")
                resp.raise_for_status()
                matches = resp.json().get("matches", [])
                if not matches:
                    return self._ok({"is_unsafe": False, "matches": []})
                return self._ok({
                    "is_unsafe": True,
                    "threat_type": matches[0].get("threatType"),
                    "matches": matches,
                })
        except httpx.TimeoutException:
            return self._error("timeout")
        except Exception as exc:
            return self._error(str(exc))


class AbuseIPDBProvider(IntelProvider):
    """AbuseIPDB IP reputation (resolves hostname first)."""

    name = "abuseipdb"
    timeout = 8.0
    retries = 1
    rate_limit_per_minute = 60

    def __init__(self) -> None:
        super().__init__()
        self._api_key = _settings.ABUSEIPDB_API_KEY or os.getenv("ABUSEIPDB_API_KEY", "")

    async def _lookup(self, target: str) -> ProviderResult:
        if not self._api_key:
            return self._error("api key not configured")
        hostname = urlparse(target if "://" in target else f"https://{target}").hostname or target
        ip = await self._resolve_ip(hostname)
        if not ip:
            return self._ok({"ip": None, "error": "dns resolution failed"})
        try:
            async with httpx.AsyncClient(verify=False) as client:
                resp = await client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    params={"ipAddress": ip, "maxAgeInDays": 30},
                    headers={"Key": self._api_key, "Accept": "application/json"},
                    timeout=self.timeout,
                )
                if resp.status_code in (401, 403):
                    return self._error(f"auth failed ({resp.status_code})")
                if resp.status_code == 422:
                    return self._ok({"ip": ip, "private_ip": True})
                resp.raise_for_status()
                data = resp.json().get("data", {})
                return self._ok({
                    "ip": ip,
                    "abuse_confidence_score": int(data.get("abuseConfidenceScore", 0)),
                    "total_reports": int(data.get("totalReports", 0)),
                    "country_code": data.get("countryCode"),
                    "isp": data.get("isp"),
                    "is_tor": bool(data.get("isTor", False)),
                })
        except httpx.TimeoutException:
            return self._error("timeout")
        except Exception as exc:
            return self._error(str(exc))

    @staticmethod
    async def _resolve_ip(hostname: str) -> str | None:
        try:
            infos = await asyncio_getaddrinfo(hostname)
            return infos
        except Exception:
            return None


class AlienVaultOTXProvider(IntelProvider):
    """AlienVault OTX domain general info + pulse indicators."""

    name = "alienvault_otx"
    timeout = 10.0
    retries = 1
    rate_limit_per_minute = 30

    def __init__(self) -> None:
        super().__init__()
        self._api_key = os.getenv("OTX_API_KEY", "")

    async def _lookup(self, target: str) -> ProviderResult:
        if not self._api_key:
            return self._error("api key not configured")
        hostname = urlparse(target if "://" in target else f"https://{target}").hostname or target
        try:
            async with httpx.AsyncClient(verify=False) as client:
                resp = await client.get(
                    f"https://otx.alienvault.com/api/v1/indicators/domain/{hostname}/general",
                    headers={"X-OTX-API-KEY": self._api_key}, timeout=self.timeout,
                )
                if resp.status_code in (401, 403):
                    return self._error(f"auth failed ({resp.status_code})")
                resp.raise_for_status()
                data = resp.json()
                pulse_count = len(data.get("pulse_info", {}).get("pulses", []) or [])
                return self._ok({
                    "domain": hostname,
                    "whois_lookup_ok": bool(data.get("whois")),
                    "pulse_count": pulse_count,
                    "malicious": pulse_count > 0,
                    "country_code": data.get("country_code"),
                })
        except httpx.TimeoutException:
            return self._error("timeout")
        except Exception as exc:
            return self._error(str(exc))


class URLhausProvider(IntelProvider):
    """URLhaus host lookup (malware URL database by abuse.ch)."""

    name = "urlhaus"
    timeout = 8.0
    retries = 1
    rate_limit_per_minute = 60

    async def _lookup(self, target: str) -> ProviderResult:
        hostname = urlparse(target if "://" in target else f"https://{target}").hostname or target
        try:
            async with httpx.AsyncClient(verify=False) as client:
                resp = await client.post(
                    "https://urlhaus-api.abuse.ch/v1/host/",
                    data={"host": hostname}, timeout=self.timeout,
                )
                data = resp.json()
                if data.get("query_status") == "no_results":
                    return self._ok({"listed": False, "url_count": 0})
                if data.get("query_status") == "ok":
                    return self._ok({
                        "listed": True,
                        "url_count": int(data.get("url_count", 0)),
                        "blacklist": data.get("blacklist", []),
                    })
                return self._error(f"query status: {data.get('query_status')}")
        except httpx.TimeoutException:
            return self._error("timeout")
        except Exception as exc:
            return self._error(str(exc))


class ThreatFoxProvider(IntelProvider):
    """ThreatFox IOC search (malware IOC sharing by abuse.ch)."""

    name = "threatfox"
    timeout = 8.0
    retries = 1
    rate_limit_per_minute = 60

    async def _lookup(self, target: str) -> ProviderResult:
        hostname = urlparse(target if "://" in target else f"https://{target}").hostname or target
        try:
            async with httpx.AsyncClient(verify=False) as client:
                resp = await client.post(
                    "https://threatfox-api.abuse.ch/api/v1/",
                    json={"query": "search_ioc", "search_term": hostname}, timeout=self.timeout,
                )
                data = resp.json()
                if data.get("query_status") == "no_result":
                    return self._ok({"listed": False, "matches": 0})
                matches = data.get("data", [])
                if isinstance(matches, list) and matches:
                    return self._ok({
                        "listed": True,
                        "matches": len(matches),
                        "malware_printable": matches[0].get("malware_printable", ""),
                    })
                return self._error(f"query status: {data.get('query_status')}")
        except httpx.TimeoutException:
            return self._error("timeout")
        except Exception as exc:
            return self._error(str(exc))


# Keep DNS resolution async-aware without a hard aiodns dependency.
async def asyncio_getaddrinfo(hostname: str) -> str | None:
    import asyncio
    try:
        infos = await asyncio.get_event_loop().getaddrinfo(hostname, None, type=8)
        if infos:
            return infos[0][4][0]
    except Exception:
        return None
    return None
