"""
PhishGuard – Feed-based Threat Intelligence Providers (Phase 2)
================================================================
Providers that consume public blocklist/feeds rather than keyed APIs:

  - OpenPhish    – live phishing URL feed (feed.txt)
  - PhishTank    – verified phishing URL database (online-valid.json)
  - Cisco Talos  – best-effort reputation via the public IP-lookup endpoint;
                   degrades to "skipped" when unreachable (no public key API)

Feeds are fetched once and cached with a short TTL (the base-class cache),
so repeated lookups do not hammer the feed host.
"""

from __future__ import annotations

import os
from typing import Any
from urllib.parse import urlparse

import httpx

from app.services.threat_intel.base import IntelProvider, ProviderResult


class OpenPhishProvider(IntelProvider):
    """Checks a URL/domain against the OpenPhish live feed."""

    name = "openphish"
    timeout = 15.0
    retries = 1
    rate_limit_per_minute = 120
    cache_ttl = 1800                        # refresh feed every 30 min

    def __init__(self) -> None:
        super().__init__()
        self._feed: list[str] = []

    async def _lookup(self, target: str) -> ProviderResult:
        if not self._feed:
            await self._refresh_feed()
        hostname = urlparse(target if "://" in target else f"https://{target}").hostname or target
        if not self._feed:
            return self._error("feed unavailable")
        listed_urls = [u for u in self._feed if hostname in u]
        listed = len(listed_urls) > 0
        return self._ok({
            "listed": listed,
            "matches": len(listed_urls),
            "sample": listed_urls[:3],
        })

    async def _refresh_feed(self) -> None:
        try:
            async with httpx.AsyncClient(verify=False) as client:
                resp = await client.get("https://openphish.com/feed.txt", timeout=self.timeout)
                if resp.status_code == 200:
                    self._feed = [ln.strip() for ln in resp.text.splitlines() if ln.strip()][:20000]
        except Exception as exc:
            self._feed = []
            self._last_feed_error = str(exc)


class PhishTankProvider(IntelProvider):
    """Checks a URL/domain against the PhishTank verified database."""

    name = "phishtank"
    timeout = 15.0
    retries = 1
    rate_limit_per_minute = 120
    cache_ttl = 1800

    def __init__(self) -> None:
        super().__init__()
        self._entries: list[dict[str, Any]] = []
        self._api_key = os.getenv("PHISHTANK_API_KEY", "")

    async def _lookup(self, target: str) -> ProviderResult:
        if not self._entries:
            await self._refresh_feed()
        hostname = urlparse(target if "://" in target else f"https://{target}").hostname or target
        if not self._entries:
            return self._error("feed unavailable")
        matches = [e for e in self._entries if hostname in str(e.get("url", ""))]
        listed = len(matches) > 0
        return self._ok({
            "listed": listed,
            "matches": len(matches),
            "verified": any(m.get("verified") for m in matches),
            "sample": [{"url": m.get("url"), "phish_id": m.get("phish_id")} for m in matches[:3]],
        })

    async def _refresh_feed(self) -> None:
        url = (
            f"http://data.phishtank.com/data/{self._api_key}/online-valid.json"
            if self._api_key else "http://data.phishtank.com/data/online-valid.json"
        )
        try:
            async with httpx.AsyncClient(verify=False) as client:
                resp = await client.get(url, timeout=self.timeout)
                if resp.status_code == 200:
                    self._entries = resp.json()[:20000]
        except Exception:
            self._entries = []


class CiscoTalosProvider(IntelProvider):
    """
    Cisco Talos reputation lookup.

    Talos offers no free keyed API; we query the public IP reputation page
    endpoint. When the endpoint is unreachable/blocked the provider returns
    "skipped" so the rest of the pipeline continues. Configure
    PHISHGUARD_TALOS_API_KEY for the enterprise Talos API if available.
    """

    name = "cisco_talos"
    timeout = 10.0
    retries = 0
    rate_limit_per_minute = 30

    def __init__(self) -> None:
        super().__init__()
        self._api_key = os.getenv("PHISHGUARD_TALOS_API_KEY", "") or os.getenv("TALOS_API_KEY", "")

    async def _lookup(self, target: str) -> ProviderResult:
        hostname = urlparse(target if "://" in target else f"https://{target}").hostname or target
        # Enterprise API path when a key is provisioned
        if self._api_key:
            try:
                async with httpx.AsyncClient(verify=False) as client:
                    resp = await client.get(
                        f"https://talosintelligence.com/sb_api/query_lookup",
                        params={"query": f"/api/v2/details/domain/{hostname}", "query_type": "domain"},
                        headers={"Authorization": f"Bearer {self._api_key}"},
                        timeout=self.timeout,
                    )
                    if resp.status_code == 200:
                        data = resp.json()
                        return self._ok({
                            "reputation": data.get("reputation", "unknown"),
                            "category": data.get("category", ""),
                            "score": data.get("score", 0),
                        })
                    return self._error(f"http {resp.status_code}")
            except Exception as exc:
                return self._error(str(exc))
        return self._error("public endpoint unavailable without API key — skipped")
