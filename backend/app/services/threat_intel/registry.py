"""
PhishGuard – Threat Intelligence Registry & Orchestrator (Phase 2)
===================================================================
Registry maps provider names to instances; the orchestrator runs the
applicable providers concurrently (asyncio.gather) for a target and
aggregates results into a single enrichment payload with an overall
threat verdict.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

from app.services.threat_intel.base import ProviderResult

from app.services.threat_intel.providers.api_providers import (
    AbuseIPDBProvider, AlienVaultOTXProvider, GoogleSafeBrowsingProvider,
    ThreatFoxProvider, URLhausProvider, VirusTotalProvider,
)
from app.services.threat_intel.providers.feed_providers import (
    CiscoTalosProvider, OpenPhishProvider, PhishTankProvider,
)
from app.services.threat_intel.providers.infra_providers import (
    ASNProvider, DNSProvider, DomainAgeProvider, IPReputationProvider,
    RegistrarReputationProvider, SSLProvider, WhoisProvider,
)
from app.core.logging import get_logger

logger = get_logger(__name__)


class ThreatIntelRegistry:
    """Registry of all available intelligence providers."""

    def __init__(self) -> None:
        self._providers: dict[str, Any] = {}
        self._register_defaults()

    def _register_defaults(self) -> None:
        for provider in (
            VirusTotalProvider(),
            GoogleSafeBrowsingProvider(),
            AbuseIPDBProvider(),
            AlienVaultOTXProvider(),
            URLhausProvider(),
            ThreatFoxProvider(),
            OpenPhishProvider(),
            PhishTankProvider(),
            CiscoTalosProvider(),
            WhoisProvider(),
            DNSProvider(),
            SSLProvider(),
            ASNProvider(),
            IPReputationProvider(),
            RegistrarReputationProvider(),
            DomainAgeProvider(),
        ):
            self.register(provider)

    def register(self, provider: Any) -> None:
        self._providers[provider.name] = provider

    def get(self, name: str) -> Any | None:
        return self._providers.get(name)

    @property
    def names(self) -> list[str]:
        return list(self._providers.keys())

    def __len__(self) -> int:
        return len(self._providers)


class IntelOrchestrator:
    """
    Runs providers concurrently for a target and aggregates results.

    - ``groups``: "api" | "feed" | "infra" | "all"
    - Always returns a dict (never raises) so the pipeline can proceed
      with partial data.
    """

    _GROUP_NAMES = {
        "api": [
            "virustotal", "google_safe_browsing", "abuseipdb", "alienvault_otx",
            "urlhaus", "threatfox",
        ],
        "feed": ["openphish", "phishtank", "cisco_talos"],
        "infra": [
            "whois", "dns", "ssl", "asn", "ip_reputation",
            "registrar_reputation", "domain_age",
        ],
    }

    def __init__(self, registry: ThreatIntelRegistry | None = None) -> None:
        self.registry = registry or ThreatIntelRegistry()

    async def enrich(self, target: str, group: str = "all", names: list[str] | None = None) -> dict[str, Any]:
        providers = self._select(group, names)
        results = await asyncio.gather(
            *(p.lookup(target) for p in providers),
            return_exceptions=True,
        )
        payload: dict[str, Any] = {"target": target, "sources": {}, "overall": "unknown"}
        threat_score = 0
        for provider, result in zip(providers, results):
            if isinstance(result, Exception):
                payload["sources"][provider.name] = {
                    "status": "error", "error": str(result),
                }
                continue
            if not isinstance(result, ProviderResult):
                continue
            payload["sources"][provider.name] = {
                "status": result.status,
                "data": result.data,
                "error": result.error,
                "cached": result.cached,
                "latency_ms": result.latency_ms,
            }
            threat_score = max(threat_score, self._score(result))
        payload["threat_score"] = min(100, threat_score)
        payload["overall"] = (
            "malicious" if payload["threat_score"] >= 60
            else "suspicious" if payload["threat_score"] >= 30 else "clean"
        )
        return payload

    def _select(self, group: str, names: list[str] | None) -> list[Any]:
        if names:
            return [p for n in names if (p := self.registry.get(n)) is not None]
        if group == "all":
            return [self.registry.get(n) for n in self.registry.names]
        selected = self._GROUP_NAMES.get(group, [])
        return [self.registry.get(n) for n in selected if self.registry.get(n) is not None]

    @staticmethod
    def _score(result: ProviderResult) -> int:
        """Map a provider result to a 0–100 threat score."""
        data = result.data or {}
        source = result.source
        if source == "virustotal":
            return min(100, int(data.get("malicious", 0)) * 30)
        if source == "google_safe_browsing":
            return 90 if data.get("is_unsafe") else 0
        if source == "abuseipdb":
            return int(data.get("abuse_confidence_score", 0))
        if source == "urlhaus":
            return 85 if data.get("listed") else 0
        if source == "threatfox":
            return 85 if data.get("listed") else 0
        if source == "openphish":
            return 80 if data.get("listed") else 0
        if source == "phishtank":
            return 80 if data.get("listed") else 0
        if source == "alienvault_otx":
            return 60 if data.get("malicious") else 0
        if source == "domain_age":
            return int(data.get("risk_score", 0))
        if source == "registrar_reputation":
            return int(data.get("risk_score", 0))
        if source == "ip_reputation":
            return 70 if data.get("urlhaus_listed") else 0
        return 0

    async def health(self) -> dict[str, Any]:
        """Provider status snapshot (for the admin health endpoint)."""
        return {
            "provider_count": len(self.registry),
            "providers": [
                {"name": name, "configured": True}
                for name in self.registry.names
            ],
        }


# Module-level singleton (safe: providers hold no per-request state beyond caches)
_registry = ThreatIntelRegistry()
_orchestrator = IntelOrchestrator(_registry)


def get_registry() -> ThreatIntelRegistry:
    return _registry


def get_orchestrator() -> IntelOrchestrator:
    return _orchestrator
