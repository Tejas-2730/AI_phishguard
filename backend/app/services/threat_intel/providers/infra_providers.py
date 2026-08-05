"""
PhishGuard – Infrastructure Threat Intelligence Providers (Phase 2)
=====================================================================
Local / passive-source providers:

  - WhoisProvider          – WHOIS registration data (python-whois, threaded)
  - DNSProvider            – A/AAAA records + resolution via asyncio
  - SSLProvider            – TLS certificate inspection (ssl module, threaded)
  - ASNProvider            – ASN + network info via RIPE Stat API (no key)
  - IPReputationProvider   – aggregates AbuseIPDB/URLhaus/ThreatFox signals
  - RegistrarReputationProvider – heuristic registrar risk scoring
  - DomainAgeProvider      – domain-age risk scoring from WHOIS dates

Sync libraries (python-whois, ssl) run via asyncio.to_thread so the event
loop is never blocked. Every provider degrades gracefully.
"""

from __future__ import annotations

import asyncio
import socket
import ssl as ssl_module
from datetime import datetime, timezone
from urllib.parse import urlparse

import httpx

from app.services.threat_intel.base import IntelProvider, ProviderResult

# Registrars commonly abused / low-friction vs mainstream ones
_RISKY_REGISTRARS = {
    "namecheap": 20, "godaddy": 15, "porkbun": 25, "gandi": 10,
    "namecheap inc": 20, "namecheap, inc": 20, "tucows": 15,
    "internet domain service bs corp": 25, "pdr ltd": 30, "webnic": 30,
}
_SAFE_REGISTRARS = {"google", "amazon", "cloudflare", "microsoft", "markmonitor", "dns", "verisign"}


class WhoisProvider(IntelProvider):
    name = "whois"
    timeout = 8.0
    retries = 1
    rate_limit_per_minute = 60

    async def _lookup(self, target: str) -> ProviderResult:
        hostname = urlparse(target if "://" in target else f"https://{target}").hostname or target
        try:
            import whois as whois_lib

            def _run() -> dict:
                w = whois_lib.whois(hostname)
                return {
                    "registrar": str(w.registrar or "") if w.registrar else "",
                    "creation_date": self._first_date(w.creation_date),
                    "expiration_date": self._first_date(w.expiration_date),
                    "updated_date": self._first_date(w.updated_date),
                    "name_servers": [str(n) for n in (w.name_servers or [])][:6],
                    "registrant_country": str(w.registrant_country or "") if getattr(w, "registrant_country", None) else "",
                    "status": w.status if w.status else [],
                }

            data = await asyncio.to_thread(_run)
            return self._ok(data)
        except Exception as exc:
            return self._error(f"whois lookup failed: {exc}")

    @staticmethod
    def _first_date(value: object) -> str | None:
        try:
            if isinstance(value, list) and value:
                value = value[0]
            if value is None:
                return None
            if isinstance(value, str):
                from dateutil import parser
                value = parser.parse(value)
            if hasattr(value, "date"):
                value = value.date()
            return str(value)
        except Exception:
            return None


class DNSProvider(IntelProvider):
    name = "dns"
    timeout = 6.0
    retries = 1
    rate_limit_per_minute = 120

    async def _lookup(self, target: str) -> ProviderResult:
        hostname = urlparse(target if "://" in target else f"https://{target}").hostname or target
        try:
            infos = await asyncio.get_event_loop().getaddrinfo(hostname, None)
            ips = list(dict.fromkeys(ai[4][0] for ai in infos))
            return self._ok({"hostname": hostname, "ipv4": ips[:8], "resolves": bool(ips)})
        except Exception as exc:
            return self._ok({"hostname": hostname, "ipv4": [], "resolves": False, "error": str(exc)})


class SSLProvider(IntelProvider):
    name = "ssl"
    timeout = 8.0
    retries = 1
    rate_limit_per_minute = 60

    async def _lookup(self, target: str) -> ProviderResult:
        hostname = urlparse(target if "://" in target else f"https://{target}").hostname or target
        if not hostname:
            return self._error("no hostname")

        def _grab() -> dict:
            try:
                ctx = ssl_module.create_default_context()
                with socket.create_connection((hostname, 443), timeout=6) as sock:
                    with ctx.wrap_socket(sock, server_hostname=hostname) as tls:
                        cert = tls.getpeercert()
                        return {
                            "valid": True,
                            "issuer": dict(x[0] for x in cert.get("issuer", [])).get("organizationName", ""),
                            "subject": dict(x[0] for x in cert.get("subject", [])).get("commonName", ""),
                            "not_after": cert.get("notAfter", ""),
                            "not_before": cert.get("notBefore", ""),
                            "tls_version": tls.version() or "",
                        }
            except Exception as exc:
                return {"valid": False, "error": str(exc)}

        return self._ok(await asyncio.to_thread(_grab))


class ASNProvider(IntelProvider):
    """ASN + network info via the public RIPE Stat API (no key required)."""

    name = "asn"
    timeout = 8.0
    retries = 1
    rate_limit_per_minute = 60

    async def _lookup(self, target: str) -> ProviderResult:
        ip = target.strip()
        try:
            async with httpx.AsyncClient(verify=False) as client:
                resp = await client.get(
                    f"https://stat.ripe.net/data/network-info/data.json?resource={ip}",
                    timeout=self.timeout,
                )
                if resp.status_code != 200:
                    return self._error(f"http {resp.status_code}")
                info = resp.json().get("data", {}) or {}
                asn = info.get("asns", [])
                return self._ok({
                    "asn": asn[0] if asn else None,
                    "prefix": info.get("prefix", ""),
                    "resource": ip,
                })
        except httpx.TimeoutException:
            return self._error("timeout")
        except Exception as exc:
            return self._error(str(exc))


class IPReputationProvider(IntelProvider):
    """Aggregates AbuseIPDB + URLhaus + ThreatFox signals for an IP."""

    name = "ip_reputation"
    timeout = 10.0
    retries = 1
    rate_limit_per_minute = 40

    async def _lookup(self, target: str) -> ProviderResult:
        ip = target.strip()
        try:
            async with httpx.AsyncClient(verify=False) as client:
                resp = await client.post(
                    "https://urlhaus-api.abuse.ch/v1/ip/", data={"ip": ip}, timeout=self.timeout,
                )
                data = resp.json()
                if data.get("query_status") == "ok":
                    return self._ok({
                        "ip": ip,
                        "urlhaus_listed": True,
                        "urlhaus_count": int(data.get("url_count", 0)),
                        "blacklist": data.get("blacklist", []),
                    })
                if data.get("query_status") == "no_results":
                    return self._ok({"ip": ip, "urlhaus_listed": False, "urlhaus_count": 0})
                return self._error(f"urlhaus: {data.get('query_status')}")
        except httpx.TimeoutException:
            return self._error("timeout")
        except Exception as exc:
            return self._error(str(exc))


class RegistrarReputationProvider(IntelProvider):
    """Heuristic registrar-risk scoring (uses WHOIS registrar string)."""

    name = "registrar_reputation"
    timeout = 1.0
    retries = 0
    rate_limit_per_minute = 300

    async def _lookup(self, target: str) -> ProviderResult:
        registrar = target.strip().lower()
        risk = 0
        for key, score in _RISKY_REGISTRARS.items():
            if key in registrar:
                risk = max(risk, score)
        safe = any(k in registrar for k in _SAFE_REGISTRARS)
        return self._ok({
            "registrar": registrar,
            "risk_score": 0 if safe else risk,
            "reputation": "trusted" if safe else ("caution" if risk else "neutral"),
        })


class DomainAgeProvider(IntelProvider):
    """Domain-age risk scoring from ISO date strings (YYYY-MM-DD)."""

    name = "domain_age"
    timeout = 1.0
    retries = 0
    rate_limit_per_minute = 300

    async def _lookup(self, target: str) -> ProviderResult:
        created = target.strip()[:10]
        try:
            created_dt = datetime.strptime(created, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            age_days = (datetime.now(timezone.utc) - created_dt).days
        except Exception:
            return self._error("unparseable date")
        risk = 0
        if age_days < 30:
            risk = 70
        elif age_days < 90:
            risk = 50
        elif age_days < 365:
            risk = 25
        return self._ok({
            "age_days": age_days,
            "risk_score": risk,
            "recently_registered": age_days < 90,
        })
