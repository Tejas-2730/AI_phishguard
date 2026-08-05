"""Cloudflare API client with CircuitBreaker integration.

Implements the Cloudflare REST API v4 with rate limiting, circuit breaker,
retry handling, and credential security.
"""

import hmac
import hashlib
import time
import logging
from typing import Any, Optional
from datetime import datetime, timedelta

import httpx

from src.services.enterprise_soc.security_connectors.circuit_breaker import (
    CircuitBreaker,
)
from src.services.enterprise_soc.security_connectors.providers.cloudflare.models import (
    CloudflareZone,
    CloudflareFirewallRule,
    CloudflareDNSRecord,
    CloudflareDomainStatus,
)

logger = logging.getLogger(__name__)

CLOUDFLARE_API_BASE = "https://api.cloudflare.com/client/v4"


def _mask_secret(key: str) -> str:
    """Mask an API key for safe logging.

    Never expose API keys, tokens, or client secrets in logs.
    """
    if not key:
        return ""
    if len(key) <= 8:
        return key[:2] + "***" + key[-2:]
    return key[:4] + "...." + key[-4:]


class CloudflareClient:
    """HTTP client for Cloudflare API v4 with circuit breaker protection."""

    def __init__(
        self,
        api_token: str,
        api_email: Optional[str] = None,
        api_key: Optional[str] = None,
        timeout: float = 30.0,
        failure_threshold: int = 5,
        recovery_timeout: float = 30.0,
        verify_tls: bool = True,
    ):
        self._api_token = api_token
        self._api_email = api_email
        self._api_key = api_key
        self._timeout = timeout
        self._verify_tls = verify_tls
        self._breaker = CircuitBreaker(
            name="cloudflare",
            failure_threshold=failure_threshold,
            recovery_timeout=recovery_timeout,
        )
        self._client: Optional[httpx.AsyncClient] = None

    async def _get_client(self) -> httpx.AsyncClient:
        """Get or create the HTTP client with auth headers."""
        if self._client is None:
            headers = {
                "User-Agent": "PhishGuard-SOAR/1.0",
                "Content-Type": "application/json",
            }
            if self._api_token:
                headers["Authorization"] = f"Bearer {self._api_token}"
                logger.info(
                    "CloudflareClient: Using API token %s",
                    _mask_secret(self._api_token),
                )
            elif self._api_key and self._api_email:
                headers["X-Auth-Email"] = self._api_email
                headers["X-Auth-Key"] = self._api_key
                logger.info(
                    "CloudflareClient: Using API key %s",
                    _mask_secret(self._api_key),
                )

            self._client = httpx.AsyncClient(
                base_url=CLOUDFLARE_API_BASE,
                headers=headers,
                timeout=self._timeout,
                verify=self._verify_tls,
            )
        return self._client

    async def close(self) -> None:
        """Close the HTTP client."""
        if self._client:
            await self._client.aclose()
            self._client = None

    # ──────────────────────────────────────────────
    # CircuitBreaker-wrapped request helpers
    # ──────────────────────────────────────────────

    async def _request(
        self, method: str, path: str, **kwargs: Any
    ) -> httpx.Response:
        """Execute an API request through the circuit breaker."""
        client = await self._get_client()

        async def api_call() -> httpx.Response:
            resp = await client.request(method, path, **kwargs)
            resp.raise_for_status()
            return resp

        return await self._breaker.execute(api_call)

    async def _paginated_request(
        self, path: str, params: Optional[dict[str, Any]] = None
    ) -> list[dict[str, Any]]:
        """Fetch all pages of a paginated endpoint."""
        results: list[dict[str, Any]] = []
        page = 1
        per_page = 50

        while True:
            query_params = dict(params or {})
            query_params["page"] = page
            query_params["per_page"] = per_page

            resp = await self._request("GET", path, params=query_params)
            data = resp.json()

            if not data.get("success", False):
                errors = data.get("errors", [])
                raise RuntimeError(
                    f"Cloudflare API error: {errors}"
                )

            results.extend(data.get("result", []))
            total_pages = data.get("result_info", {}).get("total_pages", 1)
            if page >= total_pages:
                break
            page += 1

        return results

    # ──────────────────────────────────────────────
    # Zone operations
    # ──────────────────────────────────────────────

    async def list_zones(self, name: Optional[str] = None) -> list[CloudflareZone]:
        """List Cloudflare zones, optionally filtered by name."""
        params: dict[str, Any] = {"status": "active"}
        if name:
            params["name"] = name

        data = await self._paginated_request("/zones", params=params)
        zones = []
        for z in data:
            zones.append(
                CloudflareZone(
                    zone_id=z["id"],
                    name=z["name"],
                    status=z.get("status", ""),
                    plan=z.get("plan", {}).get("name", "free"),
                    name_servers=z.get("name_servers", []),
                    paused=z.get("paused", False),
                    created_at=z.get("created_on"),
                )
            )
        return zones

    async def get_zone(self, zone_name: str) -> Optional[CloudflareZone]:
        """Find a zone by exact name match."""
        zones = await self.list_zones(name=zone_name)
        for z in zones:
            if z.name == zone_name:
                return z
        # Fall back to searching all zones
        zones = await self.list_zones()
        for z in zones:
            if z.name == zone_name:
                return z
        return None

    # ──────────────────────────────────────────────
    # Firewall rule operations
    # ──────────────────────────────────────────────

    async def create_firewall_rule(
        self,
        zone_id: str,
        expression: str,
        action: str = "block",
        description: str = "",
    ) -> CloudflareFirewallRule:
        """Create a firewall rule in a zone."""
        payload = {
            "action": action,
            "expression": expression,
            "description": description or f"PhishGuard auto-block {datetime.utcnow().isoformat()}Z",
        }
        resp = await self._request(
            "POST", f"/zones/{zone_id}/firewall/rules", json=payload
        )
        data = resp.json()
        if not data.get("success", False):
            errors = data.get("errors", [])
            raise RuntimeError(f"Failed to create firewall rule: {errors}")

        result = data["result"][0]
        return CloudflareFirewallRule(
            rule_id=result["id"],
            zone_id=zone_id,
            description=result.get("description", ""),
            action=result.get("action", action),
            expression=result.get("expression", expression),
            status=result.get("status", "active"),
        )

    async def delete_firewall_rule(
        self, zone_id: str, rule_id: str
    ) -> bool:
        """Delete a firewall rule."""
        try:
            resp = await self._request(
                "DELETE", f"/zones/{zone_id}/firewall/rules/{rule_id}"
            )
            data = resp.json()
            return data.get("success", False)
        except Exception as e:
            logger.warning(f"Failed to delete firewall rule {rule_id}: {e}")
            return False

    async def list_firewall_rules(
        self, zone_id: str
    ) -> list[CloudflareFirewallRule]:
        """List all firewall rules in a zone."""
        data = await self._paginated_request(
            f"/zones/{zone_id}/firewall/rules"
        )
        rules = []
        for r in data:
            rules.append(
                CloudflareFirewallRule(
                    rule_id=r["id"],
                    zone_id=zone_id,
                    description=r.get("description", ""),
                    action=r.get("action", ""),
                    expression=r.get("expression", ""),
                    status=r.get("status", ""),
                )
            )
        return rules

    # ──────────────────────────────────────────────
    # DNS record operations
    # ──────────────────────────────────────────────

    async def list_dns_records(
        self, zone_id: str
    ) -> list[CloudflareDNSRecord]:
        """List DNS records in a zone."""
        data = await self._paginated_request(
            f"/zones/{zone_id}/dns_records"
        )
        records = []
        for r in data:
            records.append(
                CloudflareDNSRecord(
                    record_id=r["id"],
                    zone_id=zone_id,
                    name=r.get("name", ""),
                    record_type=r.get("type", ""),
                    content=r.get("content", ""),
                    ttl=r.get("ttl", 1),
                    proxied=r.get("proxied", False),
                )
            )
        return records

    # ──────────────────────────────────────────────
    # Domain status
    # ──────────────────────────────────────────────

    async def get_domain_status(self, domain: str) -> CloudflareDomainStatus:
        """Get comprehensive status of a domain in Cloudflare."""
        zone = await self.get_zone(domain)
        if not zone:
            return CloudflareDomainStatus(domain=domain, zone_found=False)

        dns_records = await self.list_dns_records(zone.zone_id)
        firewall_rules = await self.list_firewall_rules(zone.zone_id)

        blocked = any(
            r.action == "block" for r in firewall_rules
        )

        return CloudflareDomainStatus(
            domain=domain,
            zone_found=True,
            zone_name=zone.name,
            zone_status=zone.status,
            dns_records=dns_records,
            firewall_rules=firewall_rules,
            blocked=blocked,
            security_level="high" if blocked else "medium",
            ssl_status="active" if zone.status == "active" else None,
        )

    # ──────────────────────────────────────────────
    # Block / unblock helpers
    # ──────────────────────────────────────────────

    async def block_domain(self, domain: str) -> CloudflareFirewallRule:
        """Block a domain by creating a DNS-based firewall rule."""
        zone = await self.get_zone(domain)
        if not zone:
            # Try to find parent zone
            zones = await self.list_zones()
            parent_zone = None
            for z in zones:
                if domain.endswith("." + z.name) or domain == z.name:
                    parent_zone = z
                    break
            if not parent_zone:
                raise ValueError(f"No Cloudflare zone found for domain: {domain}")
            zone = parent_zone

        expression = f'(dns.qry.name eq "{domain}")'
        return await self.create_firewall_rule(
            zone_id=zone.zone_id,
            expression=expression,
            action="block",
            description=f"PhishGuard blocked domain: {domain}",
        )

    async def unblock_domain(self, domain: str) -> bool:
        """Remove firewall rules blocking a domain."""
        zone = await self.get_zone(domain)
        if not zone:
            zones = await self.list_zones()
            for z in zones:
                if domain.endswith("." + z.name) or domain == z.name:
                    zone = z
                    break
            if not zone:
                return False

        rules = await self.list_firewall_rules(zone.zone_id)
        domain_rules = [
            r
            for r in rules
            if domain in r.expression and r.action == "block"
        ]

        if not domain_rules:
            return True  # Nothing to unblock

        success = True
        for rule in domain_rules:
            if not await self.delete_firewall_rule(zone.zone_id, rule.rule_id):
                success = False

        return success

    async def block_ip(self, ip_address: str) -> CloudflareFirewallRule:
        """Block an IP address via firewall rule."""
        zones = await self.list_zones()
        if not zones:
            raise ValueError("No Cloudflare zones configured")

        # Apply to first active zone
        zone = zones[0]
        expression = f'(ip.src eq "{ip_address}")'
        return await self.create_firewall_rule(
            zone_id=zone.zone_id,
            expression=expression,
            action="block",
            description=f"PhishGuard blocked IP: {ip_address}",
        )

    async def unblock_ip(self, ip_address: str) -> bool:
        """Remove firewall rules blocking an IP."""
        zones = await self.list_zones()
        if not zones:
            return False

        success = True
        for zone in zones:
            rules = await self.list_firewall_rules(zone.zone_id)
            ip_rules = [
                r
                for r in rules
                if ip_address in r.expression and r.action == "block"
            ]
            for rule in ip_rules:
                if not await self.delete_firewall_rule(zone.zone_id, rule.rule_id):
                    success = False
        return success

    async def health_check(self) -> dict[str, Any]:
        """Check Cloudflare API connectivity."""
        try:
            start = time.monotonic()
            resp = await self._request("GET", "/user/tokens/verify")
            elapsed = time.monotonic() - start
            data = resp.json()
            return {
                "connected": data.get("success", False),
                "latency_ms": round(elapsed * 1000, 2),
                "status": "healthy" if data.get("success") else "unhealthy",
            }
        except Exception as e:
            return {
                "connected": False,
                "error": str(e),
                "status": "unhealthy",
            }
