"""
PhishGuard AI – Cloudflare Connector
======================================
Phase 12.5: Production-ready Cloudflare API connector.

Actions:
  - BLOCK_DOMAIN:  Create firewall rule to block a domain
  - UNBLOCK_DOMAIN: Remove firewall rule for a domain
  - BLOCK_IP:      Create IP access rule to block an IP
  - UNBLOCK_IP:    Remove IP access rule for an IP
  - BLOCK_URL:     Create firewall rule to block a URL pattern
  - UNBLOCK_URL:   Remove firewall rule for a URL pattern

Requires env vars:
  - PHISHGUARD_CONNECTOR_CLOUDFLARE_API_TOKEN (recommended)
  - PHISHGUARD_CONNECTOR_CLOUDFLARE_API_KEY + EMAIL (legacy)
  - PHISHGUARD_CONNECTOR_CLOUDFLARE_ZONE_ID
"""

from __future__ import annotations

import hashlib
import logging
from typing import Any, Dict, List, Optional

import httpx

from src.services.enterprise_soc.security_connectors.base_connector import (
    BaseSecurityConnector,
)
from src.services.enterprise_soc.security_connectors.connector_models import (
    ConnectorAction,
    ConnectorConfig,
    ConnectorResult,
    ConnectorStatus,
    ConnectorType,
    HealthCheckResult,
)

logger = logging.getLogger(__name__)

CLOUDFLARE_API_BASE = "https://api.cloudflare.com/client/v4"


class CloudflareConnector(BaseSecurityConnector):
    """
    Cloudflare WAF / Firewall connector.

    Manages firewall rules and IP access rules via the Cloudflare API.
    Supports blocking malicious domains and IPs detected by PhishGuard.
    """

    connector_name = "cloudflare"
    connector_type = ConnectorType.FIREWALL
    provider = "Cloudflare"
    supported_actions = [
        ConnectorAction.BLOCK_DOMAIN,
        ConnectorAction.UNBLOCK_DOMAIN,
        ConnectorAction.BLOCK_IP,
        ConnectorAction.UNBLOCK_IP,
        ConnectorAction.BLOCK_URL,
        ConnectorAction.UNBLOCK_URL,
    ]

    def __init__(
        self,
        config: Optional[ConnectorConfig] = None,
        credentials: Optional[Dict[str, str]] = None,
    ) -> None:
        super().__init__(config, credentials)
        self._api_token: Optional[str] = None
        self._api_key: Optional[str] = None
        self._email: Optional[str] = None
        self._zone_id: Optional[str] = None
        self._account_id: Optional[str] = None
        self._client: Optional[httpx.AsyncClient] = None

    # ══════════════════════════════════════════════════════════════
    #  AUTHENTICATION
    # ══════════════════════════════════════════════════════════════

    async def authenticate(self) -> bool:
        """
        Authenticate with Cloudflare API.

        Supports two auth methods:
          1. API Token (recommended)
          2. API Key + Email (legacy)
        """
        self._api_token = self._credentials.get("api_token")
        self._api_key = self._credentials.get("api_key")
        self._email = self._credentials.get("email")
        self._zone_id = self._credentials.get("zone_id")
        self._account_id = self._credentials.get("account_id")

        if not self._zone_id:
            logger.error("Cloudflare: zone_id is required")
            return False

        if not self._api_token and not (self._api_key and self._email):
            logger.error(
                "Cloudflare: api_token OR (api_key + email) required"
            )
            return False

        # Test authentication by calling /user/tokens/verify or /user
        self._client = httpx.AsyncClient(
            base_url=CLOUDFLARE_API_BASE,
            headers=self._get_headers(),
            timeout=httpx.Timeout(self.config.timeout_seconds),
        )

        try:
            if self._api_token:
                resp = await self._client.get("/user/tokens/verify")
            else:
                resp = await self._client.get("/user")

            if resp.status_code == 200:
                logger.info("Cloudflare: Authentication successful")
                return True
            else:
                logger.error(
                    "Cloudflare: Authentication failed (HTTP %d): %s",
                    resp.status_code, resp.text,
                )
                return False

        except Exception as e:
            logger.error("Cloudflare: Authentication error: %s", e)
            return False

    def _get_headers(self) -> Dict[str, str]:
        """Get headers for Cloudflare API requests."""
        if self._api_token:
            return {
                "Authorization": f"Bearer {self._api_token}",
                "Content-Type": "application/json",
            }
        return {
            "X-Auth-Key": self._api_key or "",
            "X-Auth-Email": self._email or "",
            "Content-Type": "application/json",
        }

    # ══════════════════════════════════════════════════════════════
    #  HEALTH CHECK
    # ══════════════════════════════════════════════════════════════

    async def health_check(self) -> HealthCheckResult:
        """Check Cloudflare API connectivity and zone access."""
        if not self._client:
            return HealthCheckResult(
                healthy=False, connector_name=self.connector_name,
                error="Not authenticated", status=ConnectorStatus.UNAUTHORIZED,
            )

        try:
            resp = await self._client.get(f"/zones/{self._zone_id}")
            if resp.status_code == 200:
                data = resp.json()
                zone_name = data.get("result", {}).get("name", "unknown")
                return HealthCheckResult(
                    healthy=True,
                    connector_name=self.connector_name,
                    latency_ms=resp.elapsed.total_seconds() * 1000,
                    message=f"Zone: {zone_name}",
                    status=ConnectorStatus.ACTIVE,
                )
            return HealthCheckResult(
                healthy=False, connector_name=self.connector_name,
                error=f"Zone access denied (HTTP {resp.status_code})",
                status=ConnectorStatus.ERROR,
            )
        except Exception as e:
            return HealthCheckResult(
                healthy=False, connector_name=self.connector_name,
                error=str(e), status=ConnectorStatus.ERROR,
            )

    # ══════════════════════════════════════════════════════════════
    #  ACTION EXECUTION
    # ══════════════════════════════════════════════════════════════

    async def execute_action(
        self,
        action: ConnectorAction,
        target: str,
        parameters: Optional[Dict[str, Any]] = None,
    ) -> ConnectorResult:
        """Execute a Cloudflare firewall action."""
        if not self._client:
            return ConnectorResult(
                success=False, action=action.value, target=target,
                error="Not authenticated",
            )

        action_map = {
            ConnectorAction.BLOCK_DOMAIN: self._block_domain,
            ConnectorAction.UNBLOCK_DOMAIN: self._unblock_domain,
            ConnectorAction.BLOCK_IP: self._block_ip,
            ConnectorAction.UNBLOCK_IP: self._unblock_ip,
            ConnectorAction.BLOCK_URL: self._block_url,
            ConnectorAction.UNBLOCK_URL: self._unblock_url,
        }

        handler = action_map.get(action)
        if not handler:
            return ConnectorResult(
                success=False, action=action.value, target=target,
                error=f"Unsupported action: {action.value}",
            )

        return await handler(target, parameters or {})

    # ── Domain Blocking ──────────────────────────────────────────

    async def _block_domain(
        self, domain: str, params: Dict[str, Any],
    ) -> ConnectorResult:
        """Create a firewall rule to block a domain."""
        rule_name = f"PhishGuard Block: {domain}"
        rule_description = (
            f"Automatically blocked by PhishGuard AI - {domain}"
        )
        expression = f'(http.host eq "{domain}")'

        payload = {
            "action": "block",
            "expression": expression,
            "description": rule_description,
            "priority": params.get("priority", 5000),
            "products": ["zoneLockdown"],
            "paused": False,
        }
        if params.get("notes"):
            payload["description"] += f" | {params['notes']}"

        try:
            resp = await self._client.post(
                f"/zones/{self._zone_id}/firewall/rules",
                json=payload,
            )
            data = resp.json()

            if resp.status_code == 200 and data.get("success"):
                rule_id = data["result"]["id"]
                logger.info(
                    "Cloudflare: Blocked domain %s (rule %s)", domain, rule_id,
                )
                return ConnectorResult(
                    success=True,
                    action=ConnectorAction.BLOCK_DOMAIN.value,
                    target=domain,
                    status_code=resp.status_code,
                    message=f"Firewall rule created: {rule_id}",
                    data={
                        "rule_id": rule_id,
                        "rule_name": rule_name,
                        "expression": expression,
                    },
                )
            else:
                errors = data.get("errors", [])
                return ConnectorResult(
                    success=False,
                    action=ConnectorAction.BLOCK_DOMAIN.value,
                    target=domain,
                    status_code=resp.status_code,
                    error=f"Cloudflare API error: {errors}",
                )

        except Exception as e:
            return ConnectorResult(
                success=False, action=ConnectorAction.BLOCK_DOMAIN.value,
                target=domain, error=str(e),
            )

    async def _unblock_domain(
        self, domain: str, params: Dict[str, Any],
    ) -> ConnectorResult:
        """Remove firewall rule blocking a domain."""
        rule_id = params.get("rule_id", "")
        if not rule_id:
            # Try to find the rule by name
            rule_id = await self._find_rule_by_name(
                f"PhishGuard Block: {domain}"
            )

        if not rule_id:
            return ConnectorResult(
                success=False, action=ConnectorAction.UNBLOCK_DOMAIN.value,
                target=domain,
                error="No firewall rule found for this domain",
            )

        try:
            resp = await self._client.delete(
                f"/zones/{self._zone_id}/firewall/rules/{rule_id}",
            )
            if resp.status_code == 200:
                logger.info(
                    "Cloudflare: Unblocked domain %s (rule %s)", domain, rule_id,
                )
                return ConnectorResult(
                    success=True,
                    action=ConnectorAction.UNBLOCK_DOMAIN.value,
                    target=domain,
                    status_code=resp.status_code,
                    message=f"Firewall rule deleted: {rule_id}",
                    data={"rule_id": rule_id},
                )
            return ConnectorResult(
                success=False, action=ConnectorAction.UNBLOCK_DOMAIN.value,
                target=domain, status_code=resp.status_code,
                error=f"Failed to delete rule: {resp.text}",
            )

        except Exception as e:
            return ConnectorResult(
                success=False, action=ConnectorAction.UNBLOCK_DOMAIN.value,
                target=domain, error=str(e),
            )

    # ── IP Blocking ──────────────────────────────────────────────

    async def _block_ip(
        self, ip: str, params: Dict[str, Any],
    ) -> ConnectorResult:
        """Create an IP access rule to block an IP."""
        payload = {
            "mode": "block",
            "configuration": {
                "target": "ip",
                "value": ip,
            },
            "notes": (
                f"PhishGuard AI - Blocked {ip}"
            ),
        }

        try:
            resp = await self._client.post(
                f"/zones/{self._zone_id}/firewall/access_rules/rules",
                json=payload,
            )
            data = resp.json()

            if resp.status_code == 200 and data.get("success"):
                rule_id = data["result"]["id"]
                logger.info(
                    "Cloudflare: Blocked IP %s (rule %s)", ip, rule_id,
                )
                return ConnectorResult(
                    success=True,
                    action=ConnectorAction.BLOCK_IP.value,
                    target=ip,
                    status_code=resp.status_code,
                    message=f"IP access rule created: {rule_id}",
                    data={"rule_id": rule_id, "ip": ip},
                )
            else:
                errors = data.get("errors", [])
                return ConnectorResult(
                    success=False, action=ConnectorAction.BLOCK_IP.value,
                    target=ip, status_code=resp.status_code,
                    error=f"Cloudflare API error: {errors}",
                )

        except Exception as e:
            return ConnectorResult(
                success=False, action=ConnectorAction.BLOCK_IP.value,
                target=ip, error=str(e),
            )

    async def _unblock_ip(
        self, ip: str, params: Dict[str, Any],
    ) -> ConnectorResult:
        """Remove IP access rule for an IP."""
        rule_id = params.get("rule_id", "")
        if not rule_id:
            # Try to find the rule by searching recent rules
            rule_id = await self._find_ip_rule(ip)

        if not rule_id:
            return ConnectorResult(
                success=False, action=ConnectorAction.UNBLOCK_IP.value,
                target=ip, error="No IP access rule found for this IP",
            )

        try:
            resp = await self._client.delete(
                f"/zones/{self._zone_id}/firewall/access_rules/rules/{rule_id}",
            )
            if resp.status_code == 200:
                logger.info(
                    "Cloudflare: Unblocked IP %s (rule %s)", ip, rule_id,
                )
                return ConnectorResult(
                    success=True,
                    action=ConnectorAction.UNBLOCK_IP.value,
                    target=ip,
                    status_code=resp.status_code,
                    message=f"IP access rule deleted: {rule_id}",
                    data={"rule_id": rule_id},
                )
            return ConnectorResult(
                success=False, action=ConnectorAction.UNBLOCK_IP.value,
                target=ip, status_code=resp.status_code,
                error=f"Failed to delete rule: {resp.text}",
            )

        except Exception as e:
            return ConnectorResult(
                success=False, action=ConnectorAction.UNBLOCK_IP.value,
                target=ip, error=str(e),
            )

    # ── URL Blocking ─────────────────────────────────────────────

    async def _block_url(
        self, url: str, params: Dict[str, Any],
    ) -> ConnectorResult:
        """Create a firewall rule to block a URL."""
        rule_name = f"PhishGuard URL Block: {hashlib.md5(url.encode()).hexdigest()[:8]}"
        expression = f'(http.request.uri.path eq "{url}")'

        payload = {
            "action": "block",
            "expression": expression,
            "description": f"Automatically blocked by PhishGuard AI - {url[:100]}",
            "priority": params.get("priority", 5000),
            "paused": False,
        }

        try:
            resp = await self._client.post(
                f"/zones/{self._zone_id}/firewall/rules",
                json=payload,
            )
            data = resp.json()
            if resp.status_code == 200 and data.get("success"):
                rule_id = data["result"]["id"]
                return ConnectorResult(
                    success=True,
                    action=ConnectorAction.BLOCK_URL.value,
                    target=url,
                    status_code=resp.status_code,
                    message=f"Firewall rule created: {rule_id}",
                    data={"rule_id": rule_id},
                )
            return ConnectorResult(
                success=False, action=ConnectorAction.BLOCK_URL.value,
                target=url, status_code=resp.status_code,
                error=str(data.get("errors", "")),
            )
        except Exception as e:
            return ConnectorResult(
                success=False, action=ConnectorAction.BLOCK_URL.value,
                target=url, error=str(e),
            )

    async def _unblock_url(
        self, url: str, params: Dict[str, Any],
    ) -> ConnectorResult:
        """Remove firewall rule for a URL."""
        rule_id = params.get("rule_id", "")
        if not rule_id:
            return ConnectorResult(
                success=False, action=ConnectorAction.UNBLOCK_URL.value,
                target=url,
                error="rule_id required. Use unblock_domain for domain-based removal.",
            )

        try:
            resp = await self._client.delete(
                f"/zones/{self._zone_id}/firewall/rules/{rule_id}",
            )
            if resp.status_code == 200:
                return ConnectorResult(
                    success=True, action=ConnectorAction.UNBLOCK_URL.value,
                    target=url, status_code=resp.status_code,
                    message=f"Rule deleted: {rule_id}",
                    data={"rule_id": rule_id},
                )
            return ConnectorResult(
                success=False, action=ConnectorAction.UNBLOCK_URL.value,
                target=url, status_code=resp.status_code,
                error=f"Failed to delete rule: {resp.text}",
            )
        except Exception as e:
            return ConnectorResult(
                success=False, action=ConnectorAction.UNBLOCK_URL.value,
                target=url, error=str(e),
            )

    # ── Helpers ──────────────────────────────────────────────────

    async def _find_rule_by_name(self, name: str) -> Optional[str]:
        """Find a firewall rule by its description/name."""
        try:
            resp = await self._client.get(
                f"/zones/{self._zone_id}/firewall/rules",
                params={"per_page": 50},
            )
            if resp.status_code == 200:
                rules = resp.json().get("result", [])
                for rule in rules:
                    if name in rule.get("description", ""):
                        return rule.get("id")
        except Exception:
            pass
        return None

    async def _find_ip_rule(self, ip: str) -> Optional[str]:
        """Find an IP access rule by IP value."""
        try:
            resp = await self._client.get(
                f"/zones/{self._zone_id}/firewall/access_rules/rules",
                params={"per_page": 50, "mode": "block"},
            )
            if resp.status_code == 200:
                rules = resp.json().get("result", [])
                for rule in rules:
                    config = rule.get("configuration", {})
                    if config.get("value") == ip:
                        return rule.get("id")
        except Exception:
            pass
        return None

    # ══════════════════════════════════════════════════════════════
    #  ROLLBACK
    # ══════════════════════════════════════════════════════════════

    async def rollback_action(
        self,
        original_action: ConnectorAction,
        target: str,
        original_result: ConnectorResult,
    ) -> ConnectorResult:
        """Rollback a Cloudflare action by performing the reverse."""
        rollback_map = {
            ConnectorAction.BLOCK_DOMAIN: ConnectorAction.UNBLOCK_DOMAIN,
            ConnectorAction.UNBLOCK_DOMAIN: ConnectorAction.BLOCK_DOMAIN,
            ConnectorAction.BLOCK_IP: ConnectorAction.UNBLOCK_IP,
            ConnectorAction.UNBLOCK_IP: ConnectorAction.BLOCK_IP,
            ConnectorAction.BLOCK_URL: ConnectorAction.UNBLOCK_URL,
            ConnectorAction.UNBLOCK_URL: ConnectorAction.BLOCK_URL,
        }
        reverse_action = rollback_map.get(original_action)
        if not reverse_action:
            return ConnectorResult(
                success=False, action=f"rollback_{original_action.value}",
                target=target, error="No rollback defined for this action",
            )

        params = {"rule_id": original_result.data.get("rule_id", "")}
        return await self.execute_action(reverse_action, target, params)

    async def close(self) -> None:
        """Close the HTTP client."""
        if self._client:
            await self._client.aclose()
