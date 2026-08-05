"""
PhishGuard AI – Palo Alto Networks Connector
===============================================
Phase 12.5: Palo Alto Networks firewall API connector.

Actions:
  - BLOCK_DOMAIN: Add domain to block list via External Dynamic List (EDL)
  - UNBLOCK_DOMAIN: Remove domain from block list
  - BLOCK_IP: Add IP to block list
  - UNBLOCK_IP: Remove IP from block list

Requires env vars:
  - PHISHGUARD_CONNECTOR_PALOALTO_API_KEY
  - PHISHGUARD_CONNECTOR_PALOALTO_HOST (e.g., https://panorama.example.com)
"""

from __future__ import annotations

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


class PaloAltoConnector(BaseSecurityConnector):
    """
    Palo Alto Networks firewall connector.

    Manages external dynamic lists (EDLs) for blocking malicious
    domains and IPs detected by PhishGuard.
    """

    connector_name = "palo_alto"
    connector_type = ConnectorType.FIREWALL
    provider = "Palo Alto Networks"
    supported_actions = [
        ConnectorAction.BLOCK_DOMAIN,
        ConnectorAction.UNBLOCK_DOMAIN,
        ConnectorAction.BLOCK_IP,
        ConnectorAction.UNBLOCK_IP,
    ]

    def __init__(
        self,
        config: Optional[ConnectorConfig] = None,
        credentials: Optional[Dict[str, str]] = None,
    ) -> None:
        super().__init__(config, credentials)
        self._api_key: Optional[str] = None
        self._host: Optional[str] = None
        self._client: Optional[httpx.AsyncClient] = None

    async def authenticate(self) -> bool:
        self._api_key = self._credentials.get("api_key")
        self._host = self._credentials.get("host", "https://localhost")

        if not self._api_key:
            logger.error("PaloAlto: api_key is required")
            return False

        self._client = httpx.AsyncClient(
            base_url=self._host.rstrip("/"),
            params={"key": self._api_key},
            timeout=httpx.Timeout(self.config.timeout_seconds),
        )

        try:
            resp = await self._client.get("/api/", params={"type": "op", "cmd": "<show><system><info></info></system></show>"})
            if resp.status_code == 200 and "<status>success" in resp.text:
                logger.info("PaloAlto: Authentication successful")
                return True
            logger.error("PaloAlto: Authentication failed (HTTP %d)", resp.status_code)
            return False
        except Exception as e:
            logger.error("PaloAlto: Authentication error: %s", e)
            return False

    async def health_check(self) -> HealthCheckResult:
        if not self._client:
            return HealthCheckResult(healthy=False, connector_name=self.connector_name, error="Not authenticated", status=ConnectorStatus.UNAUTHORIZED)
        try:
            resp = await self._client.get("/api/", params={"type": "op", "cmd": "<show><system><info></info></system></show>"})
            return HealthCheckResult(
                healthy=resp.status_code == 200,
                connector_name=self.connector_name,
                latency_ms=resp.elapsed.total_seconds() * 1000,
                status=ConnectorStatus.ACTIVE if resp.status_code == 200 else ConnectorStatus.ERROR,
                error=None if resp.status_code == 200 else f"HTTP {resp.status_code}",
            )
        except Exception as e:
            return HealthCheckResult(healthy=False, connector_name=self.connector_name, error=str(e), status=ConnectorStatus.ERROR)

    async def execute_action(self, action: ConnectorAction, target: str, parameters: Optional[Dict[str, Any]] = None) -> ConnectorResult:
        params = parameters or {}
        if action == ConnectorAction.BLOCK_DOMAIN:
            return await self._update_edl(target, "blocked_domains", "add", params)
        elif action == ConnectorAction.UNBLOCK_DOMAIN:
            return await self._update_edl(target, "blocked_domains", "remove", params)
        elif action == ConnectorAction.BLOCK_IP:
            return await self._update_edl(target, "blocked_ips", "add", params)
        elif action == ConnectorAction.UNBLOCK_IP:
            return await self._update_edl(target, "blocked_ips", "remove", params)
        return ConnectorResult(success=False, action=action.value, target=target, error=f"Unsupported action: {action.value}")

    async def _update_edl(self, target: str, edl_name: str, operation: str, params: Dict[str, Any]) -> ConnectorResult:
        if not self._client:
            return ConnectorResult(success=False, action=operation, target=target, error="Not authenticated")
        try:
            cmd = f"<config><update><{edl_name}>{operation}</{edl_name}><entry><name>{target}</name></entry></update></config>"
            resp = await self._client.get("/api/", params={"type": "config", "action": "set", "xpath": f"/config/shared/external-list/entry[@name='{edl_name}']", "element": f"<entry name='{target}'/>"})
            success = resp.status_code == 200
            return ConnectorResult(
                success=success,
                action=f"{operation}_{edl_name}",
                target=target,
                status_code=resp.status_code,
                message=f"{operation.capitalize()} {target} to/from {edl_name}" if success else resp.text,
                error=None if success else resp.text,
            )
        except Exception as e:
            return ConnectorResult(success=False, action=operation, target=target, error=str(e))

    async def rollback_action(self, original_action: ConnectorAction, target: str, original_result: ConnectorResult) -> ConnectorResult:
        reverse_map = {
            ConnectorAction.BLOCK_DOMAIN: ConnectorAction.UNBLOCK_DOMAIN,
            ConnectorAction.UNBLOCK_DOMAIN: ConnectorAction.BLOCK_DOMAIN,
            ConnectorAction.BLOCK_IP: ConnectorAction.UNBLOCK_IP,
            ConnectorAction.UNBLOCK_IP: ConnectorAction.BLOCK_IP,
        }
        reverse = reverse_map.get(original_action)
        if not reverse:
            return ConnectorResult(success=False, action=f"rollback_{original_action.value}", target=target, error="No rollback defined")
        return await self.execute_action(reverse, target)

    async def close(self) -> None:
        if self._client:
            await self._client.aclose()
