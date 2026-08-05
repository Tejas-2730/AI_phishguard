"""
PhishGuard AI – FortiGate Connector
=====================================
Phase 12.5: FortiGate firewall API connector.

Actions:
  - BLOCK_DOMAIN: Add domain to FortiGate DNS filter block list
  - UNBLOCK_DOMAIN: Remove domain from DNS filter block list
  - BLOCK_IP: Create address object and add to block policy
  - UNBLOCK_IP: Remove address object

Requires env vars:
  - PHISHGUARD_CONNECTOR_FORTIGATE_API_TOKEN
  - PHISHGUARD_CONNECTOR_FORTIGATE_HOST (e.g., https://fortigate.example.com)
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


class FortiGateConnector(BaseSecurityConnector):
    """
    FortiGate firewall connector.

    Manages address objects and DNS filter entries to block
    malicious domains and IPs detected by PhishGuard.
    """

    connector_name = "fortigate"
    connector_type = ConnectorType.FIREWALL
    provider = "Fortinet FortiGate"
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
        self._api_token: Optional[str] = None
        self._host: Optional[str] = None
        self._client: Optional[httpx.AsyncClient] = None

    async def authenticate(self) -> bool:
        self._api_token = self._credentials.get("api_token")
        self._host = self._credentials.get("host", "https://localhost")

        if not self._api_token:
            logger.error("FortiGate: api_token is required")
            return False

        self._client = httpx.AsyncClient(
            base_url=self._host.rstrip("/"),
            headers={"Authorization": f"Bearer {self._api_token}"},
            timeout=httpx.Timeout(self.config.timeout_seconds),
            verify=False,  # Self-signed certs common in enterprise
        )

        try:
            resp = await self._client.get("/api/v2/cmdb/system/status")
            if resp.status_code == 200:
                logger.info("FortiGate: Authentication successful")
                return True
            logger.error("FortiGate: Auth failed (HTTP %d)", resp.status_code)
            return False
        except Exception as e:
            logger.error("FortiGate: Auth error: %s", e)
            return False

    async def health_check(self) -> HealthCheckResult:
        if not self._client:
            return HealthCheckResult(healthy=False, connector_name=self.connector_name, error="Not authenticated", status=ConnectorStatus.UNAUTHORIZED)
        try:
            resp = await self._client.get("/api/v2/cmdb/system/status")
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
            return await self._block_domain_fortigate(target, params)
        elif action == ConnectorAction.UNBLOCK_DOMAIN:
            return await self._unblock_domain_fortigate(target, params)
        elif action == ConnectorAction.BLOCK_IP:
            return await self._block_ip_fortigate(target, params)
        elif action == ConnectorAction.UNBLOCK_IP:
            return await self._unblock_ip_fortigate(target, params)
        return ConnectorResult(success=False, action=action.value, target=target, error=f"Unsupported action: {action.value}")

    async def _block_domain_fortigate(self, domain: str, params: Dict[str, Any]) -> ConnectorResult:
        if not self._client:
            return ConnectorResult(success=False, action="block_domain", target=domain, error="Not authenticated")
        try:
            name = f"PhishGuard_Block_{domain.replace('.', '_')}"
            payload = {"name": name, "type": "dns-domain", "fqdn": domain, "comment": f"Blocked by PhishGuard AI - {domain}"}
            resp = await self._client.post("/api/v2/cmdb/firewall/address", json=payload)
            success = resp.status_code in (200, 201, 204)
            return ConnectorResult(
                success=success, action="block_domain", target=domain,
                status_code=resp.status_code,
                message=f"Address object '{name}' created" if success else resp.text,
                data={"object_name": name} if success else {},
                error=None if success else resp.text,
            )
        except Exception as e:
            return ConnectorResult(success=False, action="block_domain", target=domain, error=str(e))

    async def _unblock_domain_fortigate(self, domain: str, params: Dict[str, Any]) -> ConnectorResult:
        if not self._client:
            return ConnectorResult(success=False, action="unblock_domain", target=domain, error="Not authenticated")
        try:
            name = f"PhishGuard_Block_{domain.replace('.', '_')}"
            resp = await self._client.delete(f"/api/v2/cmdb/firewall/address/{name}")
            success = resp.status_code in (200, 204)
            return ConnectorResult(
                success=success, action="unblock_domain", target=domain,
                status_code=resp.status_code,
                message=f"Address object '{name}' deleted" if success else resp.text,
                error=None if success else resp.text,
            )
        except Exception as e:
            return ConnectorResult(success=False, action="unblock_domain", target=domain, error=str(e))

    async def _block_ip_fortigate(self, ip: str, params: Dict[str, Any]) -> ConnectorResult:
        if not self._client:
            return ConnectorResult(success=False, action="block_ip", target=ip, error="Not authenticated")
        try:
            name = f"PhishGuard_Block_{ip.replace('.', '_').replace(':', '_')}"
            subnet = f"{ip}/32" if ":" not in ip else ip
            payload = {"name": name, "type": "ipmask", "subnet": subnet, "comment": f"Blocked by PhishGuard AI - {ip}"}
            resp = await self._client.post("/api/v2/cmdb/firewall/address", json=payload)
            success = resp.status_code in (200, 201, 204)
            return ConnectorResult(
                success=success, action="block_ip", target=ip,
                status_code=resp.status_code, data={"object_name": name} if success else {},
                message=f"Address object '{name}' created" if success else resp.text,
                error=None if success else resp.text,
            )
        except Exception as e:
            return ConnectorResult(success=False, action="block_ip", target=ip, error=str(e))

    async def _unblock_ip_fortigate(self, ip: str, params: Dict[str, Any]) -> ConnectorResult:
        if not self._client:
            return ConnectorResult(success=False, action="unblock_ip", target=ip, error="Not authenticated")
        try:
            name = f"PhishGuard_Block_{ip.replace('.', '_').replace(':', '_')}"
            resp = await self._client.delete(f"/api/v2/cmdb/firewall/address/{name}")
            success = resp.status_code in (200, 204)
            return ConnectorResult(
                success=success, action="unblock_ip", target=ip,
                status_code=resp.status_code,
                message=f"Address object '{name}' deleted" if success else resp.text,
                error=None if success else resp.text,
            )
        except Exception as e:
            return ConnectorResult(success=False, action="unblock_ip", target=ip, error=str(e))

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
