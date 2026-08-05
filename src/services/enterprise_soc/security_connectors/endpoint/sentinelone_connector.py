"""
PhishGuard AI – SentinelOne Connector
========================================
Phase 12.5: SentinelOne API connector for endpoint security.

Actions:
  - ISOLATE_HOST:  Isolate an endpoint from network
  - RELEASE_HOST:  Release an endpoint from isolation
  - SCAN_ENDPOINT: Initiate a scan on an endpoint

Requires env vars:
  - PHISHGUARD_CONNECTOR_SENTINELONE_API_TOKEN
  - PHISHGUARD_CONNECTOR_SENTINELONE_BASE_URL (e.g., https://your-instance.sentinelone.net)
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


class SentinelOneConnector(BaseSecurityConnector):
    """SentinelOne endpoint security connector."""

    connector_name = "sentinelone"
    connector_type = ConnectorType.ENDPOINT
    provider = "SentinelOne"
    supported_actions = [
        ConnectorAction.ISOLATE_HOST,
        ConnectorAction.RELEASE_HOST,
        ConnectorAction.SCAN_ENDPOINT,
    ]

    def __init__(self, config: Optional[ConnectorConfig] = None, credentials: Optional[Dict[str, str]] = None) -> None:
        super().__init__(config, credentials)
        self._api_token: Optional[str] = None
        self._base_url: Optional[str] = None
        self._client: Optional[httpx.AsyncClient] = None

    async def authenticate(self) -> bool:
        self._api_token = self._credentials.get("api_token")
        self._base_url = self._credentials.get("base_url", "").rstrip("/")

        if not self._api_token or not self._base_url:
            logger.error("SentinelOne: api_token and base_url required")
            return False

        self._client = httpx.AsyncClient(
            base_url=self._base_url,
            headers={"Authorization": f"APIToken {self._api_token}"},
            timeout=httpx.Timeout(self.config.timeout_seconds),
        )

        try:
            resp = await self._client.get("/web/api/v2.1/system/info")
            if resp.status_code == 200:
                logger.info("SentinelOne: Authentication successful")
                return True
            logger.error("SentinelOne: Auth failed (HTTP %d)", resp.status_code)
            return False
        except Exception as e:
            logger.error("SentinelOne: Auth error: %s", e)
            return False

    async def health_check(self) -> HealthCheckResult:
        if not self._client:
            return HealthCheckResult(healthy=False, connector_name=self.connector_name, error="Not authenticated", status=ConnectorStatus.UNAUTHORIZED)
        try:
            resp = await self._client.get("/web/api/v2.1/system/info")
            return HealthCheckResult(
                healthy=resp.status_code == 200, connector_name=self.connector_name,
                latency_ms=resp.elapsed.total_seconds() * 1000,
                status=ConnectorStatus.ACTIVE if resp.status_code == 200 else ConnectorStatus.ERROR,
            )
        except Exception as e:
            return HealthCheckResult(healthy=False, connector_name=self.connector_name, error=str(e), status=ConnectorStatus.ERROR)

    async def execute_action(self, action: ConnectorAction, target: str, parameters: Optional[Dict[str, Any]] = None) -> ConnectorResult:
        params = parameters or {}
        if action == ConnectorAction.ISOLATE_HOST:
            return await self._isolate_host(target, params)
        elif action == ConnectorAction.RELEASE_HOST:
            return await self._release_host(target, params)
        elif action == ConnectorAction.SCAN_ENDPOINT:
            return await self._scan_endpoint(target, params)
        return ConnectorResult(success=False, action=action.value, target=target, error=f"Unsupported: {action.value}")

    async def _isolate_host(self, hostname: str, params: Dict[str, Any]) -> ConnectorResult:
        if not self._client:
            return ConnectorResult(success=False, action="isolate_host", target=hostname, error="Not authenticated")
        try:
            agent_uuid = params.get("uuid", hostname)
            payload = {"data": {"agentUuid": agent_uuid, "actions": ["disconnect"]}}
            resp = await self._client.post("/web/api/v2.1/agents/actions/disconnect", json=payload)
            success = resp.status_code in (200, 202, 204)
            return ConnectorResult(
                success=success, action="isolate_host", target=hostname,
                status_code=resp.status_code,
                message="Host isolated" if success else resp.text,
                data=resp.json() if success else {},
                error=None if success else resp.text,
            )
        except Exception as e:
            return ConnectorResult(success=False, action="isolate_host", target=hostname, error=str(e))

    async def _release_host(self, hostname: str, params: Dict[str, Any]) -> ConnectorResult:
        if not self._client:
            return ConnectorResult(success=False, action="release_host", target=hostname, error="Not authenticated")
        try:
            agent_uuid = params.get("uuid", hostname)
            payload = {"data": {"agentUuid": agent_uuid, "actions": ["reconnect"]}}
            resp = await self._client.post("/web/api/v2.1/agents/actions/reconnect", json=payload)
            success = resp.status_code in (200, 202, 204)
            return ConnectorResult(
                success=success, action="release_host", target=hostname,
                status_code=resp.status_code,
                message="Host released from isolation" if success else resp.text,
                error=None if success else resp.text,
            )
        except Exception as e:
            return ConnectorResult(success=False, action="release_host", target=hostname, error=str(e))

    async def _scan_endpoint(self, hostname: str, params: Dict[str, Any]) -> ConnectorResult:
        if not self._client:
            return ConnectorResult(success=False, action="scan_endpoint", target=hostname, error="Not authenticated")
        try:
            agent_uuid = params.get("uuid", hostname)
            payload = {"data": {"agentUuid": agent_uuid, "actions": ["initiate-scan"]}}
            resp = await self._client.post("/web/api/v2.1/agents/actions/initiate-scan", json=payload)
            success = resp.status_code in (200, 202, 204)
            return ConnectorResult(
                success=success, action="scan_endpoint", target=hostname,
                status_code=resp.status_code,
                message="Scan initiated" if success else resp.text,
                error=None if success else resp.text,
            )
        except Exception as e:
            return ConnectorResult(success=False, action="scan_endpoint", target=hostname, error=str(e))

    async def rollback_action(self, original_action: ConnectorAction, target: str, original_result: ConnectorResult) -> ConnectorResult:
        reverse_map = {
            ConnectorAction.ISOLATE_HOST: ConnectorAction.RELEASE_HOST,
            ConnectorAction.RELEASE_HOST: ConnectorAction.ISOLATE_HOST,
        }
        reverse = reverse_map.get(original_action)
        if not reverse:
            return ConnectorResult(success=False, action=f"rollback_{original_action.value}", target=target, error="No rollback defined")
        return await self.execute_action(reverse, target)

    async def close(self) -> None:
        if self._client:
            await self._client.aclose()
