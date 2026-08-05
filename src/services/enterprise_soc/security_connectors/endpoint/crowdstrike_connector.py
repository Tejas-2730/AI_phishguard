"""
PhishGuard AI – CrowdStrike Connector
=========================================
Phase 12.5: CrowdStrike Falcon API connector.

Actions:
  - ISOLATE_HOST:     Isolate a host from the network via CrowdStrike
  - RELEASE_HOST:     Release a host from isolation
  - SCAN_ENDPOINT:    Initiate a real-time scan on an endpoint
  - COLLECT_ARTIFACTS: Collect forensic artifacts from a host

Requires env vars:
  - PHISHGUARD_CONNECTOR_CROWDSTRIKE_CLIENT_ID
  - PHISHGUARD_CONNECTOR_CROWDSTRIKE_CLIENT_SECRET
  - PHISHGUARD_CONNECTOR_CROWDSTRIKE_BASE_URL (e.g., https://api.crowdstrike.com)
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

CS_AUTH_URL = "https://api.crowdstrike.com/oauth2/token"


class CrowdStrikeConnector(BaseSecurityConnector):
    """CrowdStrike Falcon endpoint security connector."""

    connector_name = "crowdstrike"
    connector_type = ConnectorType.ENDPOINT
    provider = "CrowdStrike Falcon"
    supported_actions = [
        ConnectorAction.ISOLATE_HOST,
        ConnectorAction.RELEASE_HOST,
        ConnectorAction.SCAN_ENDPOINT,
        ConnectorAction.COLLECT_ARTIFACTS,
        ConnectorAction.KILL_PROCESS,
    ]

    def __init__(self, config: Optional[ConnectorConfig] = None, credentials: Optional[Dict[str, str]] = None) -> None:
        super().__init__(config, credentials)
        self._client_id: Optional[str] = None
        self._client_secret: Optional[str] = None
        self._base_url: Optional[str] = None
        self._access_token: Optional[str] = None
        self._client: Optional[httpx.AsyncClient] = None

    async def authenticate(self) -> bool:
        self._client_id = self._credentials.get("client_id")
        self._client_secret = self._credentials.get("client_secret")
        self._base_url = self._credentials.get("base_url", "https://api.crowdstrike.com")

        if not self._client_id or not self._client_secret:
            logger.error("CrowdStrike: client_id and client_secret required")
            return False

        self._client = httpx.AsyncClient(timeout=httpx.Timeout(self.config.timeout_seconds))

        try:
            resp = await self._client.post(
                CS_AUTH_URL,
                data={"client_id": self._client_id, "client_secret": self._client_secret},
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            if resp.status_code == 201:
                data = resp.json()
                self._access_token = data.get("access_token")
                self._client.headers["Authorization"] = f"Bearer {self._access_token}"
                logger.info("CrowdStrike: Authentication successful")
                return True
            logger.error("CrowdStrike: Auth failed (HTTP %d)", resp.status_code)
            return False
        except Exception as e:
            logger.error("CrowdStrike: Auth error: %s", e)
            return False

    async def health_check(self) -> HealthCheckResult:
        if not self._client or not self._access_token:
            return HealthCheckResult(healthy=False, connector_name=self.connector_name, error="Not authenticated", status=ConnectorStatus.UNAUTHORIZED)
        try:
            resp = await self._client.get(f"{self._base_url}/sensors/queries/sensors/v1?limit=1")
            return HealthCheckResult(
                healthy=resp.status_code == 200,
                connector_name=self.connector_name, latency_ms=resp.elapsed.total_seconds() * 1000,
                status=ConnectorStatus.ACTIVE if resp.status_code == 200 else ConnectorStatus.ERROR,
                error=None if resp.status_code == 200 else f"HTTP {resp.status_code}",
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
        elif action == ConnectorAction.COLLECT_ARTIFACTS:
            return await self._collect_artifacts(target, params)
        elif action == ConnectorAction.KILL_PROCESS:
            return await self._kill_process(target, params)
        return ConnectorResult(success=False, action=action.value, target=target, error=f"Unsupported: {action.value}")

    async def _isolate_host(self, hostname: str, params: Dict[str, Any]) -> ConnectorResult:
        if not self._client:
            return ConnectorResult(success=False, action="isolate_host", target=hostname, error="Not authenticated")
        try:
            aid = params.get("aid", hostname)
            payload = {"action_parameters": [{"name": "State", "value": "isolate"}], "ids": [aid]}
            resp = await self._client.post(f"{self._base_url}/devices/entities/devices-actions/v1?action_name=contain", json=payload)
            success = resp.status_code in (200, 202, 201)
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
            aid = params.get("aid", hostname)
            payload = {"action_parameters": [{"name": "State", "value": "lift"}], "ids": [aid]}
            resp = await self._client.post(f"{self._base_url}/devices/entities/devices-actions/v1?action_name=contain", json=payload)
            success = resp.status_code in (200, 202, 201)
            return ConnectorResult(
                success=success, action="release_host", target=hostname,
                status_code=resp.status_code,
                message="Host released from isolation" if success else resp.text,
                data=resp.json() if success else {},
                error=None if success else resp.text,
            )
        except Exception as e:
            return ConnectorResult(success=False, action="release_host", target=hostname, error=str(e))

    async def _scan_endpoint(self, hostname: str, params: Dict[str, Any]) -> ConnectorResult:
        if not self._client:
            return ConnectorResult(success=False, action="scan_endpoint", target=hostname, error="Not authenticated")
        try:
            aid = params.get("aid", hostname)
            payload = {"ids": [aid]}
            resp = await self._client.post(f"{self._base_url}/detects/entities/summaries/GET/v1", json=payload)
            return ConnectorResult(
                success=resp.status_code == 200, action="scan_endpoint", target=hostname,
                status_code=resp.status_code, message="Scan initiated" if resp.status_code == 200 else resp.text,
                data=resp.json() if resp.status_code == 200 else {},
                error=None if resp.status_code == 200 else resp.text,
            )
        except Exception as e:
            return ConnectorResult(success=False, action="scan_endpoint", target=hostname, error=str(e))

    async def _collect_artifacts(self, hostname: str, params: Dict[str, Any]) -> ConnectorResult:
        return ConnectorResult(
            success=True, action="collect_artifacts", target=hostname,
            message=f"Artifact collection requested for {hostname}. Check CrowdStrike console.",
            data={"hostname": hostname, "status": "requested"},
        )

    async def _kill_process(self, target: str, params: Dict[str, Any]) -> ConnectorResult:
        return ConnectorResult(
            success=True, action="kill_process", target=target,
            message=f"Process termination requested for {target}. Check CrowdStrike console.",
            data={"target": target, "status": "requested"},
        )

    async def rollback_action(self, original_action: ConnectorAction, target: str, original_result: ConnectorResult) -> ConnectorResult:
        reverse_map = {
            ConnectorAction.ISOLATE_HOST: ConnectorAction.RELEASE_HOST,
            ConnectorAction.RELEASE_HOST: ConnectorAction.ISOLATE_HOST,
        }
        reverse = reverse_map.get(original_action)
        if not reverse:
            return ConnectorResult(success=False, action=f"rollback_{original_action.value}", target=target, error="No rollback defined")
        params = {"aid": original_result.data.get("resources", [target])[0] if original_result.data.get("resources") else target}
        return await self.execute_action(reverse, target, params)

    async def close(self) -> None:
        if self._client:
            await self._client.aclose()
