"""
PhishGuard AI – Microsoft Defender Connector
===============================================
Phase 12.5: Microsoft Defender for Endpoint API connector.

Actions:
  - ISOLATE_HOST:  Isolate a device from the network
  - RELEASE_HOST:  Release a device from isolation
  - SCAN_ENDPOINT: Initiate a Microsoft Defender antivirus scan
  - COLLECT_ARTIFACTS: Collect investigation package from a device

Requires env vars:
  - PHISHGUARD_CONNECTOR_DEFENDER_TENANT_ID
  - PHISHGUARD_CONNECTOR_DEFENDER_CLIENT_ID
  - PHISHGUARD_CONNECTOR_DEFENDER_CLIENT_SECRET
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

MS_DEFENDER_SCOPE = "https://api.security.microsoft.com/.default"
MS_LOGIN_URL = "https://login.microsoftonline.com"
MS_DEFENDER_API = "https://api.security.microsoft.com/api"


class DefenderConnector(BaseSecurityConnector):
    """Microsoft Defender for Endpoint connector."""

    connector_name = "defender"
    connector_type = ConnectorType.ENDPOINT
    provider = "Microsoft Defender for Endpoint"
    supported_actions = [
        ConnectorAction.ISOLATE_HOST,
        ConnectorAction.RELEASE_HOST,
        ConnectorAction.SCAN_ENDPOINT,
        ConnectorAction.COLLECT_ARTIFACTS,
    ]

    def __init__(self, config: Optional[ConnectorConfig] = None, credentials: Optional[Dict[str, str]] = None) -> None:
        super().__init__(config, credentials)
        self._tenant_id: Optional[str] = None
        self._client_id: Optional[str] = None
        self._client_secret: Optional[str] = None
        self._access_token: Optional[str] = None
        self._client: Optional[httpx.AsyncClient] = None

    async def authenticate(self) -> bool:
        self._tenant_id = self._credentials.get("tenant_id")
        self._client_id = self._credentials.get("client_id")
        self._client_secret = self._credentials.get("client_secret")

        if not all([self._tenant_id, self._client_id, self._client_secret]):
            logger.error("Defender: tenant_id, client_id, and client_secret required")
            return False

        token_url = f"{MS_LOGIN_URL}/{self._tenant_id}/oauth2/v2.0/token"
        self._client = httpx.AsyncClient(timeout=httpx.Timeout(self.config.timeout_seconds))

        try:
            resp = await self._client.post(
                token_url,
                data={
                    "grant_type": "client_credentials",
                    "client_id": self._client_id,
                    "client_secret": self._client_secret,
                    "scope": MS_DEFENDER_SCOPE,
                },
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            if resp.status_code == 200:
                data = resp.json()
                self._access_token = data.get("access_token")
                self._client = httpx.AsyncClient(
                    base_url=MS_DEFENDER_API,
                    headers={"Authorization": f"Bearer {self._access_token}"},
                    timeout=httpx.Timeout(self.config.timeout_seconds),
                )
                logger.info("Defender: Authentication successful")
                return True
            logger.error("Defender: Auth failed (HTTP %d)", resp.status_code)
            return False
        except Exception as e:
            logger.error("Defender: Auth error: %s", e)
            return False

    async def health_check(self) -> HealthCheckResult:
        if not self._client or not self._access_token:
            return HealthCheckResult(healthy=False, connector_name=self.connector_name, error="Not authenticated", status=ConnectorStatus.UNAUTHORIZED)
        try:
            resp = await self._client.get("/machines?$top=1")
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
        elif action == ConnectorAction.COLLECT_ARTIFACTS:
            return await self._collect_artifacts(target, params)
        return ConnectorResult(success=False, action=action.value, target=target, error=f"Unsupported: {action.value}")

    async def _get_device_id(self, hostname: str) -> Optional[str]:
        """Get Microsoft Defender device ID by hostname."""
        try:
            resp = await self._client.get(f"/machines?$filter=computerDnsName eq '{hostname}'")
            if resp.status_code == 200:
                machines = resp.json().get("value", [])
                if machines:
                    return machines[0].get("id")
        except Exception:
            pass
        return None

    async def _isolate_host(self, hostname: str, params: Dict[str, Any]) -> ConnectorResult:
        if not self._client:
            return ConnectorResult(success=False, action="isolate_host", target=hostname, error="Not authenticated")
        try:
            device_id = params.get("device_id") or await self._get_device_id(hostname)
            if not device_id:
                return ConnectorResult(success=False, action="isolate_host", target=hostname, error=f"Device '{hostname}' not found in Defender")
            isolation_type = params.get("isolation_type", "Full")
            resp = await self._client.post(f"/machines/{device_id}/isolate", json={"IsolationType": isolation_type})
            success = resp.status_code in (200, 201, 202)
            return ConnectorResult(
                success=success, action="isolate_host", target=hostname,
                status_code=resp.status_code,
                message=f"Device '{hostname}' isolated" if success else resp.text,
                data={"device_id": device_id},
                error=None if success else resp.text,
            )
        except Exception as e:
            return ConnectorResult(success=False, action="isolate_host", target=hostname, error=str(e))

    async def _release_host(self, hostname: str, params: Dict[str, Any]) -> ConnectorResult:
        if not self._client:
            return ConnectorResult(success=False, action="release_host", target=hostname, error="Not authenticated")
        try:
            device_id = params.get("device_id") or await self._get_device_id(hostname)
            if not device_id:
                return ConnectorResult(success=False, action="release_host", target=hostname, error=f"Device '{hostname}' not found")
            resp = await self._client.post(f"/machines/{device_id}/unisolate")
            success = resp.status_code in (200, 201, 202)
            return ConnectorResult(
                success=success, action="release_host", target=hostname,
                status_code=resp.status_code, message=f"Device '{hostname}' released" if success else resp.text,
                error=None if success else resp.text,
            )
        except Exception as e:
            return ConnectorResult(success=False, action="release_host", target=hostname, error=str(e))

    async def _scan_endpoint(self, hostname: str, params: Dict[str, Any]) -> ConnectorResult:
        if not self._client:
            return ConnectorResult(success=False, action="scan_endpoint", target=hostname, error="Not authenticated")
        try:
            device_id = params.get("device_id") or await self._get_device_id(hostname)
            if not device_id:
                return ConnectorResult(success=False, action="scan_endpoint", target=hostname, error=f"Device '{hostname}' not found")
            scan_type = params.get("scan_type", "Quick")
            resp = await self._client.post(f"/machines/{device_id}/runAntivirusScan", json={"ScanType": scan_type})
            success = resp.status_code in (200, 201, 202)
            return ConnectorResult(
                success=success, action="scan_endpoint", target=hostname,
                status_code=resp.status_code, message=f"Scan initiated on '{hostname}'" if success else resp.text,
                error=None if success else resp.text,
            )
        except Exception as e:
            return ConnectorResult(success=False, action="scan_endpoint", target=hostname, error=str(e))

    async def _collect_artifacts(self, hostname: str, params: Dict[str, Any]) -> ConnectorResult:
        if not self._client:
            return ConnectorResult(success=False, action="collect_artifacts", target=hostname, error="Not authenticated")
        try:
            device_id = params.get("device_id") or await self._get_device_id(hostname)
            if not device_id:
                return ConnectorResult(success=False, action="collect_artifacts", target=hostname, error=f"Device '{hostname}' not found")
            comment = params.get("comment", "Investigation package requested by PhishGuard")
            resp = await self._client.post(f"/machines/{device_id}/collectInvestigationPackage", json={"Comment": comment})
            success = resp.status_code in (200, 201, 202)
            return ConnectorResult(
                success=success, action="collect_artifacts", target=hostname,
                status_code=resp.status_code,
                message=f"Investigation package requested for '{hostname}'" if success else resp.text,
                error=None if success else resp.text,
            )
        except Exception as e:
            return ConnectorResult(success=False, action="collect_artifacts", target=hostname, error=str(e))

    async def rollback_action(self, original_action: ConnectorAction, target: str, original_result: ConnectorResult) -> ConnectorResult:
        reverse_map = {
            ConnectorAction.ISOLATE_HOST: ConnectorAction.RELEASE_HOST,
            ConnectorAction.RELEASE_HOST: ConnectorAction.ISOLATE_HOST,
        }
        reverse = reverse_map.get(original_action)
        if not reverse:
            return ConnectorResult(success=False, action=f"rollback_{original_action.value}", target=target, error="No rollback defined")
        params = {"device_id": original_result.data.get("device_id", "")}
        return await self.execute_action(reverse, target, params)

    async def close(self) -> None:
        if self._client:
            await self._client.aclose()
