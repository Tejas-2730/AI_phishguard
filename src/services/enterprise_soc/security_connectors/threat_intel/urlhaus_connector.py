"""
PhishGuard AI – URLhaus Connector
======================================
Phase 12.5: URLhaus (abuse.ch) threat intelligence API connector.

Actions:
  - CHECK_REPUTATION: Check if a URL/domain is listed on URLhaus
  - SUBMIT_URL:       Submit a malicious URL to URLhaus
  - GET_IOC_DETAILS:  Get details about a known malicious URL

Note: URLhaus is a free API, no API key required for lookups.
      Submission requires an API key from abuse.ch.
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

URLHAUS_API = "https://urlhaus-api.abuse.ch/v1"


class URLhausConnector(BaseSecurityConnector):
    """URLhaus threat intelligence connector."""

    connector_name = "urlhaus_security"
    connector_type = ConnectorType.THREAT_INTEL
    provider = "URLhaus (abuse.ch)"
    supported_actions = [
        ConnectorAction.CHECK_REPUTATION,
        ConnectorAction.SUBMIT_URL,
        ConnectorAction.GET_IOC_DETAILS,
    ]

    def __init__(self, config: Optional[ConnectorConfig] = None, credentials: Optional[Dict[str, str]] = None) -> None:
        super().__init__(config, credentials)
        self._api_key: Optional[str] = None
        self._client: Optional[httpx.AsyncClient] = None

    async def authenticate(self) -> bool:
        self._api_key = self._credentials.get("api_key", "")
        self._client = httpx.AsyncClient(
            base_url=URLHAUS_API,
            timeout=httpx.Timeout(self.config.timeout_seconds),
        )
        try:
            resp = await self._client.post("/url/", data={"url": "https://example.com"})
            logger.info("URLhaus: Authentication successful (public API)")
            return True
        except Exception as e:
            logger.error("URLhaus: Connection error: %s", e)
            return False

    async def health_check(self) -> HealthCheckResult:
        if not self._client:
            return HealthCheckResult(healthy=False, connector_name=self.connector_name, error="Not initialized", status=ConnectorStatus.UNAUTHORIZED)
        try:
            resp = await self._client.post("/url/", data={"url": "https://google.com"})
            return HealthCheckResult(
                healthy=resp.status_code in (200, 404),
                connector_name=self.connector_name,
                latency_ms=resp.elapsed.total_seconds() * 1000,
                status=ConnectorStatus.ACTIVE,
                message="URLhaus API reachable",
            )
        except Exception as e:
            return HealthCheckResult(healthy=False, connector_name=self.connector_name, error=str(e), status=ConnectorStatus.ERROR)

    async def execute_action(self, action: ConnectorAction, target: str, parameters: Optional[Dict[str, Any]] = None) -> ConnectorResult:
        params = parameters or {}
        if action == ConnectorAction.CHECK_REPUTATION:
            return await self._check_url(target, params)
        elif action == ConnectorAction.SUBMIT_URL:
            return await self._submit_url(target, params)
        elif action == ConnectorAction.GET_IOC_DETAILS:
            return await self._get_url_details(target, params)
        return ConnectorResult(success=False, action=action.value, target=target, error=f"Unsupported: {action.value}")

    async def _check_url(self, target: str, params: Dict[str, Any]) -> ConnectorResult:
        if not self._client:
            return ConnectorResult(success=False, action="check_reputation", target=target, error="Not initialized")
        try:
            resp = await self._client.post("/url/", data={"url": target})
            data = resp.json()
            if data.get("query_status") == "ok":
                url_info = data.get("url_info", {})
                threat = data.get("threat", "")
                tags = data.get("tags", [])
                return ConnectorResult(
                    success=True, action="check_reputation", target=target,
                    status_code=resp.status_code,
                    message=f"URL listed on URLhaus: {threat}",
                    data={
                        "url": target, "threat": threat, "tags": tags,
                        "urlhaus_id": url_info.get("id"),
                        "date_added": url_info.get("date_added"),
                    },
                )
            elif data.get("query_status") == "no_results":
                return ConnectorResult(
                    success=True, action="check_reputation", target=target,
                    status_code=resp.status_code, message="URL not found in URLhaus",
                    data={"url": target, "found": False},
                )
            return ConnectorResult(
                success=False, action="check_reputation", target=target,
                status_code=resp.status_code, error=str(data),
            )
        except Exception as e:
            return ConnectorResult(success=False, action="check_reputation", target=target, error=str(e))

    async def _submit_url(self, target: str, params: Dict[str, Any]) -> ConnectorResult:
        if not self._client:
            return ConnectorResult(success=False, action="submit_url", target=target, error="Not initialized")
        if not self._api_key:
            return ConnectorResult(success=False, action="submit_url", target=target, error="API key required for URL submission")
        try:
            resp = await self._client.post("/urlbulk/", data={"url": target, "auth": self._api_key})
            data = resp.json()
            success = data.get("query_status") == "ok"
            return ConnectorResult(
                success=success, action="submit_url", target=target,
                status_code=resp.status_code,
                message="URL submitted to URLhaus" if success else str(data),
                data=data,
                error=None if success else str(data),
            )
        except Exception as e:
            return ConnectorResult(success=False, action="submit_url", target=target, error=str(e))

    async def _get_url_details(self, target: str, params: Dict[str, Any]) -> ConnectorResult:
        return await self._check_url(target, params)

    async def rollback_action(self, original_action: ConnectorAction, target: str, original_result: ConnectorResult) -> ConnectorResult:
        return ConnectorResult(success=True, action=f"rollback_{original_action.value}", target=target, message="Read-only action, no rollback needed")

    async def close(self) -> None:
        if self._client:
            await self._client.aclose()
