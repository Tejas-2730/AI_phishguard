"""CrowdStrikeConnector — enterprise endpoint connector with CircuitBreaker.

Integrates with CrowdStrike Falcon API for host isolation and containment.
"""

import logging
import time
from typing import Any, Optional

from src.services.enterprise_soc.security_connectors.base_connector import (
    BaseSecurityConnector,
)
from src.services.enterprise_soc.security_connectors.connector_models import (
    ConnectorAction,
    ConnectorExecutionResponse,
    HealthCheckResult,
    ConnectorType,
)
from src.services.enterprise_soc.security_connectors.providers.crowdstrike.client import (
    CrowdStrikeClient,
)

logger = logging.getLogger(__name__)


class CrowdStrikeConnector(BaseSecurityConnector):
    """Enterprise CrowdStrike Falcon endpoint connector."""

    connector_name = "crowdstrike"
    connector_type = ConnectorType.ENDPOINT
    supported_actions = [
        ConnectorAction.ISOLATE_HOST,
        ConnectorAction.RELEASE_HOST,
        ConnectorAction.GET_HOST_STATUS,
    ]

    def __init__(
        self,
        client_id: str = "",
        client_secret: str = "",
        timeout: float = 30.0,
        **kwargs: Any,
    ):
        super().__init__(**kwargs)
        self._client_id = client_id
        self._client_secret = client_secret
        self._timeout = timeout
        self._client: Optional[CrowdStrikeClient] = None

    async def authenticate(self) -> bool:
        """Authenticate with CrowdStrike Falcon API."""
        client_id = self._client_id or self._get_credential("CROWDSTRIKE_CLIENT_ID") or ""
        client_secret = self._client_secret or self._get_credential("CROWDSTRIKE_CLIENT_SECRET") or ""

        if not client_id or not client_secret:
            logger.error("CrowdStrike: Missing client credentials")
            return False

        self._client = CrowdStrikeClient(
            client_id=client_id,
            client_secret=client_secret,
            timeout=self._timeout,
        )

        health = await self._client.health_check()
        if health.get("connected"):
            logger.info("CrowdStrike authentication successful")
            return True

        logger.error(f"CrowdStrike authentication failed: {health.get('error')}")
        return False

    async def health_check(self) -> HealthCheckResult:
        """Check CrowdStrike API connectivity."""
        if not self._client:
            return HealthCheckResult(healthy=False, message="Not authenticated", latency_ms=0.0)
        try:
            start = time.monotonic()
            health = await self._client.health_check()
            elapsed = time.monotonic() - start
            return HealthCheckResult(
                healthy=health.get("connected", False),
                message=health.get("status", "unknown"),
                latency_ms=round(elapsed * 1000, 2),
            )
        except Exception as e:
            return HealthCheckResult(healthy=False, message=str(e), latency_ms=0.0)

    async def execute_action(
        self,
        action: ConnectorAction,
        target: str,
        parameters: Optional[dict[str, Any]] = None,
    ) -> ConnectorExecutionResponse:
        """Execute a CrowdStrike action."""
        start = time.monotonic()

        if not self._client:
            return ConnectorExecutionResponse(
                success=False, action=action.value, target=target,
                error_type="AUTH_FAILED",
                message="CrowdStrike connector not authenticated",
                connector_name=self.connector_name, duration_ms=0.0,
            )

        handler = self._get_action_handler(action)
        if handler is None:
            return ConnectorExecutionResponse(
                success=False, action=action.value, target=target,
                error_type="CONNECTOR_ERROR",
                message=f"Unsupported action: {action.value}",
                connector_name=self.connector_name, duration_ms=0.0,
            )

        try:
            result = await handler(target, parameters or {})
            elapsed = time.monotonic() - start
            return ConnectorExecutionResponse(
                success=True, action=action.value, target=target,
                connector_name=self.connector_name,
                duration_ms=round(elapsed * 1000, 2),
                data=result,
                message=f"CrowdStrike {action.value} completed",
            )
        except Exception as e:
            elapsed = time.monotonic() - start
            logger.error(f"CrowdStrike {action.value} failed for {target}: {e}")
            return ConnectorExecutionResponse(
                success=False, action=action.value, target=target,
                error_type="CONNECTOR_ERROR", message=str(e),
                connector_name=self.connector_name,
                duration_ms=round(elapsed * 1000, 2),
            )

    def _get_action_handler(self, action: ConnectorAction) -> Optional[Any]:
        handlers = {
            ConnectorAction.ISOLATE_HOST: self._handle_isolate_host,
            ConnectorAction.RELEASE_HOST: self._handle_release_host,
            ConnectorAction.GET_HOST_STATUS: self._handle_get_host_status,
        }
        return handlers.get(action)

    async def _handle_isolate_host(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        if not self._client:
            return {"error": "Connector authentication required", "action": "isolate_host"}
        return await self._client.isolate_host(target)

    async def _handle_release_host(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        if not self._client:
            return {"error": "Connector authentication required", "action": "release_host"}
        return await self._client.release_host(target)

    async def _handle_get_host_status(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        if not self._client:
            return {"error": "Connector authentication required", "action": "get_host_status"}
        status = await self._client.get_host_status(target)
        return {
            "device_id": status.device_id,
            "hostname": status.hostname,
            "contained": status.contained,
            "status": status.status,
            "platform": status.platform,
            "os_version": status.os_version,
            "last_seen": status.last_seen,
        }

    async def rollback_action(
        self,
        action: ConnectorAction,
        target: str,
        execution_data: Optional[dict[str, Any]] = None,
    ) -> ConnectorExecutionResponse:
        """Rollback a CrowdStrike action."""
        if action != ConnectorAction.ISOLATE_HOST:
            return ConnectorExecutionResponse(
                success=True, action=f"rollback_{action.value}", target=target,
                message="No rollback needed", connector_name=self.connector_name,
                duration_ms=0.0,
            )
        return await self.execute_action(ConnectorAction.RELEASE_HOST, target)
