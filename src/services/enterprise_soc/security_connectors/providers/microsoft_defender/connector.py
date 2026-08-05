"""MicrosoftDefenderConnector — enterprise endpoint connector with CircuitBreaker.

Integrates with Microsoft Defender for Endpoint via Graph Security API.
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
from src.services.enterprise_soc.security_connectors.providers.microsoft_defender.client import (
    DefenderClient,
)

logger = logging.getLogger(__name__)


class MicrosoftDefenderConnector(BaseSecurityConnector):
    """Enterprise Microsoft Defender for Endpoint connector."""

    connector_name = "microsoft_defender"
    connector_type = ConnectorType.ENDPOINT
    supported_actions = [
        ConnectorAction.ISOLATE_HOST,
        ConnectorAction.RELEASE_HOST,
        ConnectorAction.GET_ALERTS,
        ConnectorAction.GET_DEVICE_INFO,
    ]

    def __init__(
        self,
        tenant_id: str = "",
        client_id: str = "",
        client_secret: str = "",
        timeout: float = 30.0,
        **kwargs: Any,
    ):
        super().__init__(**kwargs)
        self._tenant_id = tenant_id
        self._client_id = client_id
        self._client_secret = client_secret
        self._timeout = timeout
        self._client: Optional[DefenderClient] = None

    async def authenticate(self) -> bool:
        """Authenticate with Microsoft Defender via Azure AD."""
        tenant_id = self._tenant_id or self._get_credential("DEFENDER_TENANT_ID") or ""
        client_id = self._client_id or self._get_credential("DEFENDER_CLIENT_ID") or ""
        client_secret = self._client_secret or self._get_credential("DEFENDER_CLIENT_SECRET") or ""

        if not tenant_id or not client_id or not client_secret:
            logger.error("Microsoft Defender: Missing Azure AD credentials")
            return False

        self._client = DefenderClient(
            tenant_id=tenant_id,
            client_id=client_id,
            client_secret=client_secret,
            timeout=self._timeout,
        )

        health = await self._client.health_check()
        if health.get("connected"):
            logger.info("Microsoft Defender authentication successful")
            return True

        logger.error(f"Microsoft Defender authentication failed: {health.get('error')}")
        return False

    async def health_check(self) -> HealthCheckResult:
        """Check Microsoft Defender API connectivity."""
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
        """Execute a Microsoft Defender action."""
        start = time.monotonic()

        if not self._client:
            return ConnectorExecutionResponse(
                success=False, action=action.value, target=target,
                error_type="AUTH_FAILED",
                message="Microsoft Defender connector not authenticated",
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
                message=f"Microsoft Defender {action.value} completed",
            )
        except Exception as e:
            elapsed = time.monotonic() - start
            logger.error(f"Microsoft Defender {action.value} failed for {target}: {e}")
            return ConnectorExecutionResponse(
                success=False, action=action.value, target=target,
                error_type="CONNECTOR_ERROR", message=str(e),
                connector_name=self.connector_name,
                duration_ms=round(elapsed * 1000, 2),
            )

    def _get_action_handler(self, action: ConnectorAction) -> Optional[Any]:
        handlers = {
            ConnectorAction.ISOLATE_HOST: self._handle_isolate_device,
            ConnectorAction.RELEASE_HOST: self._handle_release_device,
            ConnectorAction.GET_ALERTS: self._handle_get_alerts,
            ConnectorAction.GET_DEVICE_INFO: self._handle_get_device_info,
        }
        return handlers.get(action)

    async def _handle_isolate_device(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        if not self._client:
            return {"error": "Connector authentication required", "action": "isolate_device"}
        return await self._client.isolate_device(target)

    async def _handle_release_device(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        if not self._client:
            return {"error": "Connector authentication required", "action": "release_device"}
        return await self._client.release_device(target)

    async def _handle_get_alerts(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        if not self._client:
            return {"error": "Connector authentication required", "action": "get_alerts"}
        severity = params.get("severity")
        alerts = await self._client.get_alerts(
            device_id=target if target else None,
            severity=severity,
        )
        return {
            "total_alerts": len(alerts),
            "alerts": [
                {
                    "id": a.alert_id,
                    "title": a.title,
                    "severity": a.severity,
                    "status": a.status,
                    "category": a.category,
                    "created_time": a.created_time,
                }
                for a in alerts
            ],
        }

    async def _handle_get_device_info(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        if not self._client:
            return {"error": "Connector authentication required", "action": "get_device_info"}
        info = await self._client.get_device_info(target)
        if info is None:
            return {"device_found": False, "device_name": target}
        return {
            "device_found": True,
            "device_id": info.device_id,
            "device_name": info.device_name,
            "os_platform": info.os_platform,
            "os_version": info.os_version,
            "health_status": info.health_status,
            "risk_score": info.risk_score,
            "exposure_level": info.exposure_level,
            "isolation_status": info.isolation_status,
            "total_alerts": info.total_alerts,
            "critical_alerts": info.critical_alerts,
        }

    async def rollback_action(
        self,
        action: ConnectorAction,
        target: str,
        execution_data: Optional[dict[str, Any]] = None,
    ) -> ConnectorExecutionResponse:
        """Rollback a Defender action."""
        if action == ConnectorAction.ISOLATE_HOST:
            return await self.execute_action(ConnectorAction.RELEASE_HOST, target)
        return ConnectorExecutionResponse(
            success=True, action=f"rollback_{action.value}", target=target,
            message="No rollback needed", connector_name=self.connector_name,
            duration_ms=0.0,
        )
