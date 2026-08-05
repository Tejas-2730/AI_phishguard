"""CloudflareConnector — enterprise firewall connector with CircuitBreaker.

Integrates with the Cloudflare REST API v4 via the CloudflareClient SDK layer.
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
from src.services.enterprise_soc.security_connectors.providers.cloudflare.client import (
    CloudflareClient,
)

logger = logging.getLogger(__name__)


class CloudflareConnector(BaseSecurityConnector):
    """Enterprise Cloudflare firewall connector with full action support."""

    connector_name = "cloudflare"
    connector_type = ConnectorType.FIREWALL
    supported_actions = [
        ConnectorAction.BLOCK_DOMAIN,
        ConnectorAction.UNBLOCK_DOMAIN,
        ConnectorAction.GET_DOMAIN_STATUS,
        ConnectorAction.GET_ZONE_INFO,
        ConnectorAction.BLOCK_IP,
        ConnectorAction.UNBLOCK_IP,
    ]

    def __init__(
        self,
        api_token: str = "",
        api_email: str = "",
        api_key: str = "",
        timeout: float = 30.0,
        **kwargs: Any,
    ):
        super().__init__(**kwargs)
        self._api_token = api_token
        self._api_email = api_email
        self._api_key = api_key
        self._timeout = timeout
        self._client: Optional[CloudflareClient] = None

    async def authenticate(self) -> bool:
        """Authenticate with Cloudflare API."""
        token = self._api_token or self._get_credential("CLOUDFLARE_API_TOKEN") or ""
        email = self._api_email or self._get_credential("CLOUDFLARE_API_EMAIL") or ""
        key = self._api_key or self._get_credential("CLOUDFLARE_API_KEY") or ""

        if not token and not key:
            logger.error("Cloudflare: No API token or key configured")
            return False

        self._client = CloudflareClient(
            api_token=token,
            api_email=email,
            api_key=key,
            timeout=self._timeout,
        )

        health = await self._client.health_check()
        if health.get("connected"):
            logger.info("Cloudflare authentication successful")
            return True

        logger.error(f"Cloudflare authentication failed: {health.get('error')}")
        return False

    async def health_check(self) -> HealthCheckResult:
        """Check Cloudflare API connectivity."""
        if not self._client:
            return HealthCheckResult(
                healthy=False,
                message="Not authenticated",
                latency_ms=0.0,
            )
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
            return HealthCheckResult(
                healthy=False,
                message=str(e),
                latency_ms=0.0,
            )

    async def execute_action(
        self,
        action: ConnectorAction,
        target: str,
        parameters: Optional[dict[str, Any]] = None,
    ) -> ConnectorExecutionResponse:
        """Execute a Cloudflare action."""
        start = time.monotonic()
        params = parameters or {}

        if not self._client:
            return ConnectorExecutionResponse(
                success=False,
                action=action.value,
                target=target,
                error_type="AUTH_FAILED",
                message="Cloudflare connector not authenticated",
                connector_name=self.connector_name,
                duration_ms=0.0,
            )

        handler = self._get_action_handler(action)
        if handler is None:
            return ConnectorExecutionResponse(
                success=False,
                action=action.value,
                target=target,
                error_type="CONNECTOR_ERROR",
                message=f"Unsupported action: {action.value}",
                connector_name=self.connector_name,
                duration_ms=0.0,
            )

        try:
            result = await handler(target, params)
            elapsed = time.monotonic() - start
            return ConnectorExecutionResponse(
                success=True,
                action=action.value,
                target=target,
                connector_name=self.connector_name,
                duration_ms=round(elapsed * 1000, 2),
                data=result,
                message=f"Cloudflare {action.value} completed",
            )
        except Exception as e:
            elapsed = time.monotonic() - start
            logger.error(f"Cloudflare {action.value} failed for {target}: {e}")
            return ConnectorExecutionResponse(
                success=False,
                action=action.value,
                target=target,
                error_type="CONNECTOR_ERROR",
                message=str(e),
                connector_name=self.connector_name,
                duration_ms=round(elapsed * 1000, 2),
            )

    def _get_action_handler(self, action: ConnectorAction) -> Optional[Any]:
        """Map action to handler method."""
        handlers = {
            ConnectorAction.BLOCK_DOMAIN: self._handle_block_domain,
            ConnectorAction.UNBLOCK_DOMAIN: self._handle_unblock_domain,
            ConnectorAction.GET_DOMAIN_STATUS: self._handle_get_domain_status,
            ConnectorAction.GET_ZONE_INFO: self._handle_get_zone_info,
            ConnectorAction.BLOCK_IP: self._handle_block_ip,
            ConnectorAction.UNBLOCK_IP: self._handle_unblock_ip,
        }
        return handlers.get(action)

    async def _handle_block_domain(
        self, target: str, params: dict[str, Any]
    ) -> dict[str, Any]:
        if not self._client:
            return {
                "error": "Connector authentication required",
                "action": "block_domain",
                "target": target,
            }
        rule = await self._client.block_domain(target)
        return {
            "rule_id": rule.rule_id,
            "zone_id": rule.zone_id,
            "action": rule.action,
            "expression": rule.expression,
            "status": rule.status,
        }

    async def _handle_unblock_domain(
        self, target: str, params: dict[str, Any]
    ) -> dict[str, Any]:
        if not self._client:
            return {
                "error": "Connector authentication required",
                "action": "unblock_domain",
                "target": target,
            }
        success = await self._client.unblock_domain(target)
        return {"unblocked": success, "domain": target}

    async def _handle_get_domain_status(
        self, target: str, params: dict[str, Any]
    ) -> dict[str, Any]:
        if not self._client:
            return {
                "error": "Connector authentication required",
                "action": "get_domain_status",
                "target": target,
            }
        status = await self._client.get_domain_status(target)
        return {
            "domain": status.domain,
            "zone_found": status.zone_found,
            "zone_name": status.zone_name,
            "zone_status": status.zone_status,
            "blocked": status.blocked,
            "dns_record_count": len(status.dns_records),
            "firewall_rule_count": len(status.firewall_rules),
        }

    async def _handle_get_zone_info(
        self, target: str, params: dict[str, Any]
    ) -> dict[str, Any]:
        if not self._client:
            return {
                "error": "Connector authentication required",
                "action": "get_zone_info",
                "target": target,
            }
        zone = await self._client.get_zone(target)
        if zone is None:
            return {"zone_found": False, "zone_name": target}
        return {
            "zone_found": True,
            "zone_id": zone.zone_id,
            "zone_name": zone.name,
            "status": zone.status,
            "plan": zone.plan,
            "paused": zone.paused,
            "name_servers": zone.name_servers,
        }

    async def _handle_block_ip(
        self, target: str, params: dict[str, Any]
    ) -> dict[str, Any]:
        if not self._client:
            return {
                "error": "Connector authentication required",
                "action": "block_ip",
                "target": target,
            }
        rule = await self._client.block_ip(target)
        return {
            "rule_id": rule.rule_id,
            "zone_id": rule.zone_id,
            "expression": rule.expression,
            "status": rule.status,
        }

    async def _handle_unblock_ip(
        self, target: str, params: dict[str, Any]
    ) -> dict[str, Any]:
        if not self._client:
            return {
                "error": "Connector authentication required",
                "action": "unblock_ip",
                "target": target,
            }
        success = await self._client.unblock_ip(target)
        return {"unblocked": success, "ip": target}

    # ──────────────────────────────────────────────
    # Rollback support
    # ──────────────────────────────────────────────

    async def rollback_action(
        self,
        action: ConnectorAction,
        target: str,
        execution_data: Optional[dict[str, Any]] = None,
    ) -> ConnectorExecutionResponse:
        """Rollback a Cloudflare action."""
        rollback_map = {
            ConnectorAction.BLOCK_DOMAIN: self._rollback_block_domain,
            ConnectorAction.BLOCK_IP: self._rollback_block_ip,
        }
        handler = rollback_map.get(action)
        if handler is None:
            return ConnectorExecutionResponse(
                success=True,
                action=f"rollback_{action.value}",
                target=target,
                message="No rollback needed for this action",
                connector_name=self.connector_name,
                duration_ms=0.0,
            )
        start = time.monotonic()
        try:
            result = await handler(target, execution_data)
            elapsed = time.monotonic() - start
            return ConnectorExecutionResponse(
                success=result.get("success", False),
                action=f"rollback_{action.value}",
                target=target,
                data=result,
                connector_name=self.connector_name,
                duration_ms=round(elapsed * 1000, 2),
            )
        except Exception as e:
            elapsed = time.monotonic() - start
            return ConnectorExecutionResponse(
                success=False,
                action=f"rollback_{action.value}",
                target=target,
                error_type="CONNECTOR_ERROR",
                message=str(e),
                connector_name=self.connector_name,
                duration_ms=round(elapsed * 1000, 2),
            )

    async def _rollback_block_domain(
        self, target: str, data: Optional[dict[str, Any]] = None
    ) -> dict[str, Any]:
        if not self._client:
            return {"success": False, "error": "Connector authentication required"}
        success = await self._client.unblock_domain(target)
        return {"success": success, "action": "unblock_domain", "domain": target}

    async def _rollback_block_ip(
        self, target: str, data: Optional[dict[str, Any]] = None
    ) -> dict[str, Any]:
        if not self._client:
            return {"success": False, "error": "Connector authentication required"}
        success = await self._client.unblock_ip(target)
        return {"success": success, "action": "unblock_ip", "ip": target}
