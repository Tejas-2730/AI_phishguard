"""VirusTotalConnector — enterprise threat intelligence connector with CircuitBreaker.

Integrates with VirusTotal API v3 for URL scanning, IP/domain/hash reputation.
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
from src.services.enterprise_soc.security_connectors.providers.virustotal.client import (
    VirusTotalClient,
)

logger = logging.getLogger(__name__)


class VirusTotalConnector(BaseSecurityConnector):
    """Enterprise VirusTotal threat intelligence connector."""

    connector_name = "virustotal"
    connector_type = ConnectorType.THREAT_INTEL
    supported_actions = [
        ConnectorAction.URL_SCAN,
        ConnectorAction.IP_REPUTATION,
        ConnectorAction.HASH_LOOKUP,
        ConnectorAction.CHECK_DOMAIN,
    ]

    def __init__(
        self,
        api_key: str = "",
        timeout: float = 30.0,
        **kwargs: Any,
    ):
        super().__init__(**kwargs)
        self._api_key = api_key
        self._timeout = timeout
        self._client: Optional[VirusTotalClient] = None

    async def authenticate(self) -> bool:
        """Authenticate with VirusTotal API."""
        api_key = self._api_key or self._get_credential("VIRUSTOTAL_API_KEY") or ""

        if not api_key:
            logger.error("VirusTotal: No API key configured")
            return False

        self._client = VirusTotalClient(
            api_key=api_key,
            timeout=self._timeout,
        )

        health = await self._client.health_check()
        if health.get("connected"):
            logger.info("VirusTotal authentication successful")
            return True

        logger.error(f"VirusTotal authentication failed: {health.get('error')}")
        return False

    async def health_check(self) -> HealthCheckResult:
        """
        Check VirusTotal API connectivity.

        Does NOT consume API quota — uses cached state including
        circuit breaker status and quota remaining.
        """
        if not self._client:
            return HealthCheckResult(healthy=False, message="Not authenticated", latency_ms=0.0)
        try:
            health = await self._client.health_check()
            circuit_state = health.get("circuit_state", "UNKNOWN")
            quota = health.get("quota_remaining", 0)
            return HealthCheckResult(
                healthy=health.get("connected", False) and health.get("authenticated", False),
                message=(
                    f"circuit={circuit_state}, "
                    f"quota={quota}, "
                    f"authenticated={health.get('authenticated', False)}"
                ),
                latency_ms=0.0,
            )
        except Exception as e:
            return HealthCheckResult(healthy=False, message=str(e), latency_ms=0.0)

    async def execute_action(
        self,
        action: ConnectorAction,
        target: str,
        parameters: Optional[dict[str, Any]] = None,
    ) -> ConnectorExecutionResponse:
        """Execute a VirusTotal action."""
        start = time.monotonic()

        if not self._client:
            return ConnectorExecutionResponse(
                success=False, action=action.value, target=target,
                error_type="AUTH_FAILED",
                message="VirusTotal connector not authenticated",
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
                message=f"VirusTotal {action.value} completed",
            )
        except Exception as e:
            elapsed = time.monotonic() - start
            logger.error(f"VirusTotal {action.value} failed for {target}: {e}")
            return ConnectorExecutionResponse(
                success=False, action=action.value, target=target,
                error_type="CONNECTOR_ERROR", message=str(e),
                connector_name=self.connector_name,
                duration_ms=round(elapsed * 1000, 2),
            )

    def _get_action_handler(self, action: ConnectorAction) -> Optional[Any]:
        handlers = {
            ConnectorAction.URL_SCAN: self._handle_url_scan,
            ConnectorAction.IP_REPUTATION: self._handle_ip_reputation,
            ConnectorAction.HASH_LOOKUP: self._handle_hash_lookup,
            ConnectorAction.CHECK_DOMAIN: self._handle_check_domain,
        }
        return handlers.get(action)

    async def _handle_url_scan(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        if not self._client:
            return {"error": "Connector authentication required", "action": "url_scan"}
        analysis = await self._client.scan_url(target)
        return {
            "resource": analysis.resource,
            "malicious": analysis.malicious,
            "suspicious": analysis.suspicious,
            "undetected": analysis.undetected,
            "harmless": analysis.harmless,
            "total_vendors": analysis.total_vendors,
            "reputation_score": analysis.reputation_score,
            "is_malicious": analysis.malicious > 0,
        }

    async def _handle_ip_reputation(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        if not self._client:
            return {"error": "Connector authentication required", "action": "ip_reputation"}
        report = await self._client.get_ip_report(target)
        return {
            "ip_address": report.ip_address,
            "malicious": report.malicious,
            "suspicious": report.suspicious,
            "undetected": report.undetected,
            "harmless": report.harmless,
            "country": report.country,
            "asn": report.asn,
            "reputation_score": report.reputation_score,
            "is_malicious": report.is_malicious,
        }

    async def _handle_hash_lookup(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        if not self._client:
            return {"error": "Connector authentication required", "action": "hash_lookup"}
        analysis = await self._client.get_hash_report(target)
        return {
            "hash": analysis.resource,
            "malicious": analysis.malicious,
            "suspicious": analysis.suspicious,
            "undetected": analysis.undetected,
            "harmless": analysis.harmless,
            "total_vendors": analysis.total_vendors,
            "reputation_score": analysis.reputation_score,
            "is_malicious": analysis.malicious > 0,
        }

    async def _handle_check_domain(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        if not self._client:
            return {"error": "Connector authentication required", "action": "check_domain"}
        report = await self._client.get_domain_report(target)
        return {
            "domain": report.domain,
            "malicious": report.malicious,
            "suspicious": report.suspicious,
            "undetected": report.undetected,
            "harmless": report.harmless,
            "threat_score": report.threat_score,
            "is_malicious": report.is_malicious,
            "reputation_score": report.reputation_score,
            "categories": report.categories,
            "subdomain_count": len(report.subdomains),
        }

    async def rollback_action(
        self,
        action: ConnectorAction,
        target: str,
        execution_data: Optional[dict[str, Any]] = None,
    ) -> ConnectorExecutionResponse:
        """Rollback is not applicable for read-only threat intel operations."""
        return ConnectorExecutionResponse(
            success=True,
            action=f"rollback_{action.value}",
            target=target,
            message="No rollback needed for read-only threat intel action",
            connector_name=self.connector_name,
            duration_ms=0.0,
        )
