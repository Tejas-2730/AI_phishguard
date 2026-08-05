"""
PhishGuard AI – AbuseIPDB Connector
========================================
Phase 12.5: AbuseIPDB threat intelligence API connector.

Actions:
  - CHECK_REPUTATION: Get abuse confidence score for an IP
  - CHECK_IP:         Check IP address against AbuseIPDB database

Requires env vars:
  - PHISHGUARD_CONNECTOR_ABUSEIPDB_API_KEY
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

ABUSEIPDB_API = "https://api.abuseipdb.com/api/v2"


class AbuseIPDBConnector(BaseSecurityConnector):
    """AbuseIPDB threat intelligence connector for IP reputation checks."""

    connector_name = "abuseipdb"
    connector_type = ConnectorType.THREAT_INTEL
    provider = "AbuseIPDB"
    supported_actions = [
        ConnectorAction.CHECK_REPUTATION,
        ConnectorAction.CHECK_IP,
    ]

    def __init__(self, config: Optional[ConnectorConfig] = None, credentials: Optional[Dict[str, str]] = None) -> None:
        super().__init__(config, credentials)
        self._api_key: Optional[str] = None
        self._client: Optional[httpx.AsyncClient] = None

    async def authenticate(self) -> bool:
        self._api_key = self._credentials.get("api_key")
        if not self._api_key:
            logger.error("AbuseIPDB: api_key required")
            return False
        self._client = httpx.AsyncClient(
            base_url=ABUSEIPDB_API,
            headers={"Key": self._api_key, "Accept": "application/json"},
            timeout=httpx.Timeout(self.config.timeout_seconds),
        )
        try:
            resp = await self._client.get("/check", params={"ipAddress": "8.8.8.8", "maxAgeInDays": "30"})
            if resp.status_code == 200:
                logger.info("AbuseIPDB: Authentication successful")
                return True
            logger.error("AbuseIPDB: Auth failed (HTTP %d)", resp.status_code)
            return False
        except Exception as e:
            logger.error("AbuseIPDB: Auth error: %s", e)
            return False

    async def health_check(self) -> HealthCheckResult:
        if not self._client:
            return HealthCheckResult(healthy=False, connector_name=self.connector_name, error="Not authenticated", status=ConnectorStatus.UNAUTHORIZED)
        try:
            resp = await self._client.get("/check", params={"ipAddress": "8.8.8.8", "maxAgeInDays": "1"})
            return HealthCheckResult(
                healthy=resp.status_code == 200, connector_name=self.connector_name,
                latency_ms=resp.elapsed.total_seconds() * 1000,
                status=ConnectorStatus.ACTIVE if resp.status_code == 200 else ConnectorStatus.ERROR,
            )
        except Exception as e:
            return HealthCheckResult(healthy=False, connector_name=self.connector_name, error=str(e), status=ConnectorStatus.ERROR)

    async def execute_action(self, action: ConnectorAction, target: str, parameters: Optional[Dict[str, Any]] = None) -> ConnectorResult:
        params = parameters or {}
        if action in (ConnectorAction.CHECK_REPUTATION, ConnectorAction.CHECK_IP):
            return await self._check_ip(target, params)
        return ConnectorResult(success=False, action=action.value, target=target, error=f"Unsupported: {action.value}")

    async def _check_ip(self, ip: str, params: Dict[str, Any]) -> ConnectorResult:
        if not self._client:
            return ConnectorResult(success=False, action="check_ip", target=ip, error="Not authenticated")
        try:
            max_age = params.get("max_age_days", 90)
            verbose = params.get("verbose", False)
            resp = await self._client.get("/check", params={
                "ipAddress": ip, "maxAgeInDays": max_age, "verbose": "true" if verbose else "",
            })
            if resp.status_code == 200:
                data = resp.json().get("data", {})
                confidence = data.get("abuseConfidenceScore", 0)
                total_reports = data.get("totalReports", 0)
                is_public = data.get("isPublic", False)
                is_whitelisted = data.get("isWhitelisted", False)
                return ConnectorResult(
                    success=True, action="check_ip", target=ip,
                    status_code=resp.status_code,
                    message=f"Abuse confidence: {confidence}%, Reports: {total_reports}",
                    data={
                        "ip": ip, "abuse_confidence_score": confidence,
                        "total_reports": total_reports, "is_public": is_public,
                        "is_whitelisted": is_whitelisted,
                        "last_reported_at": data.get("lastReportedAt", ""),
                        "country": data.get("countryCode", ""),
                        "domain": data.get("domain", ""),
                    },
                )
            return ConnectorResult(success=False, action="check_ip", target=ip, status_code=resp.status_code, error=resp.text)
        except Exception as e:
            return ConnectorResult(success=False, action="check_ip", target=ip, error=str(e))

    async def rollback_action(self, original_action: ConnectorAction, target: str, original_result: ConnectorResult) -> ConnectorResult:
        return ConnectorResult(success=True, action=f"rollback_{original_action.value}", target=target, message="Read-only action, no rollback needed")

    async def close(self) -> None:
        if self._client:
            await self._client.aclose()
