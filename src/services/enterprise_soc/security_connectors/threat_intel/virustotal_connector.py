"""
PhishGuard AI – VirusTotal Connector
========================================
Phase 12.5: VirusTotal threat intelligence API connector.

Actions:
  - CHECK_REPUTATION: Get reputation score for a domain/IP/hash
  - SUBMIT_URL:       Submit a URL for analysis
  - SUBMIT_FILE:      Submit a file hash for analysis
  - GET_IOC_DETAILS:  Get full IOC details from VirusTotal
  - CHECK_IP:         Check IP address reputation
  - CHECK_DOMAIN:     Check domain reputation
  - CHECK_HASH:       Check file hash reputation

Requires env vars:
  - PHISHGUARD_CONNECTOR_VIRUSTOTAL_API_KEY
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

VT_API_BASE = "https://www.virustotal.com/api/v3"


class VirusTotalConnector(BaseSecurityConnector):
    """VirusTotal threat intelligence connector."""

    connector_name = "virustotal"
    connector_type = ConnectorType.THREAT_INTEL
    provider = "VirusTotal"
    supported_actions = [
        ConnectorAction.CHECK_REPUTATION,
        ConnectorAction.SUBMIT_URL,
        ConnectorAction.GET_IOC_DETAILS,
        ConnectorAction.CHECK_IP,
        ConnectorAction.CHECK_DOMAIN,
        ConnectorAction.CHECK_HASH,
    ]

    def __init__(self, config: Optional[ConnectorConfig] = None, credentials: Optional[Dict[str, str]] = None) -> None:
        super().__init__(config, credentials)
        self._api_key: Optional[str] = None
        self._client: Optional[httpx.AsyncClient] = None

    async def authenticate(self) -> bool:
        self._api_key = self._credentials.get("api_key")
        if not self._api_key:
            logger.error("VirusTotal: api_key required")
            return False
        self._client = httpx.AsyncClient(
            base_url=VT_API_BASE,
            headers={"x-apikey": self._api_key},
            timeout=httpx.Timeout(self.config.timeout_seconds),
        )
        try:
            resp = await self._client.get("/ip_addresses/8.8.8.8")
            if resp.status_code == 200:
                logger.info("VirusTotal: Authentication successful")
                return True
            logger.error("VirusTotal: Auth failed (HTTP %d)", resp.status_code)
            return False
        except Exception as e:
            logger.error("VirusTotal: Auth error: %s", e)
            return False

    async def health_check(self) -> HealthCheckResult:
        if not self._client:
            return HealthCheckResult(healthy=False, connector_name=self.connector_name, error="Not authenticated", status=ConnectorStatus.UNAUTHORIZED)
        try:
            resp = await self._client.get("/ip_addresses/8.8.8.8")
            return HealthCheckResult(
                healthy=resp.status_code == 200, connector_name=self.connector_name,
                latency_ms=resp.elapsed.total_seconds() * 1000,
                status=ConnectorStatus.ACTIVE if resp.status_code == 200 else ConnectorStatus.ERROR,
            )
        except Exception as e:
            return HealthCheckResult(healthy=False, connector_name=self.connector_name, error=str(e), status=ConnectorStatus.ERROR)

    async def execute_action(self, action: ConnectorAction, target: str, parameters: Optional[Dict[str, Any]] = None) -> ConnectorResult:
        params = parameters or {}
        if action == ConnectorAction.CHECK_REPUTATION:
            return await self._check_reputation(target, params)
        elif action == ConnectorAction.CHECK_IP:
            return await self._check_ip(target, params)
        elif action == ConnectorAction.CHECK_DOMAIN:
            return await self._check_domain(target, params)
        elif action == ConnectorAction.CHECK_HASH:
            return await self._check_hash(target, params)
        elif action == ConnectorAction.SUBMIT_URL:
            return await self._submit_url(target, params)
        elif action == ConnectorAction.GET_IOC_DETAILS:
            return await self._get_ioc_details(target, params)
        return ConnectorResult(success=False, action=action.value, target=target, error=f"Unsupported: {action.value}")

    async def _check_reputation(self, target: str, params: Dict[str, Any]) -> ConnectorResult:
        if not self._client:
            return ConnectorResult(success=False, action="check_reputation", target=target, error="Not authenticated")
        try:
            ioc_type = params.get("ioc_type", "domain")
            endpoint = f"/{'domains' if ioc_type == 'domain' else 'ip_addresses' if ioc_type == 'ip' else 'files'}/{target}"
            resp = await self._client.get(endpoint)
            if resp.status_code == 200:
                data = resp.json()
                attributes = data.get("data", {}).get("attributes", {})
                stats = attributes.get("last_analysis_stats", {})
                malicious = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                harmlessness = stats.get("harmless", 0)
                total = malicious + suspicious + harmlessness
                reputation_score = (malicious + suspicious) / max(total, 1)
                return ConnectorResult(
                    success=True, action="check_reputation", target=target,
                    status_code=resp.status_code,
                    message=f"Reputation: {malicious} malicious, {suspicious} suspicious out of {total}",
                    data={
                        "malicious": malicious, "suspicious": suspicious,
                        "harmless": harmlessness, "reputation_score": round(reputation_score, 3),
                        "ioc_type": ioc_type, "target": target,
                    },
                )
            return ConnectorResult(success=False, action="check_reputation", target=target, status_code=resp.status_code, error=resp.text)
        except Exception as e:
            return ConnectorResult(success=False, action="check_reputation", target=target, error=str(e))

    async def _check_ip(self, ip: str, params: Dict[str, Any]) -> ConnectorResult:
        return await self._check_reputation(ip, {**params, "ioc_type": "ip"})

    async def _check_domain(self, domain: str, params: Dict[str, Any]) -> ConnectorResult:
        return await self._check_reputation(domain, {**params, "ioc_type": "domain"})

    async def _check_hash(self, hash_value: str, params: Dict[str, Any]) -> ConnectorResult:
        return await self._check_reputation(hash_value, {**params, "ioc_type": "hash"})

    async def _submit_url(self, url: str, params: Dict[str, Any]) -> ConnectorResult:
        if not self._client:
            return ConnectorResult(success=False, action="submit_url", target=url, error="Not authenticated")
        try:
            resp = await self._client.post("/urls", data={"url": url})
            data = resp.json()
            success = resp.status_code in (200, 201)
            return ConnectorResult(
                success=success, action="submit_url", target=url,
                status_code=resp.status_code,
                message=f"URL submitted for analysis" if success else resp.text,
                data=data.get("data", {}) if success else {},
                error=None if success else resp.text,
            )
        except Exception as e:
            return ConnectorResult(success=False, action="submit_url", target=url, error=str(e))

    async def _get_ioc_details(self, target: str, params: Dict[str, Any]) -> ConnectorResult:
        result = await self._check_reputation(target, params)
        if result.success:
            return result
        return ConnectorResult(success=False, action="get_ioc_details", target=target, error=f"Could not retrieve IOC details for {target}")

    async def rollback_action(self, original_action: ConnectorAction, target: str, original_result: ConnectorResult) -> ConnectorResult:
        return ConnectorResult(success=True, action=f"rollback_{original_action.value}", target=target, message="Read-only action, no rollback needed")

    async def close(self) -> None:
        if self._client:
            await self._client.aclose()
