"""Microsoft Defender API client with Azure AD OAuth2 and CircuitBreaker.

Uses the Microsoft Graph Security API and Defender for Endpoint APIs.
"""

import time
import logging
from typing import Any, Optional
from datetime import datetime, timedelta

import httpx

from src.services.enterprise_soc.security_connectors.circuit_breaker import (
    CircuitBreaker,
)
from src.services.enterprise_soc.security_connectors.providers.microsoft_defender.models import (
    DefenderDevice,
    DefenderAlert,
    DefenderDeviceInfo,
)

logger = logging.getLogger(__name__)

DEFENDER_API_BASE = "https://api.security.microsoft.com"
GRAPH_API_BASE = "https://graph.microsoft.com/v1.0"


class DefenderClient:
    """HTTP client for Microsoft Defender with Azure AD OAuth2 authentication."""

    def __init__(
        self,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        timeout: float = 30.0,
        failure_threshold: int = 5,
        recovery_timeout: float = 30.0,
        verify_tls: bool = True,
    ):
        self._tenant_id = tenant_id
        self._client_id = client_id
        self._client_secret = client_secret
        self._timeout = timeout
        self._verify_tls = verify_tls
        self._breaker = CircuitBreaker(
            name="microsoft_defender",
            failure_threshold=failure_threshold,
            recovery_timeout=recovery_timeout,
        )
        self._client: Optional[httpx.AsyncClient] = None
        self._graph_client: Optional[httpx.AsyncClient] = None
        self._access_token: Optional[str] = None
        self._token_expiry: Optional[datetime] = None

    async def _ensure_token(self) -> str:
        """Get a valid Azure AD OAuth2 token."""
        if self._access_token and self._token_expiry:
            if datetime.utcnow() < self._token_expiry - timedelta(minutes=5):
                return self._access_token
        return await self._acquire_token()

    async def _acquire_token(self) -> str:
        """Acquire an Azure AD OAuth2 token via client credentials."""
        authority = f"https://login.microsoftonline.com/{self._tenant_id}"
        async with httpx.AsyncClient(timeout=self._timeout, verify=self._verify_tls) as client:
            resp = await client.post(
                f"{authority}/oauth2/v2.0/token",
                data={
                    "grant_type": "client_credentials",
                    "client_id": self._client_id,
                    "client_secret": self._client_secret,
                    "scope": "https://api.security.microsoft.com/.default",
                },
            )
            resp.raise_for_status()
            data = resp.json()
            self._access_token = data["access_token"]
            expires_in = data.get("expires_in", 3600)
            self._token_expiry = datetime.utcnow() + timedelta(seconds=expires_in)
            return self._access_token

    async def _get_client(self, base_url: str = DEFENDER_API_BASE) -> httpx.AsyncClient:
        """Get or create authenticated HTTP client."""
        token = await self._ensure_token()
        headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "User-Agent": "PhishGuard-SOAR/1.0",
        }
        client = httpx.AsyncClient(
            base_url=base_url,
            headers=headers,
            timeout=self._timeout,
            verify=self._verify_tls,
        )
        return client

    async def close(self) -> None:
        """Close HTTP clients."""
        if self._client:
            await self._client.aclose()
            self._client = None
        if self._graph_client:
            await self._graph_client.aclose()
            self._graph_client = None

    async def _request(
        self, method: str, path: str, base_url: str = DEFENDER_API_BASE, **kwargs: Any
    ) -> httpx.Response:
        """Execute an API request through the circuit breaker."""

        async def api_call() -> httpx.Response:
            client = await self._get_client(base_url)
            try:
                resp = await client.request(method, path, **kwargs)
                resp.raise_for_status()
                return resp
            finally:
                await client.aclose()

        return await self._breaker.execute(api_call)

    # ──────────────────────────────────────────────
    # Device operations
    # ──────────────────────────────────────────────

    async def get_device_info(self, device_name: str) -> Optional[DefenderDeviceInfo]:
        """Get comprehensive device information."""
        try:
            resp = await self._request(
                "GET",
                f"/api/machines",
                params={"$filter": f"computerDnsName eq '{device_name}'"},
            )
            data = resp.json()
            machines = data.get("value", [])
            if not machines:
                return None

            m = machines[0]
            device_id = m.get("id", "")

            # Get alert count
            alerts = await self.get_alerts(device_id=device_id)
            critical_alerts = sum(
                1 for a in alerts if a.severity.lower() == "high"
            )

            return DefenderDeviceInfo(
                device_id=device_id,
                device_name=m.get("computerDnsName", device_name),
                os_platform=m.get("osPlatform", ""),
                os_version=m.get("osVersion", ""),
                health_status=m.get("healthStatus", "unknown"),
                risk_score=m.get("riskScore", "None"),
                exposure_level=m.get("exposureLevel", "None"),
                ip_addresses=m.get("ipAddresses", []),
                isolation_status=m.get("isolationStatus", "notIsolated"),
                onboarding_status=m.get("onboardingStatus", "unknown"),
                last_seen=m.get("lastSeen"),
                total_alerts=len(alerts),
                critical_alerts=critical_alerts,
            )
        except Exception as e:
            logger.warning(f"Failed to get device info for {device_name}: {e}")
            return None

    async def isolate_device(self, device_name: str) -> dict[str, Any]:
        """Isolate a device from the network."""
        # First find the device
        resp = await self._request(
            "GET",
            f"/api/machines",
            params={"$filter": f"computerDnsName eq '{device_name}'"},
        )
        data = resp.json()
        machines = data.get("value", [])
        if not machines:
            raise ValueError(f"Device not found: {device_name}")

        device_id = machines[0].get("id")

        isolate_resp = await self._request(
            "POST",
            f"/api/machines/{device_id}/isolate",
            json={"Comment": f"PhishGuard SOAR isolation: {device_name}"},
        )
        result = isolate_resp.json()
        return {
            "device_id": device_id,
            "device_name": device_name,
            "isolated": True,
            "status": result.get("status", "isolating"),
        }

    async def release_device(self, device_name: str) -> dict[str, Any]:
        """Release an isolated device."""
        resp = await self._request(
            "GET",
            f"/api/machines",
            params={"$filter": f"computerDnsName eq '{device_name}'"},
        )
        data = resp.json()
        machines = data.get("value", [])
        if not machines:
            raise ValueError(f"Device not found: {device_name}")

        device_id = machines[0].get("id")

        release_resp = await self._request(
            "POST",
            f"/api/machines/{device_id}/unisolate",
            json={"Comment": f"PhishGuard SOAR release: {device_name}"},
        )
        result = release_resp.json()
        return {
            "device_id": device_id,
            "device_name": device_name,
            "released": True,
            "status": result.get("status", "releasing"),
        }

    async def get_alerts(
        self,
        device_id: Optional[str] = None,
        severity: Optional[str] = None,
        limit: int = 50,
    ) -> list[DefenderAlert]:
        """Get alerts from Microsoft Defender."""
        filters = []
        if device_id:
            filters.append(f"machineId eq '{device_id}'")
        if severity:
            filters.append(f"severity eq '{severity}'")

        params: dict[str, Any] = {"$top": limit}
        if filters:
            params["$filter"] = " and ".join(filters)

        resp = await self._request("GET", "/api/alerts", params=params)
        data = resp.json()
        alerts = []
        for a in data.get("value", []):
            alerts.append(
                DefenderAlert(
                    alert_id=a.get("id", ""),
                    title=a.get("title", ""),
                    description=a.get("description", ""),
                    severity=a.get("severity", ""),
                    status=a.get("status", ""),
                    category=a.get("category", ""),
                    created_time=a.get("alertCreationTime", ""),
                    last_update_time=a.get("lastUpdateTime", ""),
                    device_id=a.get("machineId"),
                    device_name=a.get("computerDnsName"),
                    evidence=a.get("evidence", []),
                    mitre_techniques=a.get("mitreTechniques", []),
                )
            )
        return alerts

    async def health_check(self) -> dict[str, Any]:
        """Check Microsoft Defender API connectivity."""
        try:
            start = time.monotonic()
            resp = await self._request("GET", "/api/machines", params={"$top": 1})
            elapsed = time.monotonic() - start
            return {
                "connected": resp.status_code == 200,
                "latency_ms": round(elapsed * 1000, 2),
                "status": "healthy",
            }
        except Exception as e:
            return {
                "connected": False,
                "error": str(e),
                "status": "unhealthy",
            }
