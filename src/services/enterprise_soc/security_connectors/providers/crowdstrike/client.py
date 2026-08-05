"""CrowdStrike Falcon API client with CircuitBreaker and OAuth2 authentication."""

import time
import logging
from typing import Any, Optional
from datetime import datetime, timedelta

import httpx

from src.services.enterprise_soc.security_connectors.circuit_breaker import (
    CircuitBreaker,
)
from src.services.enterprise_soc.security_connectors.providers.crowdstrike.models import (
    CrowdStrikeHost,
    CrowdStrikeHostStatus,
)

logger = logging.getLogger(__name__)

CROWDSTRIKE_API_BASE = "https://api.crowdstrike.com"


def _mask_secret(key: str) -> str:
    """Mask a client secret for safe logging.

    Never expose API keys, tokens, or client secrets in logs.
    """
    if not key or len(key) < 6:
        return ""
    return key[:3] + "...." + key[-3:]


class CrowdStrikeClient:
    """HTTP client for CrowdStrike Falcon API with OAuth2 and circuit breaker."""

    def __init__(
        self,
        client_id: str,
        client_secret: str,
        base_url: str = CROWDSTRIKE_API_BASE,
        timeout: float = 30.0,
        failure_threshold: int = 5,
        recovery_timeout: float = 30.0,
        verify_tls: bool = True,
    ):
        self._client_id = client_id
        self._client_secret = client_secret
        self._base_url = base_url
        self._timeout = timeout
        self._verify_tls = verify_tls
        self._breaker = CircuitBreaker(
            name="crowdstrike",
            failure_threshold=failure_threshold,
            recovery_timeout=recovery_timeout,
        )
        self._client: Optional[httpx.AsyncClient] = None
        self._access_token: Optional[str] = None
        self._token_expiry: Optional[datetime] = None

    async def _ensure_token(self) -> str:
        """Get a valid OAuth2 token, refreshing if needed."""
        if self._access_token and self._token_expiry:
            if datetime.utcnow() < self._token_expiry - timedelta(minutes=5):
                return self._access_token

        return await self._refresh_token()

    async def _refresh_token(self) -> str:
        """Obtain a new OAuth2 access token."""
        async with httpx.AsyncClient(
            base_url=self._base_url,
            timeout=self._timeout,
            verify=self._verify_tls,
        ) as client:
            logger.info(
                "CrowdStrikeClient: Authenticating with client_id %s and secret %s",
                _mask_secret(self._client_id),
                _mask_secret(self._client_secret),
            )
            resp = await client.post(
                "/oauth2/token",
                data={
                    "client_id": self._client_id,
                    "client_secret": self._client_secret,
                },
            )
            resp.raise_for_status()
            data = resp.json()
            self._access_token = data["access_token"]
            expires_in = data.get("expires_in", 1800)
            self._token_expiry = datetime.utcnow() + timedelta(seconds=expires_in)
            logger.info(
                "CrowdStrikeClient: Token acquired, expires in %ds", expires_in,
            )
            return self._access_token

    async def _get_client(self) -> httpx.AsyncClient:
        """Get or create authenticated HTTP client."""
        if self._client is None:
            token = await self._ensure_token()
            self._client = httpx.AsyncClient(
                base_url=self._base_url,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                    "User-Agent": "PhishGuard-SOAR/1.0",
                },
                timeout=self._timeout,
                verify=self._verify_tls,
            )
        else:
            # Ensure token is still valid
            token = await self._ensure_token()
            self._client.headers["Authorization"] = f"Bearer {token}"
        return self._client

    async def close(self) -> None:
        """Close the HTTP client."""
        if self._client:
            await self._client.aclose()
            self._client = None

    async def _request(
        self, method: str, path: str, **kwargs: Any
    ) -> httpx.Response:
        """Execute an API request through the circuit breaker."""

        async def api_call() -> httpx.Response:
            client = await self._get_client()
            resp = await client.request(method, path, **kwargs)
            resp.raise_for_status()
            return resp

        return await self._breaker.execute(api_call)

    async def _paginated_request(
        self, path: str, params: Optional[dict[str, Any]] = None
    ) -> list[dict[str, Any]]:
        """Fetch all pages of a paginated endpoint."""
        results: list[dict[str, Any]] = []
        offset: Optional[str] = None
        limit = 100

        while True:
            query_params = dict(params or {})
            query_params["limit"] = limit
            if offset:
                query_params["offset"] = offset

            resp = await self._request("GET", path, params=query_params)
            data = resp.json()

            resources = data.get("resources", [])
            results.extend(resources)

            meta = data.get("meta", {})
            pagination = meta.get("pagination", {})
            total = pagination.get("total", 0)
            offset = pagination.get("offset")

            if len(results) >= total or not offset:
                break

        return results

    # ──────────────────────────────────────────────
    # Device/Host operations
    # ──────────────────────────────────────────────

    async def get_device_id(self, hostname: str) -> Optional[str]:
        """Look up a device ID by hostname."""
        params = {"filter": f"hostname:'{hostname}'"}
        data = await self._paginated_request("/devices/queries/devices/v1", params=params)
        if not data:
            return None
        # Returns list of device IDs
        device_ids = data if isinstance(data, list) else data.get("resources", [])
        if device_ids:
            return device_ids[0] if isinstance(device_ids[0], str) else str(device_ids[0])
        return None

    async def get_device_details(self, device_id: str) -> Optional[CrowdStrikeHost]:
        """Get detailed information about a device."""
        resp = await self._request(
            "GET", f"/devices/entities/devices/v1",
            params={"ids": device_id},
        )
        data = resp.json()
        resources = data.get("resources", [])
        if not resources:
            return None

        r = resources[0]
        return CrowdStrikeHost(
            device_id=r.get("device_id", device_id),
            hostname=r.get("hostname", ""),
            status=r.get("status", "unknown"),
            platform=r.get("platform_name", ""),
            os_version=r.get("os_version", ""),
            mac_address=r.get("mac_address"),
            ip_address=r.get("local_ip"),
            containment_status=r.get("status", "normal"),
            reduced_functionality_mode=r.get("reduced_functionality_mode", False),
            last_seen=r.get("last_seen"),
            first_seen=r.get("first_seen"),
            tags=r.get("tags", []),
        )

    async def get_host_status(self, hostname: str) -> CrowdStrikeHostStatus:
        """Get host containment and health status."""
        device_id = await self.get_device_id(hostname)
        if not device_id:
            return CrowdStrikeHostStatus(
                device_id="",
                hostname=hostname,
                contained=False,
                status="not_found",
                platform="",
                os_version="",
            )

        host = await self.get_device_details(device_id)
        if host is None:
            return CrowdStrikeHostStatus(
                device_id=device_id,
                hostname=hostname,
                contained=False,
                status="not_found",
                platform="",
                os_version="",
            )

        return CrowdStrikeHostStatus(
            device_id=host.device_id,
            hostname=host.hostname,
            contained=host.containment_status != "normal",
            status=host.status,
            platform=host.platform,
            os_version=host.os_version,
            last_seen=host.last_seen,
            reduced_functionality_mode=host.reduced_functionality_mode,
            tags=host.tags,
        )

    async def isolate_host(self, hostname: str) -> dict[str, Any]:
        """Isolate a host from the network via containment."""
        device_id = await self.get_device_id(hostname)
        if not device_id:
            raise ValueError(f"Device not found: {hostname}")

        payload = {
            "action_parameters": [
                {"name": "comment", "value": f"PhishGuard SOAR isolation: {hostname}"}
            ],
            "ids": [device_id],
        }
        resp = await self._request(
            "POST",
            "/devices/entities/devices-actions/v1",
            params={"action_name": "contain"},
            json=payload,
        )
        data = resp.json()
        return {
            "device_id": device_id,
            "hostname": hostname,
            "contained": True,
            "status": data.get("resources", [{}])[0].get("status", "contained"),
        }

    async def release_host(self, hostname: str) -> dict[str, Any]:
        """Release a host from containment."""
        device_id = await self.get_device_id(hostname)
        if not device_id:
            raise ValueError(f"Device not found: {hostname}")

        payload = {
            "action_parameters": [
                {"name": "comment", "value": f"PhishGuard SOAR release: {hostname}"}
            ],
            "ids": [device_id],
        }
        resp = await self._request(
            "POST",
            "/devices/entities/devices-actions/v1",
            params={"action_name": "lift_containment"},
            json=payload,
        )
        data = resp.json()
        return {
            "device_id": device_id,
            "hostname": hostname,
            "contained": False,
            "status": data.get("resources", [{}])[0].get("status", "released"),
        }

    async def health_check(self) -> dict[str, Any]:
        """Check CrowdStrike API connectivity."""
        try:
            start = time.monotonic()
            # Test token validity by listing sensors
            resp = await self._request("GET", "/sensors/queries/sensors/v1", params={"limit": 1})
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
