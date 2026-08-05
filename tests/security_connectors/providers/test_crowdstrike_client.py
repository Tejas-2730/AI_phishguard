"""Tests for the CrowdStrike Falcon API client SDK layer.

Tests OAuth2 authentication, CircuitBreaker integration, and host operations.
"""

import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from datetime import datetime, timedelta


class TestCrowdStrikeClientInitialization:
    """Test client creation and configuration."""

    @pytest.mark.asyncio
    async def test_init(self):
        from src.services.enterprise_soc.security_connectors.providers.crowdstrike.client import (
            CrowdStrikeClient,
        )
        client = CrowdStrikeClient(
            client_id="test-id",
            client_secret="test-secret",
            timeout=15.0,
            failure_threshold=3,
            recovery_timeout=10.0,
        )
        assert client._client_id == "test-id"
        assert client._breaker.name == "crowdstrike"
        assert client._breaker.failure_threshold == 3
        assert client._breaker.recovery_timeout == 10.0


class TestCrowdStrikeClientAuth:
    """Test OAuth2 authentication flow."""

    @pytest.mark.asyncio
    async def test_token_acquisition(self):
        from src.services.enterprise_soc.security_connectors.providers.crowdstrike.client import (
            CrowdStrikeClient,
        )
        client = CrowdStrikeClient(
            client_id="test-id",
            client_secret="test-secret",
            timeout=10.0,
        )

        mock_token_resp = MagicMock()
        mock_token_resp.status_code = 200
        mock_token_resp.json.return_value = {
            "access_token": "new-token-123",
            "expires_in": 1800,
        }

        with patch("httpx.AsyncClient") as mock_httpx:
            mock_instance = AsyncMock()
            mock_instance.post.return_value = mock_token_resp
            mock_httpx.return_value.__aenter__.return_value = mock_instance

            token = await client._ensure_token()
            assert token == "new-token-123"
            assert client._access_token == "new-token-123"

    @pytest.mark.asyncio
    async def test_token_refresh(self):
        from src.services.enterprise_soc.security_connectors.providers.crowdstrike.client import (
            CrowdStrikeClient,
        )
        client = CrowdStrikeClient(
            client_id="test-id",
            client_secret="test-secret",
            timeout=10.0,
        )
        client._access_token = "expired-token"
        client._token_expiry = datetime.utcnow() - timedelta(hours=1)

        mock_token_resp = MagicMock()
        mock_token_resp.status_code = 200
        mock_token_resp.json.return_value = {
            "access_token": "refreshed-token",
            "expires_in": 1800,
        }

        with patch("httpx.AsyncClient") as mock_httpx:
            mock_instance = AsyncMock()
            mock_instance.post.return_value = mock_token_resp
            mock_httpx.return_value.__aenter__.return_value = mock_instance

            token = await client._ensure_token()
            assert token == "refreshed-token"

    @pytest.mark.asyncio
    async def test_health_check(self):
        from src.services.enterprise_soc.security_connectors.providers.crowdstrike.client import (
            CrowdStrikeClient,
        )
        client = CrowdStrikeClient(
            client_id="test-id",
            client_secret="test-secret",
            timeout=10.0,
        )

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.elapsed = timedelta(seconds=0.1)

        with patch.object(client, "_request", new=AsyncMock(return_value=mock_resp)):
            result = await client.health_check()
            assert result["connected"] is True
            assert result["status"] == "healthy"


class TestCrowdStrikeClientHostOperations:
    """Test host isolation, release, and status operations."""

    @pytest.mark.asyncio
    async def test_get_device_id(self):
        from src.services.enterprise_soc.security_connectors.providers.crowdstrike.client import (
            CrowdStrikeClient,
        )
        client = CrowdStrikeClient(
            client_id="test-id",
            client_secret="test-secret",
            timeout=10.0,
        )

        mock_resp = MagicMock()
        mock_resp.json.return_value = {
            "resources": ["device-123"],
            "meta": {"pagination": {"total": 1}},
        }

        with patch.object(client, "_request", new=AsyncMock(return_value=mock_resp)):
            device_id = await client.get_device_id("server-01")
            assert device_id == "device-123"

    @pytest.mark.asyncio
    async def test_get_device_id_not_found(self):
        from src.services.enterprise_soc.security_connectors.providers.crowdstrike.client import (
            CrowdStrikeClient,
        )
        client = CrowdStrikeClient(
            client_id="test-id",
            client_secret="test-secret",
            timeout=10.0,
        )

        mock_resp = MagicMock()
        mock_resp.json.return_value = {
            "resources": [],
            "meta": {"pagination": {"total": 0}},
        }

        with patch.object(client, "_request", new=AsyncMock(return_value=mock_resp)):
            device_id = await client.get_device_id("unknown-host")
            assert device_id is None

    @pytest.mark.asyncio
    async def test_isolate_host(self):
        from src.services.enterprise_soc.security_connectors.providers.crowdstrike.client import (
            CrowdStrikeClient,
        )
        client = CrowdStrikeClient(
            client_id="test-id",
            client_secret="test-secret",
            timeout=10.0,
        )

        mock_device_resp = MagicMock()
        mock_device_resp.json.return_value = {
            "resources": ["device-123"],
            "meta": {"pagination": {"total": 1}},
        }

        mock_isolate_resp = MagicMock()
        mock_isolate_resp.json.return_value = {
            "resources": [{"status": "contained"}],
        }

        with patch.object(client, "_request") as mock_request:
            mock_request.side_effect = [mock_device_resp, mock_isolate_resp]
            result = await client.isolate_host("server-01")
            assert result["contained"] is True
            assert result["device_id"] == "device-123"

    @pytest.mark.asyncio
    async def test_release_host(self):
        from src.services.enterprise_soc.security_connectors.providers.crowdstrike.client import (
            CrowdStrikeClient,
        )
        client = CrowdStrikeClient(
            client_id="test-id",
            client_secret="test-secret",
            timeout=10.0,
        )

        mock_device_resp = MagicMock()
        mock_device_resp.json.return_value = {
            "resources": ["device-123"],
            "meta": {"pagination": {"total": 1}},
        }

        mock_release_resp = MagicMock()
        mock_release_resp.json.return_value = {
            "resources": [{"status": "released"}],
        }

        with patch.object(client, "_request") as mock_request:
            mock_request.side_effect = [mock_device_resp, mock_release_resp]
            result = await client.release_host("server-01")
            assert result["contained"] is False
            assert result["device_id"] == "device-123"

    @pytest.mark.asyncio
    async def test_isolate_host_not_found(self):
        from src.services.enterprise_soc.security_connectors.providers.crowdstrike.client import (
            CrowdStrikeClient,
        )
        client = CrowdStrikeClient(
            client_id="test-id",
            client_secret="test-secret",
            timeout=10.0,
        )

        mock_resp = MagicMock()
        mock_resp.json.return_value = {
            "resources": [],
            "meta": {"pagination": {"total": 0}},
        }

        with patch.object(client, "_request", new=AsyncMock(return_value=mock_resp)):
            with pytest.raises(ValueError, match="Device not found"):
                await client.isolate_host("unknown-host")
