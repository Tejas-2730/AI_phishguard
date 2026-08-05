"""Tests for the Microsoft Defender API client SDK layer.

Tests Azure AD OAuth2 authentication, CircuitBreaker integration,
and device management operations.
"""

import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from datetime import datetime, timedelta


class TestDefenderClientInitialization:
    """Test client creation and configuration."""

    @pytest.mark.asyncio
    async def test_init(self):
        from src.services.enterprise_soc.security_connectors.providers.microsoft_defender.client import (
            DefenderClient,
        )
        client = DefenderClient(
            tenant_id="tenant-123",
            client_id="test-id",
            client_secret="test-secret",
            timeout=15.0,
            failure_threshold=3,
        )
        assert client._tenant_id == "tenant-123"
        assert client._client_id == "test-id"
        assert client._breaker.name == "microsoft_defender"
        assert client._breaker.failure_threshold == 3


class TestDefenderClientAuth:
    """Test Azure AD OAuth2 authentication flow."""

    @pytest.mark.asyncio
    async def test_token_acquisition(self):
        from src.services.enterprise_soc.security_connectors.providers.microsoft_defender.client import (
            DefenderClient,
        )
        client = DefenderClient(
            tenant_id="tenant-123",
            client_id="test-id",
            client_secret="test-secret",
            timeout=10.0,
        )

        mock_token_resp = MagicMock()
        mock_token_resp.status_code = 200
        mock_token_resp.json.return_value = {
            "access_token": "aad-token-456",
            "expires_in": 3600,
        }

        with patch("httpx.AsyncClient") as mock_httpx:
            mock_instance = AsyncMock()
            mock_instance.post.return_value = mock_token_resp
            mock_httpx.return_value.__aenter__.return_value = mock_instance

            token = await client._ensure_token()
            assert token == "aad-token-456"
            assert client._access_token == "aad-token-456"

    @pytest.mark.asyncio
    async def test_health_check(self):
        from src.services.enterprise_soc.security_connectors.providers.microsoft_defender.client import (
            DefenderClient,
        )
        client = DefenderClient(
            tenant_id="tenant-123",
            client_id="test-id",
            client_secret="test-secret",
            timeout=10.0,
        )

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.elapsed = timedelta(seconds=0.15)

        with patch.object(client, "_request", new=AsyncMock(return_value=mock_resp)):
            result = await client.health_check()
            assert result["connected"] is True
            assert result["status"] == "healthy"
            assert result["latency_ms"] >= 0


class TestDefenderClientDeviceOperations:
    """Test device info, isolation, and release operations."""

    @pytest.mark.asyncio
    async def test_get_device_info(self):
        from src.services.enterprise_soc.security_connectors.providers.microsoft_defender.client import (
            DefenderClient,
        )
        client = DefenderClient(
            tenant_id="tenant-123",
            client_id="test-id",
            client_secret="test-secret",
            timeout=10.0,
        )

        mock_resp = MagicMock()
        mock_resp.json.return_value = {
            "value": [{
                "id": "device-001",
                "computerDnsName": "server-01",
                "osPlatform": "WindowsServer2019",
                "osVersion": "10.0.17763",
                "healthStatus": "Active",
                "riskScore": "Medium",
                "exposureLevel": "Low",
                "ipAddresses": ["10.0.0.1"],
                "isolationStatus": "notIsolated",
                "onboardingStatus": "onboarded",
                "lastSeen": "2025-01-01T00:00:00Z",
            }],
        }

        mock_alerts_resp = MagicMock()
        mock_alerts_resp.json.return_value = {"value": []}

        with patch.object(client, "_request") as mock_request:
            mock_request.side_effect = [mock_resp, mock_alerts_resp]
            info = await client.get_device_info("server-01")
            assert info is not None
            assert info.device_id == "device-001"
            assert info.device_name == "server-01"
            assert info.isolation_status == "notIsolated"
            assert info.health_status == "Active"

    @pytest.mark.asyncio
    async def test_get_device_info_not_found(self):
        from src.services.enterprise_soc.security_connectors.providers.microsoft_defender.client import (
            DefenderClient,
        )
        client = DefenderClient(
            tenant_id="tenant-123",
            client_id="test-id",
            client_secret="test-secret",
            timeout=10.0,
        )

        mock_resp = MagicMock()
        mock_resp.json.return_value = {"value": []}

        with patch.object(client, "_request", new=AsyncMock(return_value=mock_resp)):
            info = await client.get_device_info("unknown-device")
            assert info is None

    @pytest.mark.asyncio
    async def test_isolate_device(self):
        from src.services.enterprise_soc.security_connectors.providers.microsoft_defender.client import (
            DefenderClient,
        )
        client = DefenderClient(
            tenant_id="tenant-123",
            client_id="test-id",
            client_secret="test-secret",
            timeout=10.0,
        )

        mock_lookup_resp = MagicMock()
        mock_lookup_resp.json.return_value = {
            "value": [{"id": "device-001"}],
        }

        mock_isolate_resp = MagicMock()
        mock_isolate_resp.json.return_value = {"status": "isolating"}

        with patch.object(client, "_request") as mock_request:
            mock_request.side_effect = [mock_lookup_resp, mock_isolate_resp]
            result = await client.isolate_device("server-01")
            assert result["isolated"] is True
            assert result["device_id"] == "device-001"
            assert result["status"] == "isolating"

    @pytest.mark.asyncio
    async def test_isolate_device_not_found(self):
        from src.services.enterprise_soc.security_connectors.providers.microsoft_defender.client import (
            DefenderClient,
        )
        client = DefenderClient(
            tenant_id="tenant-123",
            client_id="test-id",
            client_secret="test-secret",
            timeout=10.0,
        )

        mock_resp = MagicMock()
        mock_resp.json.return_value = {"value": []}

        with patch.object(client, "_request", new=AsyncMock(return_value=mock_resp)):
            with pytest.raises(ValueError, match="Device not found"):
                await client.isolate_device("unknown-device")

    @pytest.mark.asyncio
    async def test_get_alerts(self):
        from src.services.enterprise_soc.security_connectors.providers.microsoft_defender.client import (
            DefenderClient,
        )
        client = DefenderClient(
            tenant_id="tenant-123",
            client_id="test-id",
            client_secret="test-secret",
            timeout=10.0,
        )

        mock_resp = MagicMock()
        mock_resp.json.return_value = {
            "value": [
                {
                    "id": "alert-1",
                    "title": "Suspicious activity detected",
                    "description": "A suspicious process was detected",
                    "severity": "High",
                    "status": "New",
                    "category": "Malware",
                    "alertCreationTime": "2025-01-01T00:00:00Z",
                    "lastUpdateTime": "2025-01-01T01:00:00Z",
                    "machineId": "device-001",
                    "computerDnsName": "server-01",
                    "mitreTechniques": ["T1059"],
                }
            ],
        }

        with patch.object(client, "_request", new=AsyncMock(return_value=mock_resp)):
            alerts = await client.get_alerts(device_id="device-001")
            assert len(alerts) == 1
            assert alerts[0].alert_id == "alert-1"
            assert alerts[0].severity == "High"
            assert alerts[0].title == "Suspicious activity detected"
