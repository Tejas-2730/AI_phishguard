"""
PhishGuard AI – Microsoft Defender Connector Tests
=====================================================
Phase 12.7: Tests for the Microsoft Defender for Endpoint connector.
"""

from __future__ import annotations

import pytest
from unittest.mock import AsyncMock, MagicMock, patch

from src.services.enterprise_soc.security_connectors.endpoint.defender_connector import (
    DefenderConnector,
)
from src.services.enterprise_soc.security_connectors.connector_models import (
    ConnectorAction,
    ConnectorResult,
    ConnectorStatus,
)


@pytest.fixture
def connector():
    """Create a Defender connector with authenticated state."""
    conn = DefenderConnector(credentials={
        "tenant_id": "test-tenant",
        "client_id": "test-client",
        "client_secret": "test-secret",
    })
    conn._authenticated = True
    conn._status = ConnectorStatus.ACTIVE
    conn._access_token = "test-token"
    conn._client = MagicMock()
    conn._client.post = AsyncMock()
    conn._client.get = AsyncMock()
    return conn


@pytest.mark.asyncio
async def test_authenticate_success():
    """Authentication should succeed with valid Azure AD credentials."""
    conn = DefenderConnector(credentials={
        "tenant_id": "test-tenant",
        "client_id": "test-client",
        "client_secret": "test-secret",
    })
    with patch("httpx.AsyncClient.post") as mock_post:
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {"access_token": "azure-token", "expires_in": 3600}
        mock_post.return_value = mock_resp

        result = await conn.authenticate()
        assert result is True


@pytest.mark.asyncio
async def test_isolate_host(connector):
    """ISOLATE_HOST should isolate a device via Defender API."""
    # Mock device lookup
    device_resp = MagicMock()
    device_resp.status_code = 200
    device_resp.json.return_value = {
        "value": [{"id": "device-abc", "computerDnsName": "host-01"}],
    }

    # Mock isolation response
    isolate_resp = MagicMock()
    isolate_resp.status_code = 201
    isolate_resp.json.return_value = {}

    connector._client.get = AsyncMock(return_value=device_resp)
    connector._client.post = AsyncMock(return_value=isolate_resp)

    result = await connector.execute_action(
        action=ConnectorAction.ISOLATE_HOST,
        target="host-01",
    )

    assert result.success
    assert result.action == "isolate_host"


@pytest.mark.asyncio
async def test_release_host(connector):
    """RELEASE_HOST should release a device from isolation."""
    device_resp = MagicMock()
    device_resp.status_code = 200
    device_resp.json.return_value = {
        "value": [{"id": "device-abc", "computerDnsName": "host-01"}],
    }
    release_resp = MagicMock()
    release_resp.status_code = 201
    release_resp.json.return_value = {}

    connector._client.get = AsyncMock(return_value=device_resp)
    connector._client.post = AsyncMock(return_value=release_resp)

    result = await connector.execute_action(
        action=ConnectorAction.RELEASE_HOST,
        target="host-01",
    )

    assert result.success


@pytest.mark.asyncio
async def test_scan_endpoint(connector):
    """SCAN_ENDPOINT should initiate a scan on a device."""
    device_resp = MagicMock()
    device_resp.status_code = 200
    device_resp.json.return_value = {
        "value": [{"id": "device-abc", "computerDnsName": "host-01"}],
    }
    scan_resp = MagicMock()
    scan_resp.status_code = 202
    scan_resp.json.return_value = {}

    connector._client.get = AsyncMock(return_value=device_resp)
    connector._client.post = AsyncMock(return_value=scan_resp)

    result = await connector.execute_action(
        action=ConnectorAction.SCAN_ENDPOINT,
        target="host-01",
    )

    assert result.success


@pytest.mark.asyncio
async def test_device_not_found(connector):
    """Unknown hostname should return unsuccessful result."""
    device_resp = MagicMock()
    device_resp.status_code = 200
    device_resp.json.return_value = {"value": []}

    connector._client.get = AsyncMock(return_value=device_resp)

    result = await connector.execute_action(
        action=ConnectorAction.ISOLATE_HOST,
        target="unknown-host",
    )

    assert not result.success
    assert "not found" in (result.error or "").lower()
