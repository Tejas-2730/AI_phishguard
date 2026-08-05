"""
PhishGuard AI – CrowdStrike Connector Tests
=============================================
Phase 12.7: Tests for the CrowdStrike Falcon security connector.
"""

from __future__ import annotations

import pytest
from unittest.mock import AsyncMock, MagicMock, patch

from src.services.enterprise_soc.security_connectors.endpoint.crowdstrike_connector import (
    CrowdStrikeConnector,
)
from src.services.enterprise_soc.security_connectors.connector_models import (
    ConnectorAction,
    ConnectorResult,
    ConnectorStatus,
)


@pytest.fixture
def connector():
    """Create a CrowdStrike connector with authenticated state."""
    conn = CrowdStrikeConnector(credentials={
        "client_id": "test-client",
        "client_secret": "test-secret",
        "base_url": "https://api.crowdstrike.com",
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
    """Authentication should succeed with valid client credentials."""
    conn = CrowdStrikeConnector(credentials={
        "client_id": "test-client",
        "client_secret": "test-secret",
    })
    with patch("httpx.AsyncClient.post") as mock_post:
        mock_resp = MagicMock()
        mock_resp.status_code = 201
        mock_resp.json.return_value = {"access_token": "new-token"}
        mock_post.return_value = mock_resp

        result = await conn.authenticate()
        assert result is True
        assert conn._access_token == "new-token"


@pytest.mark.asyncio
async def test_isolate_host(connector):
    """ISOLATE_HOST should contain the target device."""
    mock_resp = MagicMock()
    mock_resp.status_code = 202
    mock_resp.json.return_value = {"resources": ["device-123"]}
    connector._client.post = AsyncMock(return_value=mock_resp)

    result = await connector.execute_action(
        action=ConnectorAction.ISOLATE_HOST,
        target="host-01",
        parameters={"aid": "device-123"},
    )

    assert result.success
    assert result.action == "isolate_host"


@pytest.mark.asyncio
async def test_release_host(connector):
    """RELEASE_HOST should lift containment on the target device."""
    mock_resp = MagicMock()
    mock_resp.status_code = 202
    mock_resp.json.return_value = {"resources": ["device-123"]}
    connector._client.post = AsyncMock(return_value=mock_resp)

    result = await connector.execute_action(
        action=ConnectorAction.RELEASE_HOST,
        target="host-01",
        parameters={"aid": "device-123"},
    )

    assert result.success
    assert result.action == "release_host"


@pytest.mark.asyncio
async def test_rollback_isolate(connector):
    """Rollback of ISOLATE_HOST should RELEASE_HOST."""
    original_result = ConnectorResult(
        success=True, action="isolate_host", target="host-01",
        data={"resources": ["device-123"]},
    )

    mock_resp = MagicMock()
    mock_resp.status_code = 202
    mock_resp.json.return_value = {"resources": ["device-123"]}
    connector._client.post = AsyncMock(return_value=mock_resp)

    result = await connector.rollback_action(
        original_action=ConnectorAction.ISOLATE_HOST,
        target="host-01",
        original_result=original_result,
    )

    assert result.success


@pytest.mark.asyncio
async def test_api_failure_handling(connector):
    """API failures should return unsuccessful results."""
    connector._client = MagicMock()
    connector._client.post.side_effect = Exception("Connection refused")

    result = await connector.execute_action(
        action=ConnectorAction.ISOLATE_HOST,
        target="host-01",
        parameters={"aid": "device-123"},
    )

    assert not result.success
    assert result.error is not None
