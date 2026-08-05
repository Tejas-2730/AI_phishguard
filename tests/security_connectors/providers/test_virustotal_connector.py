"""
PhishGuard AI – VirusTotal Connector Tests
=============================================
Phase 12.7: Tests for the VirusTotal threat intelligence connector.
"""

from __future__ import annotations

import pytest
from unittest.mock import AsyncMock, MagicMock, patch

from src.services.enterprise_soc.security_connectors.threat_intel.virustotal_connector import (
    VirusTotalConnector,
)
from src.services.enterprise_soc.security_connectors.connector_models import (
    ConnectorAction,
    ConnectorResult,
    ConnectorStatus,
)


@pytest.fixture
def connector():
    """Create a VirusTotal connector with authenticated state."""
    conn = VirusTotalConnector(credentials={"api_key": "test-key-123"})
    conn._authenticated = True
    conn._status = ConnectorStatus.ACTIVE
    conn._client = MagicMock()
    conn._client.get = AsyncMock()
    conn._client.post = AsyncMock()
    return conn


@pytest.mark.asyncio
async def test_authenticate_success():
    """Authentication should succeed with valid API key."""
    conn = VirusTotalConnector(credentials={"api_key": "test-key"})
    with patch("httpx.AsyncClient.get") as mock_get:
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_get.return_value = mock_resp

        result = await conn.authenticate()
        assert result is True


@pytest.mark.asyncio
async def test_check_ip_reputation(connector):
    """CHECK_IP should return reputation data for an IP."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 5,
                    "suspicious": 2,
                    "harmless": 80,
                }
            }
        }
    }
    connector._client.get = AsyncMock(return_value=mock_resp)

    result = await connector.execute_action(
        action=ConnectorAction.CHECK_IP,
        target="8.8.8.8",
    )

    assert result.success
    assert result.data["malicious"] == 5
    assert result.data["suspicious"] == 2


@pytest.mark.asyncio
async def test_check_domain_reputation(connector):
    """CHECK_DOMAIN should return reputation data for a domain."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 10,
                    "suspicious": 3,
                    "harmless": 60,
                }
            }
        }
    }
    connector._client.get = AsyncMock(return_value=mock_resp)

    result = await connector.execute_action(
        action=ConnectorAction.CHECK_DOMAIN,
        target="evil.example.com",
    )

    assert result.success
    assert result.data["malicious"] == 10


@pytest.mark.asyncio
async def test_check_hash(connector):
    """CHECK_HASH should return reputation data for a file hash."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 55,
                    "suspicious": 1,
                    "harmless": 2,
                }
            }
        }
    }
    connector._client.get = AsyncMock(return_value=mock_resp)

    result = await connector.execute_action(
        action=ConnectorAction.CHECK_HASH,
        target="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )

    assert result.success
    assert result.data["reputation_score"] > 0.5  # High malicious score


@pytest.mark.asyncio
async def test_submit_url(connector):
    """SUBMIT_URL should submit a URL for analysis."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "data": {"id": "url-analysis-123", "type": "analysis"}
    }
    connector._client.post = AsyncMock(return_value=mock_resp)

    result = await connector.execute_action(
        action=ConnectorAction.SUBMIT_URL,
        target="https://evil.example.com",
    )

    assert result.success


@pytest.mark.asyncio
async def test_rollback_read_only(connector):
    """Rollback of read-only actions should always succeed."""
    original_result = ConnectorResult(
        success=True, action="check_reputation", target="evil.com",
    )
    result = await connector.rollback_action(
        original_action=ConnectorAction.CHECK_REPUTATION,
        target="evil.com",
        original_result=original_result,
    )
    assert result.success  # Read-only actions rollback as no-op success


@pytest.mark.asyncio
async def test_api_error_returns_unsuccessful(connector):
    """API errors should be captured as unsuccessful results."""
    connector._client = MagicMock()
    connector._client.get.side_effect = Exception("Rate limit exceeded")

    result = await connector.execute_action(
        action=ConnectorAction.CHECK_REPUTATION,
        target="evil.com",
    )

    assert not result.success
    assert result.error is not None
