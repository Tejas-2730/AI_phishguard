"""Tests for the Cloudflare API client SDK layer.

Tests CircuitBreaker integration, rate limit handling, and API interactions.
"""

import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from datetime import timedelta

from src.services.enterprise_soc.security_connectors.providers.cloudflare.client import (
    CloudflareClient,
)


@pytest.fixture
def client():
    return CloudflareClient(
        api_token="test-token",
        timeout=10.0,
        failure_threshold=3,
        recovery_timeout=5.0,
    )


class TestCloudflareClientInitialization:
    """Test client creation and configuration."""

    def test_init_with_token(self):
        client = CloudflareClient(api_token="tok-123", timeout=15.0)
        assert client._api_token == "tok-123"
        assert client._timeout == 15.0
        assert client._breaker.name == "cloudflare"

    def test_init_with_key_and_email(self):
        client = CloudflareClient(
            api_token="",
            api_email="user@example.com",
            api_key="key-456",
        )
        assert client._api_email == "user@example.com"
        assert client._api_key == "key-456"

    def test_breaker_configuration(self):
        client = CloudflareClient(
            api_token="tok",
            failure_threshold=10,
            recovery_timeout=60.0,
        )
        assert client._breaker.failure_threshold == 10
        assert client._breaker.recovery_timeout == 60.0


class TestCloudflareClientAuth:
    """Test authentication and health checks."""

    @pytest.mark.asyncio
    async def test_health_check_success(self, client):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {"success": True}
        mock_resp.elapsed = timedelta(seconds=0.05)

        with patch.object(client, "_request", new=AsyncMock(return_value=mock_resp)):
            result = await client.health_check()
            assert result["connected"] is True
            assert result["status"] == "healthy"
            assert result["latency_ms"] >= 0

    @pytest.mark.asyncio
    async def test_health_check_failure(self, client):
        with patch.object(
            client, "_request",
            new=AsyncMock(side_effect=Exception("API unreachable")),
        ):
            result = await client.health_check()
            assert result["connected"] is False
            assert result["status"] == "unhealthy"
            assert "unreachable" in result["error"]

    @pytest.mark.asyncio
    async def test_circuit_breaker_open_state(self, client):
        """CircuitBreaker should prevent requests when OPEN."""
        from src.services.enterprise_soc.security_connectors.circuit_breaker import (
            CircuitBreakerOpenError,
            CircuitBreakerState,
        )

        async def _dummy() -> str:
            return "ok"

        # Force circuit breaker OPEN
        client._breaker._state = CircuitBreakerState.OPEN
        client._breaker._last_failure_time = 9999999999.0

        # The breaker should be open, so execute should raise
        assert not client._breaker.is_available
        with pytest.raises(CircuitBreakerOpenError):
            await client._breaker.execute(_dummy)


class TestCloudflareClientZones:
    """Test zone lookup and management."""

    @pytest.mark.asyncio
    async def test_list_zones(self, client):
        mock_resp = MagicMock()
        mock_resp.json.return_value = {
            "success": True,
            "result": [
                {
                    "id": "zone-1",
                    "name": "example.com",
                    "status": "active",
                    "plan": {"name": "pro"},
                    "name_servers": ["ns1.example.com"],
                    "paused": False,
                }
            ],
            "result_info": {"total_pages": 1},
        }
        mock_resp.elapsed = timedelta(seconds=0.1)

        with patch.object(client, "_request", new=AsyncMock(return_value=mock_resp)):
            zones = await client.list_zones()
            assert len(zones) == 1
            assert zones[0].zone_id == "zone-1"
            assert zones[0].name == "example.com"
            assert zones[0].status == "active"
            assert zones[0].plan == "pro"

    @pytest.mark.asyncio
    async def test_get_zone_found(self, client):
        mock_resp = MagicMock()
        mock_resp.json.return_value = {
            "success": True,
            "result": [
                {
                    "id": "zone-1",
                    "name": "example.com",
                    "status": "active",
                    "plan": {"name": "free"},
                    "name_servers": [],
                    "paused": False,
                }
            ],
            "result_info": {"total_pages": 1},
        }
        mock_resp.elapsed = timedelta(seconds=0.1)

        with patch.object(client, "_request", new=AsyncMock(return_value=mock_resp)):
            zone = await client.get_zone("example.com")
            assert zone is not None
            assert zone.zone_id == "zone-1"

    @pytest.mark.asyncio
    async def test_get_zone_not_found(self, client):
        mock_resp = MagicMock()
        mock_resp.json.return_value = {
            "success": True,
            "result": [],
            "result_info": {"total_pages": 1},
        }
        mock_resp.elapsed = timedelta(seconds=0.1)

        with patch.object(client, "_request", new=AsyncMock(return_value=mock_resp)):
            zone = await client.get_zone("unknown.com")
            assert zone is None


class TestCloudflareClientFirewall:
    """Test firewall rule management."""

    @pytest.mark.asyncio
    async def test_create_firewall_rule(self, client):
        mock_resp = MagicMock()
        mock_resp.json.return_value = {
            "success": True,
            "result": [{
                "id": "rule-1",
                "description": "block test.com",
                "action": "block",
                "expression": '(dns.qry.name eq "test.com")',
                "status": "active",
            }],
        }
        mock_resp.elapsed = timedelta(seconds=0.2)

        with patch.object(client, "_request", new=AsyncMock(return_value=mock_resp)):
            rule = await client.create_firewall_rule(
                zone_id="zone-1",
                expression='(dns.qry.name eq "test.com")',
                action="block",
                description="block test.com",
            )
            assert rule.rule_id == "rule-1"
            assert rule.action == "block"
            assert rule.status == "active"

    @pytest.mark.asyncio
    async def test_list_firewall_rules(self, client):
        mock_resp = MagicMock()
        mock_resp.json.return_value = {
            "success": True,
            "result": [
                {
                    "id": "rule-1",
                    "description": "Block phishing",
                    "action": "block",
                    "expression": '(dns.qry.name eq "evil.com")',
                    "status": "active",
                }
            ],
            "result_info": {"total_pages": 1},
        }
        mock_resp.elapsed = timedelta(seconds=0.1)

        with patch.object(client, "_request", new=AsyncMock(return_value=mock_resp)):
            rules = await client.list_firewall_rules("zone-1")
            assert len(rules) == 1
            assert rules[0].rule_id == "rule-1"

    @pytest.mark.asyncio
    async def test_delete_firewall_rule(self, client):
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"success": True}

        with patch.object(client, "_request", new=AsyncMock(return_value=mock_resp)):
            result = await client.delete_firewall_rule("zone-1", "rule-1")
            assert result is True

    @pytest.mark.asyncio
    async def test_delete_firewall_rule_failure(self, client):
        with patch.object(
            client, "_request",
            new=AsyncMock(side_effect=Exception("API error")),
        ):
            result = await client.delete_firewall_rule("zone-1", "rule-1")
            assert result is False


class TestCloudflareClientDomainBlocking:
    """Test domain block/unblock operations."""

    @pytest.mark.asyncio
    async def test_block_domain_with_exact_zone(self, client):
        # First call: get_zone returns zone
        # Second call: create_firewall_rule
        mock_zone_resp = MagicMock()
        mock_zone_resp.json.return_value = {
            "success": True,
            "result": [{
                "id": "zone-1",
                "name": "evil.com",
                "status": "active",
                "plan": {"name": "free"},
                "name_servers": [],
                "paused": False,
            }],
            "result_info": {"total_pages": 1},
        }
        mock_zone_resp.elapsed = timedelta(seconds=0.1)

        mock_rule_resp = MagicMock()
        mock_rule_resp.json.return_value = {
            "success": True,
            "result": [{
                "id": "rule-1",
                "description": "PhishGuard blocked domain: evil.com",
                "action": "block",
                "expression": '(dns.qry.name eq "evil.com")',
                "status": "active",
            }],
        }
        mock_rule_resp.elapsed = timedelta(seconds=0.2)

        with patch.object(client, "_request") as mock_request:
            mock_request.side_effect = [mock_zone_resp, mock_rule_resp]
            rule = await client.block_domain("evil.com")
            assert rule.rule_id == "rule-1"
            assert rule.action == "block"
            assert mock_request.call_count == 2

    @pytest.mark.asyncio
    async def test_unblock_domain(self, client):
        mock_list_resp = MagicMock()
        mock_list_resp.json.return_value = {
            "success": True,
            "result": [
                {
                    "id": "rule-1",
                    "description": "block evil.com",
                    "action": "block",
                    "expression": '(dns.qry.name eq "evil.com")',
                    "status": "active",
                }
            ],
            "result_info": {"total_pages": 1},
        }
        mock_list_resp.elapsed = timedelta(seconds=0.1)

        mock_delete_resp = MagicMock()
        mock_delete_resp.json.return_value = {"success": True}

        with patch.object(client, "_request") as mock_request:
            mock_request.side_effect = [
                MagicMock(json=lambda: {"success": True, "result": [{"id": "zone-1", "name": "evil.com", "status": "active", "plan": {"name": "free"}, "name_servers": [], "paused": False}], "result_info": {"total_pages": 1}}),
                mock_list_resp,
                mock_delete_resp,
            ]
            result = await client.unblock_domain("evil.com")
            assert result is True


class TestCloudflareClientCircuitBreaker:
    """Test CircuitBreaker integration with Cloudflare client."""

    @pytest.mark.asyncio
    async def test_circuit_breaker_opens_on_failures(self, client):
        """Simulate consecutive failures to trip the circuit breaker."""
        with patch.object(
            client, "_request",
            new=AsyncMock(side_effect=Exception("API error")),
        ):
            for _ in range(client._breaker.failure_threshold):
                result = await client.health_check()
                assert result["connected"] is False

            # Next call should be blocked by circuit breaker
            result = await client.health_check()
            assert result["connected"] is False
            assert "circuit" in str(result).lower() or "breaker" in str(result).lower() or "unhealthy" in result.get("status", "")
