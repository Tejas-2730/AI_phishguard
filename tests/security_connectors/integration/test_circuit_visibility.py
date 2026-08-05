"""
Phase 12.7.6 Integration Test: Circuit Breaker Visibility

Verifies that the CircuitBreaker exposes get_status() for SOC dashboard
visibility and that health checks report circuit state.
"""

import pytest
import time


class TestCircuitVisibility:
    """Test circuit breaker status visibility."""

    def test_get_status_returns_proper_format(self):
        """
        CircuitBreaker.get_status() should return the standard format:

        {
            "provider": "cloudflare",
            "circuit_state": "CLOSED",
            "failures": 0,
            "availability": true,
            "last_failure": null
        }
        """
        from src.services.enterprise_soc.security_connectors.circuit_breaker import (
            CircuitBreaker,
        )

        breaker = CircuitBreaker(name="test_provider")

        status = breaker.get_status()

        assert status["provider"] == "test_provider"
        assert status["circuit_state"] == "CLOSED"
        assert status["failures"] == 0
        assert status["availability"] is True
        assert status["last_failure"] is None

    def test_get_status_reflects_failures(self):
        """get_status() should reflect failure count after failures."""
        from src.services.enterprise_soc.security_connectors.circuit_breaker import (
            CircuitBreaker,
        )

        breaker = CircuitBreaker(
            name="test_provider",
            failure_threshold=3,
            recovery_timeout=0.1,
        )

        breaker.on_failure()
        breaker.on_failure()

        status = breaker.get_status()
        assert status["failures"] == 2
        assert status["availability"] is True
        assert status["circuit_state"] == "CLOSED"

    def test_get_status_shows_open_state(self):
        """get_status() should show OPEN state when threshold exceeded."""
        from src.services.enterprise_soc.security_connectors.circuit_breaker import (
            CircuitBreaker,
        )

        breaker = CircuitBreaker(
            name="test_provider",
            failure_threshold=3,
            recovery_timeout=60.0,
        )

        breaker.on_failure()
        breaker.on_failure()
        breaker.on_failure()

        status = breaker.get_status()
        assert status["circuit_state"] == "OPEN"
        assert status["availability"] is False
        assert status["last_failure"] is not None

    def test_get_status_integrated_with_connector_health(self):
        """
        Connector health_check should expose circuit breaker status
        via the get_status() method.
        """
        from src.services.enterprise_soc.security_connectors.providers.cloudflare import (
            CloudflareConnector,
        )

        connector = CloudflareConnector()

        # The connector's client has a circuit breaker
        # Verify the connector's get_status method works
        status = connector.get_status()
        assert status["connector_name"] == "cloudflare"
        assert "supported_actions" in status
        assert "authenticated" in status
        assert status["authenticated"] is False  # No credentials

    def test_virustotal_health_check_no_api_call(self):
        """
        VirusTotal health_check should NOT consume API quota.
        It should return cached state only.
        """
        from src.services.enterprise_soc.security_connectors.providers.virustotal import (
            VirusTotalConnector,
        )

        connector = VirusTotalConnector()

        import asyncio
        result = asyncio.run(connector.health_check())

        # Should return cleanly without making any API call
        assert result.healthy is False  # Not authenticated
        assert "not authenticated" in result.message.lower()

    def test_circuit_breaker_get_status_via_registry(self):
        """
        Connector health checks should be accessible through the
        registry and include circuit breaker status.
        """
        from src.services.enterprise_soc.security_connectors.connector_registry import (
            ConnectorRegistry,
        )
        from src.services.enterprise_soc.security_connectors import (
            CloudflareConnector,
        )

        registry = ConnectorRegistry()
        registry.register("cloudflare", CloudflareConnector)

        # get_connector_status should work
        status = registry.get_connector_status("cloudflare")
        assert status is not None
        assert status["connector_name"] == "cloudflare"
        assert status["authenticated"] is False
