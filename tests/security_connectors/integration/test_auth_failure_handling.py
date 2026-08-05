"""
Phase 12.7.6 Integration Test: Auth Failure Handling

Verifies that provider connectors gracefully handle authentication failures
with proper error responses instead of assertion errors.
"""

import pytest


class TestAuthFailureHandling:
    """Test that provider connectors handle auth failures gracefully."""

    def test_cloudflare_auth_failure_response(self):
        """CloudflareConnector handlers should return dict with error when not authenticated."""
        from src.services.enterprise_soc.security_connectors.providers.cloudflare import (
            CloudflareConnector,
        )

        connector = CloudflareConnector()
        assert connector._client is None

        # Calling handler directly should not raise AssertionError
        import asyncio
        # Test that execute_action returns AUTH_FAILED response
        from src.services.enterprise_soc.security_connectors.connector_models import (
            ConnectorAction,
        )

        result = asyncio.run(
            connector.execute_action(ConnectorAction.BLOCK_DOMAIN, "evil.com")
        )
        assert result.success is False
        assert result.error_type == "AUTH_FAILED"
        assert "not authenticated" in result.message.lower()

    def test_crowdstrike_auth_failure_response(self):
        """CrowdStrikeConnector handlers should return dict with error when not authenticated."""
        from src.services.enterprise_soc.security_connectors.providers.crowdstrike import (
            CrowdStrikeConnector,
        )

        connector = CrowdStrikeConnector()
        assert connector._client is None

        import asyncio
        from src.services.enterprise_soc.security_connectors.connector_models import (
            ConnectorAction,
        )

        result = asyncio.run(
            connector.execute_action(ConnectorAction.ISOLATE_HOST, "test-host")
        )
        assert result.success is False
        assert result.error_type == "AUTH_FAILED"
        assert "not authenticated" in result.message.lower()

    def test_microsoft_defender_auth_failure_response(self):
        """MicrosoftDefenderConnector handlers should return dict with error when not authenticated."""
        from src.services.enterprise_soc.security_connectors.providers.microsoft_defender import (
            MicrosoftDefenderConnector,
        )

        connector = MicrosoftDefenderConnector()
        assert connector._client is None

        import asyncio
        from src.services.enterprise_soc.security_connectors.connector_models import (
            ConnectorAction,
        )

        result = asyncio.run(
            connector.execute_action(ConnectorAction.ISOLATE_HOST, "test-device")
        )
        assert result.success is False
        assert result.error_type == "AUTH_FAILED"
        assert "not authenticated" in result.message.lower()

    def test_virustotal_auth_failure_response(self):
        """VirusTotalConnector handlers should return dict with error when not authenticated."""
        from src.services.enterprise_soc.security_connectors.providers.virustotal import (
            VirusTotalConnector,
        )

        connector = VirusTotalConnector()
        assert connector._client is None

        import asyncio
        from src.services.enterprise_soc.security_connectors.connector_models import (
            ConnectorAction,
        )

        result = asyncio.run(
            connector.execute_action(ConnectorAction.URL_SCAN, "https://evil.com")
        )
        assert result.success is False
        assert result.error_type == "AUTH_FAILED"
        assert "not authenticated" in result.message.lower()

    def test_authenticate_returns_false_no_creds(self):
        """Provider connectors should return False for authenticate() with no credentials."""
        import asyncio

        from src.services.enterprise_soc.security_connectors.providers.cloudflare import (
            CloudflareConnector,
        )
        from src.services.enterprise_soc.security_connectors.providers.crowdstrike import (
            CrowdStrikeConnector,
        )
        from src.services.enterprise_soc.security_connectors.providers.microsoft_defender import (
            MicrosoftDefenderConnector,
        )
        from src.services.enterprise_soc.security_connectors.providers.virustotal import (
            VirusTotalConnector,
        )

        providers = [
            ("CloudflareConnector", CloudflareConnector),
            ("CrowdStrikeConnector", CrowdStrikeConnector),
            ("MicrosoftDefenderConnector", MicrosoftDefenderConnector),
            ("VirusTotalConnector", VirusTotalConnector),
        ]

        for provider_name, cls in providers:
            connector = cls()
            result = asyncio.run(connector.authenticate())
            assert result is False, f"{provider_name} should fail auth without creds"
