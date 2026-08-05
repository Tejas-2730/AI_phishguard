"""
Phase 12.7.6 Integration Test: Connector Exports

Verifies that all new provider connectors are properly exported from
the security_connectors package and can be imported by name.
"""

import pytest


class TestConnectorExports:
    """Test that provider connectors are accessible via top-level package."""

    def test_cloudflare_connector_exported(self):
        """CloudflareConnector should be importable from security_connectors."""
        from src.services.enterprise_soc.security_connectors import (
            CloudflareConnector,
        )
        assert CloudflareConnector is not None
        assert CloudflareConnector.connector_name == "cloudflare"

    def test_crowdstrike_connector_exported(self):
        """CrowdStrikeConnector should be importable from security_connectors."""
        from src.services.enterprise_soc.security_connectors import (
            CrowdStrikeConnector,
        )
        assert CrowdStrikeConnector is not None
        assert CrowdStrikeConnector.connector_name == "crowdstrike"

    def test_microsoft_defender_connector_exported(self):
        """MicrosoftDefenderConnector should be importable from security_connectors."""
        from src.services.enterprise_soc.security_connectors import (
            MicrosoftDefenderConnector,
        )
        assert MicrosoftDefenderConnector is not None
        assert MicrosoftDefenderConnector.connector_name == "microsoft_defender"

    def test_virustotal_connector_exported(self):
        """VirusTotalConnector should be importable from security_connectors."""
        from src.services.enterprise_soc.security_connectors import (
            VirusTotalConnector,
        )
        assert VirusTotalConnector is not None
        assert VirusTotalConnector.connector_name == "virustotal"

    def test_provider_connectors_in_all(self):
        """All provider connectors should be in __all__."""
        from src.services.enterprise_soc.security_connectors import __all__

        assert "CloudflareConnector" in __all__
        assert "CrowdStrikeConnector" in __all__
        assert "MicrosoftDefenderConnector" in __all__
        assert "VirusTotalConnector" in __all__

    def test_direct_provider_imports(self):
        """Provider connectors should be importable from their package."""
        from src.services.enterprise_soc.security_connectors.providers import (
            CloudflareConnector as PCloudflare,
            CrowdStrikeConnector as PCrowdStrike,
            MicrosoftDefenderConnector as PMicrosoft,
            VirusTotalConnector as PVirusTotal,
        )
        assert PCloudflare.connector_name == "cloudflare"
        assert PCrowdStrike.connector_name == "crowdstrike"
        assert PMicrosoft.connector_name == "microsoft_defender"
        assert PVirusTotal.connector_name == "virustotal"
