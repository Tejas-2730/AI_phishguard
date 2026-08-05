"""
Phase 12.7.6 Integration Test: Registry Provider Loading

Verifies that the ConnectorRegistry correctly resolves and manages
the new provider connector instances.
"""

import pytest

from src.services.enterprise_soc.security_connectors import (
    connector_registry,
    ConnectorRegistry,
    CloudflareConnector,
    CrowdStrikeConnector,
    MicrosoftDefenderConnector,
    VirusTotalConnector,
)


class TestRegistryProviderLoading:
    """Test registry loading of provider connectors."""

    def setup_method(self):
        """Reset registry before each test."""
        self.registry = ConnectorRegistry()

    def test_register_cloudflare_provider(self):
        """CloudflareConnector should register successfully."""
        result = self.registry.register("cloudflare", CloudflareConnector)
        assert result is True
        assert self.registry.is_registered("cloudflare")

    def test_register_crowdstrike_provider(self):
        """CrowdStrikeConnector should register successfully."""
        result = self.registry.register("crowdstrike", CrowdStrikeConnector)
        assert result is True
        assert self.registry.is_registered("crowdstrike")

    def test_register_microsoft_defender_provider(self):
        """MicrosoftDefenderConnector should register successfully."""
        result = self.registry.register("microsoft_defender", MicrosoftDefenderConnector)
        assert result is True
        assert self.registry.is_registered("microsoft_defender")

    def test_register_virustotal_provider(self):
        """VirusTotalConnector should register successfully."""
        result = self.registry.register("virustotal", VirusTotalConnector)
        assert result is True
        assert self.registry.is_registered("virustotal")

    def test_register_all_providers(self):
        """All four provider connectors should register correctly."""
        providers = [
            ("cloudflare", CloudflareConnector),
            ("crowdstrike", CrowdStrikeConnector),
            ("microsoft_defender", MicrosoftDefenderConnector),
            ("virustotal", VirusTotalConnector),
        ]
        for name, cls in providers:
            result = self.registry.register(name, cls)
            assert result is True, f"Failed to register {name}"

        assert self.registry.get_summary()["total_connectors"] == 4

    def test_connector_types(self):
        """Provider connectors should have correct connector types."""
        cf = self.registry.register("cloudflare", CloudflareConnector)
        cs = self.registry.register("crowdstrike", CrowdStrikeConnector)
        md = self.registry.register("microsoft_defender", MicrosoftDefenderConnector)
        vt = self.registry.register("virustotal", VirusTotalConnector)

        status = self.registry.get_all_status()
        assert status["cloudflare"]["connector_type"] == "firewall"
        assert status["crowdstrike"]["connector_type"] == "endpoint"
        assert status["microsoft_defender"]["connector_type"] == "endpoint"
        assert status["virustotal"]["connector_type"] == "threat_intel"

    def test_connector_supported_actions(self):
        """Provider connectors should expose their supported actions."""
        self.registry.register("cloudflare", CloudflareConnector)
        self.registry.register("virustotal", VirusTotalConnector)

        cf_actions = {
            a.value for a in self.registry._connectors["cloudflare"].supported_actions
        }
        vt_actions = {
            a.value for a in self.registry._connectors["virustotal"].supported_actions
        }

        assert "block_domain" in cf_actions
        assert "unblock_domain" in cf_actions
        assert "block_ip" in cf_actions
        assert "url_scan" in vt_actions
        assert "ip_reputation" in vt_actions
        assert "hash_lookup" in vt_actions
        assert "check_domain" in vt_actions

    def test_unregister_provider(self):
        """Provider connector should unregister successfully."""
        self.registry.register("cloudflare", CloudflareConnector)
        assert self.registry.is_registered("cloudflare")

        result = self.registry.unregister("cloudflare")
        assert result is True
        assert not self.registry.is_registered("cloudflare")

    def test_connector_listing(self):
        """List connectors should include provider info."""
        self.registry.register("cloudflare", CloudflareConnector)
        self.registry.register("virustotal", VirusTotalConnector)

        listing = self.registry.list_connectors()
        names = [c["name"] for c in listing]

        assert "cloudflare" in names
        assert "virustotal" in names
