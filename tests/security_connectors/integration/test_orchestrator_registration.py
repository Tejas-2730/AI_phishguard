"""
Phase 12.7.6 Integration Test: Orchestrator Registration

Verifies that the SOC orchestrator correctly registers and wires
the new provider connectors into the platform.
"""

import pytest
from unittest.mock import patch, MagicMock, AsyncMock


class TestOrchestratorRegistration:
    """Test that orchestrator registers provider connectors."""

    @patch("src.services.enterprise_soc.orchestrator.SessionLocal")
    @patch("src.services.enterprise_soc.orchestrator.IOCDatabaseRepository")
    @patch("src.services.enterprise_soc.orchestrator.AlertDatabaseRepository")
    @patch("src.services.enterprise_soc.orchestrator.CaseDatabaseRepository")
    @patch("src.services.enterprise_soc.orchestrator.IncidentDatabaseRepository")
    @patch("src.services.enterprise_soc.orchestrator.ReportDatabaseRepository")
    @patch("src.services.enterprise_soc.orchestrator.TimelineDatabaseRepository")
    @patch("src.services.enterprise_soc.orchestrator.connector_registry")
    def test_provider_connectors_registered(
        self,
        mock_registry,
        mock_timeline_repo,
        mock_report_repo,
        mock_incident_repo,
        mock_case_repo,
        mock_alert_repo,
        mock_ioc_repo,
        mock_session,
    ):
        """Orchestrator should register the new provider connectors."""
        from src.services.enterprise_soc.orchestrator import EnterpriseSOCService

        # Mock the sync from database method
        with patch.object(
            EnterpriseSOCService, "_sync_from_database"
        ) as mock_sync:
            service = EnterpriseSOCService()

            # Verify that _register_security_connectors was called
            # and that the registry register was called for all connectors
            registered_names = [
                call[0][0]
                for call in mock_registry.register.call_args_list
            ]

            assert "cloudflare" in registered_names
            assert "crowdstrike" in registered_names
            assert "microsoft_defender" in registered_names
            assert "virustotal" in registered_names

    def test_imports_resolve_correctly(self):
        """Verify that new imports in orchestrator resolve correctly."""
        from src.services.enterprise_soc.security_connectors import (
            CloudflareConnector,
            CrowdStrikeConnector,
            MicrosoftDefenderConnector,
            VirusTotalConnector,
            connector_registry,
        )
        from src.services.enterprise_soc.orchestrator import EnterpriseSOCService

        # Verify the module-level imports work
        assert CloudflareConnector.connector_name == "cloudflare"
        assert CrowdStrikeConnector.connector_name == "crowdstrike"
        assert MicrosoftDefenderConnector.connector_name == "microsoft_defender"
        assert VirusTotalConnector.connector_name == "virustotal"
        assert connector_registry is not None
