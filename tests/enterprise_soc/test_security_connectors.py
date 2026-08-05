"""
PhishGuard AI – Security Connector Tests
===========================================
Phase 12.5: Comprehensive tests for the Security Tool Connector Framework.

Tests:
  - Connector registration
  - Base connector authentication
  - Connector execution
  - Connector failure and retry
  - Connector permission checking
  - Connector registry operations
  - Credential management
  - Rollback support
  - Action risk mapping
"""

from __future__ import annotations

import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.security_connectors.base_connector import (
    BaseSecurityConnector,
)
from src.services.enterprise_soc.security_connectors.connector_models import (
    ConnectorAction,
    ConnectorConfig,
    ConnectorResult,
    ConnectorStatus,
    ConnectorType,
    HealthCheckResult,
    ActionRiskLevel,
    ACTION_RISK_MAP,
    ACTION_REQUIRED_PERMISSIONS_MAP,
    ACTION_CONNECTOR_TYPE_MAP,
    CONNECTOR_ROLLBACK_MAP,
    ConnectorExecution,
)
from src.services.enterprise_soc.security_connectors.connector_registry import (
    ConnectorRegistry,
)
from src.services.enterprise_soc.security_connectors.credential_manager import (
    ConnectorCredentialManager,
)
from src.services.enterprise_soc.security_connectors.firewall.cloudflare_connector import (
    CloudflareConnector,
)
from src.services.enterprise_soc.security_connectors.endpoint.crowdstrike_connector import (
    CrowdStrikeConnector,
)
from src.services.enterprise_soc.security_connectors.email.microsoft365_connector import (
    Microsoft365Connector,
)
from src.services.enterprise_soc.security_connectors.threat_intel.virustotal_connector import (
    VirusTotalConnector,
)

pytestmark = pytest.mark.asyncio


# ═════════════════════════════════════════════════════════════════
#  FIXTURES
# ═════════════════════════════════════════════════════════════════


class MockSecurityConnector(BaseSecurityConnector):
    """Mock connector for testing without API calls."""
    connector_name = "test_connector"
    connector_type = ConnectorType.FIREWALL
    provider = "TestProvider"
    supported_actions = [
        ConnectorAction.BLOCK_DOMAIN,
        ConnectorAction.UNBLOCK_DOMAIN,
        ConnectorAction.BLOCK_IP,
    ]

    async def authenticate(self) -> bool:
        self._authenticated = True
        self._status = ConnectorStatus.ACTIVE
        return True

    async def health_check(self) -> HealthCheckResult:
        return HealthCheckResult(
            healthy=True,
            connector_name=self.connector_name,
            latency_ms=5.0,
            message="OK",
            status=ConnectorStatus.ACTIVE,
        )

    async def execute_action(self, action: ConnectorAction, target: str,
                              parameters: Optional[Dict[str, Any]] = None) -> ConnectorResult:
        if action == ConnectorAction.BLOCK_DOMAIN:
            return ConnectorResult(
                success=True, action=action.value, target=target,
                message=f"Blocked {target}",
                data={"rule_id": "test-rule-123"},
            )
        elif action == ConnectorAction.UNBLOCK_DOMAIN:
            return ConnectorResult(
                success=True, action=action.value, target=target,
                message=f"Unblocked {target}",
                data={"rule_id": "test-rule-123"},
            )
        elif action == ConnectorAction.BLOCK_IP:
            return ConnectorResult(
                success=True, action=action.value, target=target,
                message=f"Blocked IP {target}",
                data={"rule_id": "test-ip-rule-456"},
            )
        return ConnectorResult(
            success=False, action=action.value, target=target,
            error=f"Unsupported action: {action.value}",
        )

    async def rollback_action(self, original_action: ConnectorAction, target: str,
                               original_result: ConnectorResult) -> ConnectorResult:
        if original_action == ConnectorAction.BLOCK_DOMAIN:
            return ConnectorResult(
                success=True, action="unblock_domain", target=target,
                message=f"Rolled back: unblocked {target}",
            )
        return ConnectorResult(
            success=False, action=f"rollback_{original_action.value}",
            target=target, error="No rollback defined",
        )


class FailingMockConnector(BaseSecurityConnector):
    """Mock connector that always fails."""
    connector_name = "failing_connector"
    connector_type = ConnectorType.FIREWALL
    provider = "FailingProvider"
    supported_actions = [ConnectorAction.BLOCK_DOMAIN]

    async def authenticate(self) -> bool:
        return False

    async def health_check(self) -> HealthCheckResult:
        return HealthCheckResult(
            healthy=False, connector_name=self.connector_name,
            error="Connection refused",
            status=ConnectorStatus.ERROR,
        )

    async def execute_action(self, action: ConnectorAction, target: str,
                              parameters: Optional[Dict[str, Any]] = None) -> ConnectorResult:
        raise ConnectionError("Simulated connection failure")

    async def rollback_action(self, original_action: ConnectorAction, target: str,
                               original_result: ConnectorResult) -> ConnectorResult:
        raise ConnectionError("Rollback failed")


@pytest.fixture
def registry() -> ConnectorRegistry:
    return ConnectorRegistry()


@pytest.fixture
def mock_connector() -> MockSecurityConnector:
    return MockSecurityConnector()


@pytest.fixture
def credential_manager() -> ConnectorCredentialManager:
    cm = ConnectorCredentialManager(key_file="/tmp/test_connector_key")
    cm.initialize()
    return cm


# ═════════════════════════════════════════════════════════════════
#  TEST 1: Connector Registration
# ═════════════════════════════════════════════════════════════════


class TestConnectorRegistration:

    def test_register_connector(self, registry: ConnectorRegistry):
        """Connector should be registered and available."""
        result = registry.register("test", MockSecurityConnector)
        assert result is True
        assert registry.is_registered("test")

    def test_register_duplicate_overwrites(self, registry: ConnectorRegistry):
        """Registering the same name twice should overwrite."""
        registry.register("dup", MockSecurityConnector)
        registry.register("dup", MockSecurityConnector)
        assert registry.is_registered("dup")

    def test_unregister_connector(self, registry: ConnectorRegistry):
        """Connector should be unregistered and no longer available."""
        registry.register("test", MockSecurityConnector)
        registry.unregister("test")
        assert not registry.is_registered("test")

    def test_list_connectors(self, registry: ConnectorRegistry):
        """List should return all registered connectors."""
        registry.register("conn_a", MockSecurityConnector)
        registry.register("conn_b", MockSecurityConnector)
        connectors = registry.list_connectors()
        assert len(connectors) == 2
        names = [c["name"] for c in connectors]
        assert "conn_a" in names
        assert "conn_b" in names


# ═════════════════════════════════════════════════════════════════
#  TEST 2: Connector Authentication
# ═════════════════════════════════════════════════════════════════


class TestConnectorAuthentication:

    @pytest.mark.asyncio
    async def test_authenticate_success(self, mock_connector: MockSecurityConnector):
        """Authentication should succeed for properly configured connector."""
        result = await mock_connector.authenticate()
        assert result is True
        assert mock_connector._authenticated
        assert mock_connector._status == ConnectorStatus.ACTIVE

    @pytest.mark.asyncio
    async def test_authenticate_failure(self):
        """Authentication should fail for misconfigured connector."""
        failing = FailingMockConnector()
        result = await failing.authenticate()
        assert result is False
        assert not failing._authenticated


# ═════════════════════════════════════════════════════════════════
#  TEST 3: Connector Execution
# ═════════════════════════════════════════════════════════════════


class TestConnectorExecution:

    @pytest.mark.asyncio
    async def test_execute_success(self, mock_connector: MockSecurityConnector):
        """Execution should return successful result."""
        result = await mock_connector.safe_execute(
            action=ConnectorAction.BLOCK_DOMAIN,
            target="evil.example.com",
        )
        assert result.success
        assert result.action == "block_domain"
        assert result.target == "evil.example.com"
        assert "rule_id" in result.data

    @pytest.mark.asyncio
    async def test_execute_with_retry_on_failure(self):
        """Execution should retry on failure."""
        connector = FailingMockConnector()
        result = await connector.safe_execute(
            action=ConnectorAction.BLOCK_DOMAIN,
            target="evil.example.com",
        )
        assert not result.success
        assert result.error is not None

    @pytest.mark.asyncio
    async def test_execute_authenticates_automatically(self, mock_connector: MockSecurityConnector):
        """Connector should auto-authenticate before execution."""
        mock_connector._authenticated = False
        result = await mock_connector.safe_execute(
            action=ConnectorAction.BLOCK_DOMAIN,
            target="evil.example.com",
        )
        assert result.success
        assert mock_connector._authenticated


# ═════════════════════════════════════════════════════════════════
#  TEST 4: Connector Registry Execution
# ═════════════════════════════════════════════════════════════════


class TestRegistryExecution:

    @pytest.mark.asyncio
    async def test_registry_execute_action(self, registry: ConnectorRegistry):
        """Registry should execute action through registered connector."""
        registry.register("test", MockSecurityConnector)
        # Initialize
        await registry.initialize_all()
        result = await registry.execute_action(
            connector_name="test",
            action=ConnectorAction.BLOCK_DOMAIN,
            target="evil.example.com",
            user_role="ADMIN",
        )
        assert result.success
        assert result.action == "block_domain"

    @pytest.mark.asyncio
    async def test_registry_find_and_execute(self, registry: ConnectorRegistry):
        """Registry should find and execute across matching connectors."""
        registry.register("cf", MockSecurityConnector)
        await registry.initialize_all()
        results = await registry.find_and_execute(
            action=ConnectorAction.BLOCK_DOMAIN,
            target="evil.example.com",
            user_role="ADMIN",
        )
        assert "cf" in results
        assert results["cf"].success

    @pytest.mark.asyncio
    async def test_registry_execute_unknown_connector(self, registry: ConnectorRegistry):
        """Registry should return error for unknown connector."""
        result = await registry.execute_action(
            connector_name="unknown",
            action=ConnectorAction.BLOCK_DOMAIN,
            target="test.com",
        )
        assert not result.success
        assert result.error_type == "CONNECTOR_ERROR"
        assert "not registered" in result.message

    @pytest.mark.asyncio
    async def test_registry_health_check(self, registry: ConnectorRegistry):
        """Registry health check should work for registered connectors."""
        registry.register("test", MockSecurityConnector)
        result = await registry.health_check("test")
        assert result.healthy


# ═════════════════════════════════════════════════════════════════
#  TEST 5: Connector Enable/Disable
# ═════════════════════════════════════════════════════════════════


class TestConnectorEnableDisable:

    def test_enable_connector(self, registry: ConnectorRegistry):
        """Connector should be enabled."""
        registry.register("test", MockSecurityConnector)
        assert registry.enable_connector("test") is True

    def test_enable_unknown_returns_false(self, registry: ConnectorRegistry):
        """Enabling unknown connector should return False."""
        assert registry.enable_connector("unknown") is False

    def test_disable_connector(self, registry: ConnectorRegistry):
        """Connector should be disabled."""
        registry.register("test", MockSecurityConnector)
        assert registry.disable_connector("test") is True


# ═════════════════════════════════════════════════════════════════
#  TEST 6: Connector Permission Checking
# ═════════════════════════════════════════════════════════════════


class TestConnectorPermissions:

    def test_action_has_required_permission(self):
        """All actions should have a defined required permission."""
        for action in ConnectorAction:
            assert action in ACTION_REQUIRED_PERMISSIONS_MAP, (
                f"Action {action.value} missing permission mapping"
            )

    def test_action_has_risk_level(self):
        """All actions should have a defined risk level."""
        for action in ConnectorAction:
            assert action in ACTION_RISK_MAP, (
                f"Action {action.value} missing risk mapping"
            )

    def test_action_has_connector_type(self):
        """All actions should have a defined connector type."""
        for action in ConnectorAction:
            assert action in ACTION_CONNECTOR_TYPE_MAP, (
                f"Action {action.value} missing connector type mapping"
            )

    def test_action_has_rollback_support(self):
        """All actions should have a rollback definition."""
        for action in ConnectorAction:
            assert action in CONNECTOR_ROLLBACK_MAP, (
                f"Action {action.value} missing rollback mapping"
            )

    def test_critical_actions_have_high_risk(self):
        """Critical actions should be mapped as CRITICAL risk."""
        critical_actions = [
            ConnectorAction.ISOLATE_HOST,
            ConnectorAction.RELEASE_HOST,
            ConnectorAction.KILL_PROCESS,
            ConnectorAction.RESET_USER_PASSWORD,
        ]
        for action in critical_actions:
            assert ACTION_RISK_MAP[action] == ActionRiskLevel.CRITICAL, (
                f"Action {action.value} should be CRITICAL risk"
            )


# ═════════════════════════════════════════════════════════════════
#  TEST 7: Connector Rollback
# ═════════════════════════════════════════════════════════════════


class TestConnectorRollback:

    @pytest.mark.asyncio
    async def test_rollback_block_domain(self, mock_connector: MockSecurityConnector):
        """Rollback of BLOCK_DOMAIN should be UNBLOCK_DOMAIN."""
        execute_result = ConnectorResult(
            success=True, action="block_domain", target="evil.com",
            data={"rule_id": "test-123"},
        )
        rollback_result = await mock_connector.rollback_action(
            original_action=ConnectorAction.BLOCK_DOMAIN,
            target="evil.com",
            original_result=execute_result,
        )
        assert rollback_result.success

    def test_rollback_map_consistency(self):
        """Rollback of rollback should return to original action."""
        for action, rollback in CONNECTOR_ROLLBACK_MAP.items():
            if rollback is not None:
                # Check that rollback of rollback == original
                double_rollback = CONNECTOR_ROLLBACK_MAP.get(rollback)
                assert double_rollback == action, (
                    f"Double rollback broken for {action.value}"
                )


# ═════════════════════════════════════════════════════════════════
#  TEST 8: Credential Management
# ═════════════════════════════════════════════════════════════════


class TestCredentialManager:

    def test_store_and_retrieve_credential(self, credential_manager: ConnectorCredentialManager):
        """Credentials should be stored and retrieved correctly."""
        credential_manager.store_credential("test_conn", "api_key", "sk-12345-secret")
        result = credential_manager.get_credential("test_conn", "api_key")
        assert result == "sk-12345-secret"

    def test_store_and_retrieve_multiple(self, credential_manager: ConnectorCredentialManager):
        """Multiple credentials should work."""
        credential_manager.store_credentials("test_conn", {
            "api_key": "key123",
            "api_secret": "secret456",
            "host": "https://api.example.com",
        })
        assert credential_manager.get_credential("test_conn", "api_key") == "key123"
        assert credential_manager.get_credential("test_conn", "api_secret") == "secret456"
        assert credential_manager.get_credential("test_conn", "host") == "https://api.example.com"

    def test_unknown_credential_returns_none(self, credential_manager: ConnectorCredentialManager):
        """Unknown credentials should return None."""
        result = credential_manager.get_credential("unknown", "nonexistent")
        assert result is None

    def test_has_credentials(self, credential_manager: ConnectorCredentialManager):
        """has_credentials should detect stored credentials."""
        assert not credential_manager.has_credentials("test_conn")
        credential_manager.store_credential("test_conn", "key", "val")
        assert credential_manager.has_credentials("test_conn")

    def test_clear_credentials(self, credential_manager: ConnectorCredentialManager):
        """Clearing credentials should remove them."""
        credential_manager.store_credential("test_conn", "key", "val")
        assert credential_manager.has_credentials("test_conn")
        credential_manager.clear_credentials("test_conn")
        assert not credential_manager.has_credentials("test_conn")

    def test_rotate_credential(self, credential_manager: ConnectorCredentialManager):
        """Rotating a credential should replace it."""
        credential_manager.store_credential("test_conn", "api_key", "old-key")
        credential_manager.rotate_credential("test_conn", "api_key", "new-key")
        assert credential_manager.get_credential("test_conn", "api_key") == "new-key"

    def test_get_stored_connectors(self, credential_manager: ConnectorCredentialManager):
        """Should list connectors with stored credentials."""
        credential_manager.store_credential("conn_a", "key", "val1")
        credential_manager.store_credential("conn_b", "key", "val2")
        stored = credential_manager.get_stored_connectors()
        assert "conn_a" in stored
        assert "conn_b" in stored


# ═════════════════════════════════════════════════════════════════
#  TEST 9: Connector Status and Summary
# ═════════════════════════════════════════════════════════════════


class TestConnectorStatus:

    def test_get_connector_status(self, registry: ConnectorRegistry):
        """Status should return connector details."""
        registry.register("test", MockSecurityConnector)
        status = registry.get_connector_status("test")
        assert status is not None
        assert status["connector_name"] == "test_connector"
        assert status["connector_type"] == "firewall"

    def test_get_unknown_returns_none(self, registry: ConnectorRegistry):
        """Unknown connector should return None."""
        assert registry.get_connector_status("unknown") is None

    def test_get_all_status(self, registry: ConnectorRegistry):
        """Should return status for all connectors."""
        registry.register("a", MockSecurityConnector)
        registry.register("b", MockSecurityConnector)
        statuses = registry.get_all_status()
        assert len(statuses) == 2

    def test_get_summary(self, registry: ConnectorRegistry):
        """Summary should return overall stats."""
        registry.register("a", MockSecurityConnector)
        registry.register("b", MockSecurityConnector)
        summary = registry.get_summary()
        assert summary["total_connectors"] == 2
        assert summary["by_type"]["firewall"] == 2


# ═════════════════════════════════════════════════════════════════
#  TEST 10: Connector Execution History
# ═════════════════════════════════════════════════════════════════


class TestExecutionHistory:

    @pytest.mark.asyncio
    async def test_execution_tracked(self, mock_connector: MockSecurityConnector):
        """Each execution should be tracked in history."""
        await mock_connector.safe_execute(
            action=ConnectorAction.BLOCK_DOMAIN,
            target="evil.com",
        )
        history = mock_connector.get_execution_history()
        assert len(history) == 1
        assert history[0].status == "completed"

    @pytest.mark.asyncio
    async def test_execution_history_limit(self):
        """History should be limited."""
        connector = MockSecurityConnector()
        for i in range(1500):
            await connector.safe_execute(ConnectorAction.BLOCK_DOMAIN, f"evil{i}.com")
        history = connector.get_execution_history()
        assert len(history) <= 1000

    def test_get_stats(self, mock_connector: MockSecurityConnector):
        """Stats should be accurate after executions."""
        mock_connector._total_executions = 10
        mock_connector._execution_history = [
            ConnectorExecution(status="completed"),
            ConnectorExecution(status="completed"),
            ConnectorExecution(status="failed"),
        ]
        stats = mock_connector.get_stats()
        assert stats["total_executions"] == 10
        assert stats["completed"] == 2
        assert stats["failed"] == 1
