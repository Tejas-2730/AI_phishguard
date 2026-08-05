"""
PhishGuard AI – Phase 12.6 Security Tests
===========================================
Tests RBAC enforcement, authentication, retry logic, audit creation,
rollback execution, and secret encryption for security connectors.
"""

from __future__ import annotations

import json
import os
import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from src.services.enterprise_soc.security_connectors.connector_models import (
    ConnectorAction,
    ConnectorResult,
    ConnectorStatus,
    ConnectorType,
    ActionRiskLevel,
    ACTION_ROLE_MAP,
    BACKOFF_SEQUENCE,
    ConnectorExecutionResponse,
)
from src.services.enterprise_soc.security_connectors.connector_registry import (
    connector_registry,
    _check_action_permission,
)
from src.services.enterprise_soc.security_connectors.credential_manager import (
    ConnectorCredentialManager,
)
from src.services.enterprise_soc.rbac.roles import (
    ROLE_HIERARCHY,
    role_has_access,
    is_valid_role,
)
from src.services.enterprise_soc.security_connectors.base_connector import (
    BaseSecurityConnector,
)


# ════════════════════════════════════════════════════════════════════════════
# 1. ROLE HIERARCHY TESTS
# ════════════════════════════════════════════════════════════════════════════


class TestRoleHierarchy:
    """Verify the centralized role hierarchy is complete and correct."""

    def test_roles_have_system(self):
        """SYSTEM role (level 6) must be present for automation identity."""
        assert "SYSTEM" in ROLE_HIERARCHY
        assert ROLE_HIERARCHY["SYSTEM"] == 6

    def test_all_expected_roles_present(self):
        """All expected SOC roles must be present."""
        expected_roles = {"SYSTEM", "ADMIN", "SOC_MANAGER", "SENIOR_ANALYST",
                          "THREAT_HUNTER", "ANALYST", "AUDITOR"}
        assert set(ROLE_HIERARCHY.keys()) == expected_roles

    def test_role_hierarchy_ordering(self):
        """Role levels must be strictly ordered (no duplicates)."""
        levels = list(ROLE_HIERARCHY.values())
        assert len(levels) == len(set(levels))  # No duplicates
        assert sorted(levels, reverse=True) == levels  # Descending order

    def test_role_has_access_system(self):
        """SYSTEM can access any action."""
        assert role_has_access("SYSTEM", "SYSTEM")
        assert role_has_access("SYSTEM", "ADMIN")
        assert role_has_access("SYSTEM", "AUDITOR")

    def test_role_has_access_admin(self):
        """ADMIN has access to all non-SYSTEM roles."""
        assert role_has_access("ADMIN", "ADMIN")
        assert role_has_access("ADMIN", "SOC_MANAGER")
        assert role_has_access("ADMIN", "ANALYST")

    def test_role_has_access_auditor(self):
        """AUDITOR only has access to AUDITOR-level actions."""
        assert role_has_access("AUDITOR", "AUDITOR")
        assert not role_has_access("AUDITOR", "ANALYST")

    def test_role_has_access_unknown_is_denied(self):
        """Unknown roles must be denied."""
        assert not role_has_access("HACKER", "AUDITOR")

    def test_is_valid_role(self):
        """Verify valid/invalid role detection."""
        assert is_valid_role("SYSTEM")
        assert is_valid_role("admin")
        assert is_valid_role("SOC_MANAGER")
        assert not is_valid_role("INVALID_ROLE")
        assert not is_valid_role("")


# ════════════════════════════════════════════════════════════════════════════
# 2. RBAC PERMISSION CHECK TESTS
# ════════════════════════════════════════════════════════════════════════════


class TestRBACPermissionCheck:
    """Test _check_action_permission with all roles."""

    def test_system_can_do_anything(self):
        """SYSTEM role must bypass all permission checks."""
        for action in ConnectorAction:
            assert _check_action_permission(action, "SYSTEM"), (
                f"SYSTEM should be able to execute {action.value}"
            )

    def test_admin_can_do_anything(self):
        """ADMIN role must be able to execute all actions."""
        for action in ConnectorAction:
            assert _check_action_permission(action, "ADMIN"), (
                f"ADMIN should be able to execute {action.value}"
            )

    @pytest.mark.parametrize("action", [
        ConnectorAction.CHECK_REPUTATION,
        ConnectorAction.CHECK_IP,
        ConnectorAction.CHECK_DOMAIN,
        ConnectorAction.CHECK_HASH,
        ConnectorAction.GET_IOC_DETAILS,
        ConnectorAction.SEARCH_MAILBOX,
    ])
    def test_analyst_allowed_actions(self, action):
        """ANALYST should be able to execute low-risk actions."""
        assert _check_action_permission(action, "ANALYST"), (
            f"ANALYST should be able to execute {action.value}"
        )

    @pytest.mark.parametrize("action", [
        ConnectorAction.ISOLATE_HOST,
        ConnectorAction.RELEASE_HOST,
        ConnectorAction.KILL_PROCESS,
        ConnectorAction.COLLECT_ARTIFACTS,
        ConnectorAction.DELETE_MESSAGE,
        ConnectorAction.RESET_USER_PASSWORD,
    ])
    def test_analyst_blocked_critical_actions(self, action):
        """ANALYST must be blocked from critical actions."""
        assert not _check_action_permission(action, "ANALYST"), (
            f"ANALYST should NOT be able to execute {action.value}"
        )

    def test_auditor_blocked_all_execution_actions(self):
        """AUDITOR must be blocked from all execution actions."""
        for action in ConnectorAction:
            if action in (
                ConnectorAction.CHECK_REPUTATION,
                ConnectorAction.CHECK_IP,
                ConnectorAction.CHECK_DOMAIN,
                ConnectorAction.CHECK_HASH,
                ConnectorAction.GET_IOC_DETAILS,
            ):
                # AUDITOR might have read-only access to some
                continue
            assert not _check_action_permission(action, "AUDITOR"), (
                f"AUDITOR should NOT be able to execute {action.value}"
            )

    def test_soc_manager_can_isolate_host(self):
        """SOC_MANAGER must be able to execute ISOLATE_HOST."""
        assert _check_action_permission(ConnectorAction.ISOLATE_HOST, "SOC_MANAGER")

    def test_senior_analyst_can_block_domain(self):
        """SENIOR_ANALYST must be able to execute BLOCK_DOMAIN."""
        assert _check_action_permission(ConnectorAction.BLOCK_DOMAIN, "SENIOR_ANALYST")

    def test_unknown_role_denied(self):
        """Unknown roles must always be denied."""
        assert not _check_action_permission(ConnectorAction.CHECK_REPUTATION, "HACKER")


# ════════════════════════════════════════════════════════════════════════════
# 3. CONNECTOR REGISTRY RBAC TESTS
# ════════════════════════════════════════════════════════════════════════════


class TestConnectorRegistryRBAC:
    """Test RBAC enforcement through the connector registry."""

    @pytest.fixture
    def registry(self):
        """Get the singleton registry and reset for tests."""
        # Register a mock connector for testing
        mock_connector_cls = MagicMock(spec=BaseSecurityConnector)
        mock_connector_cls.connector_name = "test_firewall"
        mock_connector_cls.connector_type = ConnectorType.FIREWALL
        mock_connector_cls.provider = "test"
        mock_connector_cls.supported_actions = [
            ConnectorAction.BLOCK_DOMAIN,
            ConnectorAction.ISOLATE_HOST,
        ]

        # Create a mock instance
        mock_instance = MagicMock()
        mock_instance.connector_name = "test_firewall"
        mock_instance.connector_type = ConnectorType.FIREWALL
        mock_instance.provider = "test"
        mock_instance.supported_actions = [
            ConnectorAction.BLOCK_DOMAIN,
            ConnectorAction.ISOLATE_HOST,
        ]
        mock_instance.is_available.return_value = True
        mock_instance._status = ConnectorStatus.ACTIVE
        mock_instance._authenticated = True
        mock_instance.config.enabled = True
        mock_instance.safe_execute = AsyncMock(return_value=ConnectorResult(
            success=True, action="block_domain", target="evil.com",
        ))

        mock_connector_class = MagicMock(return_value=mock_instance)

        connector_registry.register("test_firewall", mock_connector_class)
        connector_registry._connectors["test_firewall"] = mock_instance

        yield connector_registry

        # Cleanup
        connector_registry.unregister("test_firewall")

    @pytest.mark.asyncio
    async def test_system_bypasses_rbac(self, registry):
        """SYSTEM role must bypass RBAC and execute actions."""
        result = await registry.find_and_execute(
            ConnectorAction.ISOLATE_HOST, "host-01",
            check_permission=True,
            user_role="SYSTEM",
        )
        assert "_rbac_denied" not in result

    @pytest.mark.asyncio
    async def test_admin_bypasses_rbac(self, registry):
        """ADMIN role must bypass RBAC for all actions."""
        result = await registry.find_and_execute(
            ConnectorAction.ISOLATE_HOST, "host-01",
            check_permission=True,
            user_role="ADMIN",
        )
        assert "_rbac_denied" not in result

    @pytest.mark.asyncio
    async def test_analyst_blocked_from_isolate(self, registry):
        """ANALYST must be blocked from ISOLATE_HOST."""
        result = await registry.find_and_execute(
            ConnectorAction.ISOLATE_HOST, "host-01",
            check_permission=True,
            user_role="ANALYST",
        )
        assert "_rbac_denied" in result
        assert not result["_rbac_denied"].success
        assert result["_rbac_denied"].error_type == "RBAC_DENIED"

    @pytest.mark.asyncio
    async def test_check_permission_false_bypasses(self, registry):
        """check_permission=False must bypass RBAC."""
        result = await registry.find_and_execute(
            ConnectorAction.ISOLATE_HOST, "host-01",
            check_permission=False,
            user_role="ANALYST",
        )
        assert "_rbac_denied" not in result


# ════════════════════════════════════════════════════════════════════════════
# 4. AUDIT MODEL INTEGRITY TESTS
# ════════════════════════════════════════════════════════════════════════════


class TestAuditModels:
    """Verify the audit database models support hash-chained auditing."""

    def test_execution_has_hash_fields(self):
        """SOCSecurityConnectorExecution must have integrity_hash and previous_hash."""
        from src.database.models_soc import SOCSecurityConnectorExecution
        assert hasattr(SOCSecurityConnectorExecution, 'integrity_hash')
        assert hasattr(SOCSecurityConnectorExecution, 'previous_hash')

    def test_audit_has_hash_fields(self):
        """SOCSecurityConnectorAudit must have integrity_hash and previous_hash."""
        from src.database.models_soc import SOCSecurityConnectorAudit
        assert hasattr(SOCSecurityConnectorAudit, 'integrity_hash')
        assert hasattr(SOCSecurityConnectorAudit, 'previous_hash')

    def test_connector_has_audit_relationship(self):
        """SOCSecurityConnector must have audit_records relationship."""
        from src.database.models_soc import SOCSecurityConnector
        assert hasattr(SOCSecurityConnector, 'audit_records')

    def test_connector_has_all_relationships(self):
        """SOCSecurityConnector must have all 4 relationships."""
        from src.database.models_soc import SOCSecurityConnector
        for rel in ('executions', 'credentials', 'health_records', 'audit_records'):
            assert hasattr(SOCSecurityConnector, rel), f"Missing relationship: {rel}"


# ════════════════════════════════════════════════════════════════════════════
# 5. RETRY LOGIC TESTS
# ════════════════════════════════════════════════════════════════════════════


class TestRetryLogic:
    """Verify the new backoff sequence."""

    def test_backoff_sequence_matches_spec(self):
        """BACKOFF_SEQUENCE must match the Phase 12.6 spec."""
        assert BACKOFF_SEQUENCE == [1.0, 5.0, 30.0], (
            f"Expected [1.0, 5.0, 30.0] but got {BACKOFF_SEQUENCE}"
        )

    def test_backoff_has_correct_length(self):
        """BACKOFF_SEQUENCE must have exactly 3 entries."""
        assert len(BACKOFF_SEQUENCE) == 3


# ════════════════════════════════════════════════════════════════════════════
# 6. CONNECTOR EXECUTION RESPONSE TESTS
# ════════════════════════════════════════════════════════════════════════════


class TestConnectorExecutionResponse:
    """Verify the standardized response format."""

    def test_error_response_format(self):
        """Error response must have the correct fields."""
        response = ConnectorExecutionResponse(
            success=False,
            action="isolate_host",
            target="host-01",
            error_type="RBAC_DENIED",
            message="Role ANALYST cannot execute isolate_host",
        )
        assert not response.success
        assert response.error_type == "RBAC_DENIED"
        assert "isolate_host" in response.message

    def test_success_response_format(self):
        """Success response must have the correct fields."""
        response = ConnectorExecutionResponse(
            success=True,
            action="block_domain",
            target="evil.com",
            connector_name="cloudflare",
            duration_ms=150.0,
            data={"rule_id": "abc123"},
        )
        assert response.success
        assert response.connector_name == "cloudflare"
        assert response.data["rule_id"] == "abc123"

    def test_to_dict_includes_all_fields(self):
        """to_dict() must return all expected fields."""
        response = ConnectorExecutionResponse(
            success=False,
            action="test_action",
            target="test_target",
            error_type="TIMEOUT",
            message="Action timed out",
            connector_name="test",
            duration_ms=5000.0,
            retry_count=3,
        )
        d = response.to_dict()
        for key in ("success", "action", "target", "error_type",
                     "message", "connector_name", "duration_ms", "retry_count"):
            assert key in d, f"Missing key: {key}"


# ════════════════════════════════════════════════════════════════════════════
# 7. CREDENTIAL ENCRYPTION TESTS
# ════════════════════════════════════════════════════════════════════════════


class TestCredentialEncryption:
    """Verify credentials are never stored in plaintext."""

    @pytest.fixture
    def manager(self, tmp_path):
        mgr = ConnectorCredentialManager(key_file=str(tmp_path / ".test_key"))
        mgr.initialize()
        return mgr

    def test_credential_not_stored_in_plaintext(self, manager):
        """Stored credentials must be encrypted (not plaintext)."""
        manager.store_credential("test_connector", "api_key", "secret-value-123")
        stored = manager._credentials.get("test_connector", {}).get("api_key", "")
        assert stored != "secret-value-123", "Credential stored in plaintext!"
        assert "secret" not in stored.lower(), "Credential appears to be plaintext"

    def test_credential_roundtrip(self, manager):
        """Encrypted credentials must be decryptable."""
        manager.store_credential("test_connector", "api_key", "my-api-key-456")
        retrieved = manager.get_credential("test_connector", "api_key")
        assert retrieved == "my-api-key-456"

    def test_environment_variable_override(self, manager):
        """Environment variables must override stored credentials."""
        os.environ["PHISHGUARD_CONNECTOR_TEST_CONN_API_KEY"] = "env-value"
        try:
            manager.store_credential("test_conn", "api_key", "stored-value")
            retrieved = manager.get_credential("test_conn", "api_key")
            assert retrieved == "env-value", (
                f"Expected env-value but got {retrieved}"
            )
        finally:
            del os.environ["PHISHGUARD_CONNECTOR_TEST_CONN_API_KEY"]

    def test_credential_rotation(self, manager):
        """Credential rotation must replace the stored value."""
        manager.store_credential("rot_test", "key", "old-value")
        manager.rotate_credential("rot_test", "key", "new-value")
        retrieved = manager.get_credential("rot_test", "key")
        assert retrieved == "new-value"

    def test_credential_not_found_returns_none(self, manager):
        """Missing credentials must return None."""
        assert manager.get_credential("nonexistent", "key") is None


# ════════════════════════════════════════════════════════════════════════════
# 8. ACTION ROLE MAP INTEGRITY
# ════════════════════════════════════════════════════════════════════════════


class TestActionRoleMap:
    """Verify ACTION_ROLE_MAP covers all connector actions."""

    def test_all_actions_covered(self):
        """Every ConnectorAction must have a role mapping."""
        for action in ConnectorAction:
            assert action in ACTION_ROLE_MAP, (
                f"Missing role mapping for {action.value}"
            )
            assert len(ACTION_ROLE_MAP[action]) > 0, (
                f"Empty role list for {action.value}"
            )

    def test_all_roles_are_valid(self):
        """All roles in ACTION_ROLE_MAP must be valid."""
        for action, roles in ACTION_ROLE_MAP.items():
            for role in roles:
                assert is_valid_role(role), (
                    f"Invalid role '{role}' in ACTION_ROLE_MAP for {action.value}"
                )

    def test_system_not_in_action_role_map(self):
        """SYSTEM should NOT be in ACTION_ROLE_MAP (it bypasses checks)."""
        for action, roles in ACTION_ROLE_MAP.items():
            assert "SYSTEM" not in roles, (
                f"SYSTEM should not be in ACTION_ROLE_MAP for {action.value}"
            )


# ════════════════════════════════════════════════════════════════════════════
# 9. CONNECTOR EXECUTION RESPONSE WIRING TESTS (Phase 12.6 Final)
# ════════════════════════════════════════════════════════════════════════════


class TestExecutionResponseWiring:
    """Verify ConnectorExecutionResponse is used by registry execution paths."""

    @pytest.mark.asyncio
    async def test_execute_action_returns_execution_response(self):
        """execute_action must return ConnectorExecutionResponse."""
        from src.services.enterprise_soc.security_connectors.connector_registry import ConnectorRegistry
        from tests.enterprise_soc.test_security_connectors import MockSecurityConnector
        reg = ConnectorRegistry()
        reg.register("test", MockSecurityConnector)
        await reg.initialize_all()
        result = await reg.execute_action(
            connector_name="test",
            action=ConnectorAction.BLOCK_DOMAIN,
            target="evil.com",
            user_role="ADMIN",
        )
        assert isinstance(result, ConnectorExecutionResponse)
        assert result.success is True

    @pytest.mark.asyncio
    async def test_rbac_denied_returns_execution_response(self):
        """RBAC denial must return ConnectorExecutionResponse with RBAC_DENIED error_type."""
        from src.services.enterprise_soc.security_connectors.connector_registry import ConnectorRegistry
        from tests.enterprise_soc.test_security_connectors import MockSecurityConnector
        reg = ConnectorRegistry()
        reg.register("test", MockSecurityConnector)
        await reg.initialize_all()
        result = await reg.execute_action(
            connector_name="test",
            action=ConnectorAction.ISOLATE_HOST,
            target="host-01",
            user_role="ANALYST",
        )
        assert isinstance(result, ConnectorExecutionResponse)
        assert not result.success
        assert result.error_type == "RBAC_DENIED"

    @pytest.mark.asyncio
    async def test_find_and_execute_rbac_returns_execution_response(self):
        """find_and_execute RBAC denial must return ConnectorExecutionResponse._rbac_denied."""
        from src.services.enterprise_soc.security_connectors.connector_registry import ConnectorRegistry
        from tests.enterprise_soc.test_security_connectors import MockSecurityConnector
        reg = ConnectorRegistry()
        reg.register("test", MockSecurityConnector)
        await reg.initialize_all()
        results = await reg.find_and_execute(
            action=ConnectorAction.ISOLATE_HOST,
            target="host-01",
            user_role="ANALYST",
        )
        assert "_rbac_denied" in results
        denied = results["_rbac_denied"]
        assert isinstance(denied, ConnectorExecutionResponse)
        assert not denied.success
        assert denied.error_type == "RBAC_DENIED"

    @pytest.mark.asyncio
    async def test_no_connector_returns_execution_response(self):
        """No available connector must return ConnectorExecutionResponse."""
        from src.services.enterprise_soc.security_connectors.connector_registry import ConnectorRegistry
        reg = ConnectorRegistry()
        results = await reg.find_and_execute(
            action=ConnectorAction.BLOCK_DOMAIN,
            target="evil.com",
            user_role="ADMIN",
        )
        assert "_no_connector" in results
        no_conn = results["_no_connector"]
        assert isinstance(no_conn, ConnectorExecutionResponse)
        assert not no_conn.success
        assert no_conn.error_type == "CONNECTOR_ERROR"


# ════════════════════════════════════════════════════════════════════════════
# 10. HASH CHAIN TESTS (Phase 12.6)
# ════════════════════════════════════════════════════════════════════════════


class TestHashChain:
    """Verify the SHA-256 hash chain implementation."""

    def test_compute_audit_hash(self):
        """_compute_audit_hash must produce a valid SHA-256 hex digest."""
        from src.services.enterprise_soc.security_connectors.base_connector import _compute_audit_hash as compute_hash
        h = compute_hash("", "block_domain", "2026-01-01T00:00:00", "success")
        assert len(h) == 64  # SHA-256 hex is 64 chars
        assert all(c in "0123456789abcdef" for c in h)

    def test_audit_hash_changes_with_input(self):
        """Different inputs must produce different hashes."""
        from src.services.enterprise_soc.security_connectors.base_connector import _compute_audit_hash as compute_hash
        h1 = compute_hash("", "block_domain", "2026-01-01T00:00:00", "success")
        h2 = compute_hash("", "isolate_host", "2026-01-01T00:00:00", "success")
        assert h1 != h2

    def test_audit_hash_chains_previous(self):
        """Hashes must chain: h2's input includes h1 as previous_hash."""
        from src.services.enterprise_soc.security_connectors.base_connector import _compute_audit_hash as compute_hash
        h1 = compute_hash("", "block_domain", "2026-01-01T00:00:00", "success")
        h2 = compute_hash(h1, "isolate_host", "2026-01-01T00:01:00", "failed")
        # Recomputing h2 with correct previous_hash must match
        h2_verify = compute_hash(h1, "isolate_host", "2026-01-01T00:01:00", "failed")
        assert h2 == h2_verify
        # Tampering with previous_hash must produce different hash
        h2_tampered = compute_hash("AAAA", "isolate_host", "2026-01-01T00:01:00", "failed")
        assert h2 != h2_tampered

    def test_audit_hash_deterministic(self):
        """Same inputs must produce the same hash."""
        from src.services.enterprise_soc.security_connectors.base_connector import _compute_audit_hash as compute_hash
        h1 = compute_hash("prev", "action", "time", "result")
        h2 = compute_hash("prev", "action", "time", "result")
        assert h1 == h2


# ════════════════════════════════════════════════════════════════════════════
# 11. PLAYBOOK HANDLER TESTS (Phase 12.6)
# ════════════════════════════════════════════════════════════════════════════


class TestPlaybookHandler:
    """Verify PlaybookExecutor handles ConnectorExecutionResponse correctly."""

    def test_playbook_direct_execution_maps_to_connector_action(self):
        """_execute_direct must map ResponseActionType to ConnectorAction."""
        from src.services.enterprise_soc.agent.response.response_models import (
            ResponseActionType, ResponseAction, RiskLevel, ResponsePriority
        )
        from src.services.enterprise_soc.agent.response.playbook_executor import PlaybookExecutor

        executor = PlaybookExecutor()

        # Test with supported action
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="evil.com",
            risk_level=RiskLevel.HIGH,
            priority=ResponsePriority.HIGH,
            reasoning="test",
        )
        result = executor._execute_direct(action)
        assert result is not None
        assert "action_type" in result
        assert result["action_type"] == "block_domain"

    def test_playbook_handles_response_connector_results(self):
        """PlaybookExecutor must handle connector results in response."""
        from src.services.enterprise_soc.agent.response.response_models import (
            ResponseActionType, ResponseAction, RiskLevel, ResponsePriority
        )
        from src.services.enterprise_soc.agent.response.playbook_executor import PlaybookExecutor

        executor = PlaybookExecutor()
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="evil.com",
            risk_level=RiskLevel.HIGH,
            priority=ResponsePriority.HIGH,
            reasoning="test",
        )
        result = executor._execute_direct(action)
        # Without connectors registered, should fall back to simulation
        assert result is not None
        assert result.get("action_type") == "block_domain"
        assert result.get("target") == "evil.com"
