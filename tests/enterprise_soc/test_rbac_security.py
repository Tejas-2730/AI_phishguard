"""
PhishGuard AI – Tests for RBAC Security Hardening
====================================================
Phase 12.4: Tests for RBAC integration in response approval workflow.

Tests:
  - ANALYST can approve MEDIUM risk actions
  - SENIOR_ANALYST can approve HIGH risk actions
  - AUDITOR cannot approve any risk level
  - Unknown role is rejected
  - Fail-closed when RBAC unavailable
  - Role hierarchy is enforced
"""

from __future__ import annotations

import pytest

from src.services.enterprise_soc.agent.response.response_models import (
    ResponseAction,
    ResponseActionType,
    ResponsePlan,
    ApprovalDecision,
    ActionStatus,
    RiskLevel,
    APPROVAL_ROLE_MAP,
)
from src.services.enterprise_soc.agent.response.approval_manager import (
    ApprovalManager,
)
from src.services.enterprise_soc.rbac import (
    Role,
    Permission,
    has_permission,
    get_role_permissions,
)


class TestRBACSecurity:
    """Tests for RBAC permission enforcement."""

    def test_analyst_has_case_approve_permission(self):
        """ANALYST must have CASE_APPROVE_ACTION for MEDIUM risk approval."""
        assert has_permission("ANALYST", Permission.CASE_APPROVE_ACTION)

    def test_senior_analyst_has_case_approve_permission(self):
        """SENIOR_ANALYST must have CASE_APPROVE_ACTION."""
        assert has_permission("SENIOR_ANALYST", Permission.CASE_APPROVE_ACTION)

    def test_soc_manager_has_case_approve_permission(self):
        """SOC_MANAGER must have CASE_APPROVE_ACTION."""
        assert has_permission("SOC_MANAGER", Permission.CASE_APPROVE_ACTION)

    def test_auditor_lacks_case_approve_permission(self):
        """AUDITOR must NOT have CASE_APPROVE_ACTION."""
        assert not has_permission("AUDITOR", Permission.CASE_APPROVE_ACTION)

    def test_approval_role_map_medium_analyst(self):
        """APPROVAL_ROLE_MAP: MEDIUM -> ANALYST."""
        assert APPROVAL_ROLE_MAP[RiskLevel.MEDIUM] == "ANALYST"

    def test_approval_role_map_high_senior_analyst(self):
        """APPROVAL_ROLE_MAP: HIGH -> SENIOR_ANALYST."""
        assert APPROVAL_ROLE_MAP[RiskLevel.HIGH] == "SENIOR_ANALYST"

    def test_approval_role_map_critical_manager(self):
        """APPROVAL_ROLE_MAP: CRITICAL -> SOC_MANAGER."""
        assert APPROVAL_ROLE_MAP[RiskLevel.CRITICAL] == "SOC_MANAGER"

    def test_approval_role_map_low_auto(self):
        """APPROVAL_ROLE_MAP: LOW -> AUTO."""
        assert APPROVAL_ROLE_MAP[RiskLevel.LOW] == "AUTO"

    def test_unknown_role_has_no_permissions(self):
        """Unknown role should not have CASE_APPROVE_ACTION."""
        assert not has_permission("UNKNOWN_ROLE", Permission.CASE_APPROVE_ACTION)

    def test_approval_fail_closed_unknown_role(self):
        """ApprovalManager should reject unknown roles (fail closed)."""
        manager = ApprovalManager()
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            risk_level=RiskLevel.CRITICAL,
            requires_approval=True,
        )
        record = manager.approve_action(action, "UNKNOWN_ROLE", "I approve")
        assert record.decision == ApprovalDecision.REJECTED

    def test_approval_fail_closed_auditor(self):
        """AUDITOR should be rejected for any action requiring approval."""
        manager = ApprovalManager()
        action = ResponseAction(
            action_type=ResponseActionType.NOTIFY_MANAGER,
            target="manager@example.com",
            risk_level=RiskLevel.MEDIUM,
            requires_approval=True,
        )
        record = manager.approve_action(action, "AUDITOR", "I approve")
        assert record.decision == ApprovalDecision.REJECTED

    def test_admin_can_approve_any_level(self):
        """ADMIN should approve any risk level."""
        manager = ApprovalManager()
        for risk_level in RiskLevel:
            action = ResponseAction(
                action_type=ResponseActionType.BLOCK_DOMAIN,
                target="test.com",
                risk_level=risk_level,
                requires_approval=True,
            )
            record = manager.approve_action(action, "ADMIN", "Admin override")
            assert record.decision == ApprovalDecision.APPROVED, (
                f"ADMIN should approve {risk_level.value}"
            )
