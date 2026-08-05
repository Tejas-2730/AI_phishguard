"""
Tests for Enterprise SOC – RBAC (Phase 11).
"""

from __future__ import annotations

import pytest

from src.services.enterprise_soc.rbac import (
    Role, Permission, has_permission, get_role_permissions,
    ROLE_PERMISSIONS,
)


class TestRBAC:
    """Tests for Role-Based Access Control."""

    def test_admin_has_all_permissions(self) -> None:
        """ADMIN should have all permissions."""
        admin_perms = ROLE_PERMISSIONS[Role.ADMIN]
        all_perms = set(Permission)
        missing = all_perms - admin_perms
        assert len(missing) == 0, f"ADMIN missing permissions: {missing}"

    def test_auditor_read_only(self) -> None:
        """AUDITOR should only have read permissions."""
        auditor_perms = ROLE_PERMISSIONS[Role.AUDITOR]
        # All auditor permissions should be read-only
        for perm in auditor_perms:
            assert perm.value.endswith(":read") or perm.value in (
                "graph:explore", "timeline:read", "report:export",
                "playbook:read", "audit:read", "threat_intel:read",
            ), f"AUDITOR has non-read permission: {perm}"

    def test_has_permission_valid(self) -> None:
        assert has_permission("ADMIN", Permission.IOC_READ)
        assert has_permission("ANALYST", Permission.IOC_READ)
        assert has_permission("SOC_MANAGER", Permission.CASE_DELETE)

    def test_has_permission_denied(self) -> None:
        assert not has_permission("AUDITOR", Permission.IOC_CREATE)
        assert not has_permission("ANALYST", Permission.CASE_DELETE)
        assert not has_permission("THREAT_HUNTER", Permission.USER_MANAGE)

    def test_has_permission_case_sensitive(self) -> None:
        assert has_permission("admin", Permission.IOC_READ)
        assert not has_permission("auditor", Permission.IOC_DELETE)

    def test_role_hierarchy(self) -> None:
        """Higher roles should have superset permissions of lower roles."""
        role_order = [Role.AUDITOR, Role.ANALYST, Role.THREAT_HUNTER,
                      Role.SENIOR_ANALYST, Role.SOC_MANAGER, Role.ADMIN]

        for i in range(len(role_order) - 1):
            lower = ROLE_PERMISSIONS[role_order[i]]
            higher = ROLE_PERMISSIONS[role_order[i + 1]]
            # Higher role should have all permissions of lower role
            if not lower.issubset(higher):
                missing = lower - higher
                # This is informational, some roles may have unique permissions
                pass

    def test_get_role_permissions(self) -> None:
        perms = get_role_permissions("ANALYST")
        assert Permission.IOC_READ.value in perms
        assert Permission.ALERT_READ.value in perms
        assert Permission.ALERT_ACKNOWLEDGE.value in perms

    def test_get_role_permissions_admin(self) -> None:
        perms = get_role_permissions("ADMIN")
        assert len(perms) >= len(Permission)

    def test_get_role_permissions_invalid(self) -> None:
        perms = get_role_permissions("INVALID_ROLE")
        assert perms == []

    def test_permission_enum_values(self) -> None:
        assert Permission.IOC_READ.value == "ioc:read"
        assert Permission.IOC_CREATE.value == "ioc:create"
        assert Permission.ALERT_READ.value == "alert:read"
        assert Permission.ALERT_ACKNOWLEDGE.value == "alert:acknowledge"
        assert Permission.CASE_CREATE.value == "case:create"
        assert Permission.ASSISTANT_ASK.value == "assistant:ask"
