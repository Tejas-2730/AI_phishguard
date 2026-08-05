"""
PhishGuard AI – SOC Role-Based Access Control
===============================================
Phase 11: Enterprise-grade RBAC with 6 roles, permission checks,
and FastAPI authorization decorators.

Roles:
  - ADMIN: Full system access
  - SOC_MANAGER: Team oversight, case assignment, playbooks
  - SENIOR_ANALYST: Create/edit cases, manage alerts, approve actions
  - ANALYST: View cases, acknowledge alerts, add notes/evidence, run hunts
  - THREAT_HUNTER: Run complex hunts, export reports, view all data
  - AUDITOR: Read-only access, audit trail visibility
"""

from src.services.enterprise_soc.rbac.permissions import (
    Role,
    Permission,
    ROLE_PERMISSIONS,
    has_permission,
    get_role_permissions,
    require_permission,
)

__all__ = [
    "Role",
    "Permission",
    "ROLE_PERMISSIONS",
    "has_permission",
    "get_role_permissions",
    "require_permission",
]
