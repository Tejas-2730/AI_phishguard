"""
PhishGuard AI – SOC Permissions & Role Definitions
=====================================================
Phase 11: Enterprise-grade RBAC with 6 roles and granular permissions.

Each role has a defined set of permissions. The `require_permission`
decorator allows per-endpoint authorization in FastAPI routes.
"""

from __future__ import annotations

from enum import Enum
from functools import wraps
from typing import Any, Callable, Dict, List, Optional, Set

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from src.database.models import User


class Role(str, Enum):
    """SOC enterprise roles in ascending privilege order."""
    AUDITOR = "AUDITOR"
    ANALYST = "ANALYST"
    THREAT_HUNTER = "THREAT_HUNTER"
    SENIOR_ANALYST = "SENIOR_ANALYST"
    SOC_MANAGER = "SOC_MANAGER"
    ADMIN = "ADMIN"


class Permission(str, Enum):
    """Granular permission identifiers for SOC operations."""

    # IOC permissions
    IOC_READ = "ioc:read"
    IOC_CREATE = "ioc:create"
    IOC_UPDATE = "ioc:update"
    IOC_DELETE = "ioc:delete"
    IOC_CORRELATE = "ioc:correlate"
    IOC_EXPORT = "ioc:export"

    # Alert permissions
    ALERT_READ = "alert:read"
    ALERT_ACKNOWLEDGE = "alert:acknowledge"
    ALERT_RESOLVE = "alert:resolve"
    ALERT_DISMISS = "alert:dismiss"
    ALERT_SUPPRESS = "alert:suppress"

    # Case permissions
    CASE_READ = "case:read"
    CASE_CREATE = "case:create"
    CASE_UPDATE = "case:update"
    CASE_DELETE = "case:delete"
    CASE_ASSIGN = "case:assign"
    CASE_ESCALATE = "case:escalate"
    CASE_CLOSE = "case:close"
    CASE_ARCHIVE = "case:archive"
    CASE_ADD_NOTE = "case:add_note"
    CASE_ADD_EVIDENCE = "case:add_evidence"
    CASE_APPROVE_ACTION = "case:approve_action"

    # Threat Hunting permissions
    HUNT_EXECUTE = "hunt:execute"
    HUNT_SAVE = "hunt:save"
    HUNT_DELETE = "hunt:delete"
    HUNT_EXPORT = "hunt:export"

    # Playbook permissions
    PLAYBOOK_READ = "playbook:read"
    PLAYBOOK_CREATE = "playbook:create"
    PLAYBOOK_UPDATE = "playbook:update"
    PLAYBOOK_DELETE = "playbook:delete"
    PLAYBOOK_EXECUTE = "playbook:execute"

    # Dashboard & Report permissions
    DASHBOARD_READ = "dashboard:read"
    REPORT_GENERATE = "report:generate"
    REPORT_EXPORT = "report:export"

    # Graph & Timeline permissions
    GRAPH_EXPLORE = "graph:explore"
    TIMELINE_READ = "timeline:read"

    # AI Assistant permissions
    ASSISTANT_ASK = "assistant:ask"

    # Admin permissions
    USER_MANAGE = "user:manage"
    SYSTEM_CONFIG = "system:config"
    AUDIT_READ = "audit:read"
    AUDIT_EXPORT = "audit:export"
    MAINTENANCE_RUN = "maintenance:run"

    # Threat Intelligence permissions
    TI_READ = "threat_intel:read"
    TI_CONFIGURE = "threat_intel:configure"
    TI_CONNECT = "threat_intel:connect"


# ── Role → Permission Mapping ──────────────────────────────────────────────

ROLE_PERMISSIONS: Dict[Role, Set[Permission]] = {
    Role.AUDITOR: {
        Permission.IOC_READ,
        Permission.ALERT_READ,
        Permission.CASE_READ,
        Permission.DASHBOARD_READ,
        Permission.GRAPH_EXPLORE,
        Permission.TIMELINE_READ,
        Permission.TI_READ,
        Permission.AUDIT_READ,
        Permission.REPORT_EXPORT,
        Permission.PLAYBOOK_READ,
    },
    Role.ANALYST: {
        Permission.IOC_READ, Permission.IOC_CREATE,
        Permission.ALERT_READ, Permission.ALERT_ACKNOWLEDGE,
        Permission.CASE_READ, Permission.CASE_ADD_NOTE, Permission.CASE_ADD_EVIDENCE,
        Permission.CASE_APPROVE_ACTION,  # ANALYST can approve MEDIUM risk actions
        Permission.HUNT_EXECUTE,
        Permission.PLAYBOOK_READ,
        Permission.DASHBOARD_READ, Permission.REPORT_GENERATE, Permission.REPORT_EXPORT,
        Permission.GRAPH_EXPLORE, Permission.TIMELINE_READ,
        Permission.ASSISTANT_ASK,
        Permission.TI_READ,
    },
    Role.THREAT_HUNTER: {
        Permission.IOC_READ, Permission.IOC_CREATE, Permission.IOC_UPDATE,
        Permission.IOC_CORRELATE, Permission.IOC_EXPORT,
        Permission.ALERT_READ, Permission.ALERT_ACKNOWLEDGE,
        Permission.CASE_READ, Permission.CASE_ADD_NOTE, Permission.CASE_ADD_EVIDENCE,
        Permission.CASE_APPROVE_ACTION,  # THREAT_HUNTER can approve MEDIUM risk actions
        Permission.HUNT_EXECUTE, Permission.HUNT_SAVE, Permission.HUNT_EXPORT,
        Permission.PLAYBOOK_READ, Permission.PLAYBOOK_EXECUTE,
        Permission.DASHBOARD_READ, Permission.REPORT_GENERATE, Permission.REPORT_EXPORT,
        Permission.GRAPH_EXPLORE, Permission.TIMELINE_READ,
        Permission.ASSISTANT_ASK,
        Permission.TI_READ, Permission.TI_CONFIGURE,
    },
    Role.SENIOR_ANALYST: {
        Permission.IOC_READ, Permission.IOC_CREATE, Permission.IOC_UPDATE,
        Permission.IOC_DELETE, Permission.IOC_CORRELATE, Permission.IOC_EXPORT,
        Permission.ALERT_READ, Permission.ALERT_ACKNOWLEDGE, Permission.ALERT_RESOLVE,
        Permission.ALERT_DISMISS,
        Permission.CASE_READ, Permission.CASE_CREATE, Permission.CASE_UPDATE,
        Permission.CASE_CLOSE, Permission.CASE_ADD_NOTE, Permission.CASE_ADD_EVIDENCE,
        Permission.CASE_APPROVE_ACTION,
        Permission.HUNT_EXECUTE, Permission.HUNT_SAVE, Permission.HUNT_DELETE,
        Permission.HUNT_EXPORT,
        Permission.PLAYBOOK_READ, Permission.PLAYBOOK_EXECUTE,
        Permission.DASHBOARD_READ, Permission.REPORT_GENERATE, Permission.REPORT_EXPORT,
        Permission.GRAPH_EXPLORE, Permission.TIMELINE_READ,
        Permission.ASSISTANT_ASK,
        Permission.TI_READ, Permission.TI_CONFIGURE,
    },
    Role.SOC_MANAGER: {
        Permission.IOC_READ, Permission.IOC_CREATE, Permission.IOC_UPDATE,
        Permission.IOC_DELETE, Permission.IOC_CORRELATE, Permission.IOC_EXPORT,
        Permission.ALERT_READ, Permission.ALERT_ACKNOWLEDGE, Permission.ALERT_RESOLVE,
        Permission.ALERT_DISMISS, Permission.ALERT_SUPPRESS,
        Permission.CASE_READ, Permission.CASE_CREATE, Permission.CASE_UPDATE,
        Permission.CASE_DELETE, Permission.CASE_ASSIGN, Permission.CASE_ESCALATE,
        Permission.CASE_CLOSE, Permission.CASE_ARCHIVE,
        Permission.CASE_ADD_NOTE, Permission.CASE_ADD_EVIDENCE,
        Permission.CASE_APPROVE_ACTION,
        Permission.HUNT_EXECUTE, Permission.HUNT_SAVE, Permission.HUNT_DELETE,
        Permission.HUNT_EXPORT,
        Permission.PLAYBOOK_READ, Permission.PLAYBOOK_CREATE, Permission.PLAYBOOK_UPDATE,
        Permission.PLAYBOOK_DELETE, Permission.PLAYBOOK_EXECUTE,
        Permission.DASHBOARD_READ, Permission.REPORT_GENERATE, Permission.REPORT_EXPORT,
        Permission.GRAPH_EXPLORE, Permission.TIMELINE_READ,
        Permission.ASSISTANT_ASK,
        Permission.TI_READ, Permission.TI_CONFIGURE, Permission.TI_CONNECT,
        Permission.AUDIT_READ,
    },
    Role.ADMIN: {
        Permission.IOC_READ, Permission.IOC_CREATE, Permission.IOC_UPDATE,
        Permission.IOC_DELETE, Permission.IOC_CORRELATE, Permission.IOC_EXPORT,
        Permission.ALERT_READ, Permission.ALERT_ACKNOWLEDGE, Permission.ALERT_RESOLVE,
        Permission.ALERT_DISMISS, Permission.ALERT_SUPPRESS,
        Permission.CASE_READ, Permission.CASE_CREATE, Permission.CASE_UPDATE,
        Permission.CASE_DELETE, Permission.CASE_ASSIGN, Permission.CASE_ESCALATE,
        Permission.CASE_CLOSE, Permission.CASE_ARCHIVE,
        Permission.CASE_ADD_NOTE, Permission.CASE_ADD_EVIDENCE,
        Permission.CASE_APPROVE_ACTION,
        Permission.HUNT_EXECUTE, Permission.HUNT_SAVE, Permission.HUNT_DELETE,
        Permission.HUNT_EXPORT,
        Permission.PLAYBOOK_READ, Permission.PLAYBOOK_CREATE, Permission.PLAYBOOK_UPDATE,
        Permission.PLAYBOOK_DELETE, Permission.PLAYBOOK_EXECUTE,
        Permission.DASHBOARD_READ, Permission.REPORT_GENERATE, Permission.REPORT_EXPORT,
        Permission.GRAPH_EXPLORE, Permission.TIMELINE_READ,
        Permission.ASSISTANT_ASK,
        Permission.TI_READ, Permission.TI_CONFIGURE, Permission.TI_CONNECT,
        Permission.USER_MANAGE, Permission.SYSTEM_CONFIG,
        Permission.AUDIT_READ, Permission.AUDIT_EXPORT,
        Permission.MAINTENANCE_RUN,
    },
}


# ── Helper Functions ────────────────────────────────────────────────────────

def has_permission(user_role: str, permission: Permission) -> bool:
    """Check if a role has a specific permission."""
    try:
        role = Role(user_role.upper())
    except ValueError:
        return user_role == "ADMIN"  # Fallback: ADMIN has all permissions
    perms = ROLE_PERMISSIONS.get(role, set())
    return permission in perms


def get_role_permissions(role_name: str) -> List[str]:
    """Get all permission strings for a given role."""
    try:
        role = Role(role_name.upper())
    except ValueError:
        return [p.value for p in ROLE_PERMISSIONS.get(Role.ADMIN, set())] if role_name == "ADMIN" else []
    return [p.value for p in ROLE_PERMISSIONS.get(role, set())]


# ── FastAPI Authorization Decorators ────────────────────────────────────────

security_scheme = HTTPBearer(auto_error=False)


async def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security_scheme),
) -> Optional[User]:
    """Extract the current user from the JWT token (simplified)."""
    if credentials is None:
        return None
    # In production, decode JWT and fetch user from DB
    # For now, return a placeholder since auth is handled by middleware
    return None


def require_permission(permission: Permission):
    """
    Decorator factory for FastAPI endpoints requiring specific permissions.

    Usage:
        @router.get("/iocs")
        @require_permission(Permission.IOC_READ)
        def list_iocs(...):
            ...
    """
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            # Extract user from request state (set by auth middleware)
            request = kwargs.get("request")
            user_role = "ANALYST"  # Default fallback

            if request and hasattr(request, "state") and hasattr(request.state, "user_role"):
                user_role = request.state.user_role

            if not has_permission(user_role, permission):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Permission denied: {permission.value} required",
                )
            return await func(*args, **kwargs)
        return wrapper
    return decorator
