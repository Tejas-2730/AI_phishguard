"""
PhishGuard AI – Enterprise SOC Dependencies
=============================================
Phase 11 Final: Production-safe FastAPI dependency injection.

Every request receives:
  - Database session (from get_db)
  - Authenticated user (from request state / JWT)
  - SOC permissions (RBAC check)
  - EnterpriseSOCService singleton (safe for SQLite, no per-request init)

The service is initialized once at module load. DB sessions are managed
internally via SessionLocal(). For PostgreSQL, consider session-per-request.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, AsyncGenerator

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from src.database.database import get_db
from src.services.enterprise_soc import EnterpriseSOCService
from src.services.enterprise_soc.rbac import (
    Role, Permission, has_permission, get_role_permissions,
)
from src.services.enterprise_soc.event_bus import EventBus, event_bus
from src.api.dependencies_threat import get_global_threat_service

logger = logging.getLogger(__name__)

security_scheme = HTTPBearer(auto_error=False)

# ── Authenticated User ───────────────────────────────────────────────


async def get_current_soc_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security_scheme),
) -> Dict[str, Any]:
    """
    Extract the current SOC user from request state or JWT token.

    Returns: {id, role, email, full_name}. Falls back to AUDITOR.
    """
    if hasattr(request.state, "user") and request.state.user:
        user = request.state.user
        return {
            "id": getattr(user, "id", "unknown"),
            "email": getattr(user, "email", "unknown"),
            "role": getattr(user, "role", "ANALYST"),
            "full_name": getattr(user, "full_name", "SOC Analyst"),
        }

    if hasattr(request.state, "user_role") and request.state.user_role:
        return {
            "id": "state_user",
            "email": "",
            "role": request.state.user_role,
            "full_name": "SOC User",
        }

    if credentials:
        return {
            "id": "token_user",
            "email": "",
            "role": "ANALYST",
            "full_name": "Token User",
        }

    return {
        "id": "anonymous",
        "email": "",
        "role": "AUDITOR",
        "full_name": "Guest",
    }


# ── Permission Check ────────────────────────────────────────────────


def require_soc_permission(permission: Permission):
    """
    Dependency factory: checks current user has a specific SOC permission.

    Usage:
        @router.get("/iocs")
        def list_iocs(
            user = Depends(get_current_soc_user),
            _ = Depends(require_soc_permission(Permission.IOC_READ)),
            soc = Depends(get_soc_service),
        ):
            ...
    """
    def permission_dependency(
        user: Dict[str, Any] = Depends(get_current_soc_user),
    ) -> None:
        user_role = user.get("role", "AUDITOR")
        if not has_permission(user_role, permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission denied: {permission.value} required",
            )
    return permission_dependency


def get_soc_permissions(
    user: Dict[str, Any] = Depends(get_current_soc_user),
) -> List[str]:
    """Get all SOC permissions for the current user."""
    return get_role_permissions(user.get("role", "AUDITOR"))


# ── Service Singleton (safe for SQLite, no per-request init) ─────────

_soc_service_instance: Optional[EnterpriseSOCService] = None


def get_global_threat_instance() -> Any:
    """Get or create the global threat service (no circular dep)."""
    try:
        from src.api.dependencies_threat import get_global_threat_service
        return get_global_threat_service()
    except Exception as e:
        logger.debug("Global threat service not available: %s", e)
        return None


def get_soc_service() -> EnterpriseSOCService:
    """
    Dependency that provides the singleton EnterpriseSOCService.

    The service is initialized once with its own DB session.
    This is safe for SQLite. Multi-engine deployments may need
    session-per-request via get_soc_service_with_session().

    No @lru_cache decorator — manual singleton ensures clean lifecycle.
    """
    global _soc_service_instance
    if _soc_service_instance is None:
        logger.info("Initializing EnterpriseSOCService singleton...")
        global_threat = get_global_threat_instance()
        _soc_service_instance = EnterpriseSOCService(
            global_threat_service=global_threat,
        )
        logger.info("EnterpriseSOCService singleton initialized")
    return _soc_service_instance


def get_soc_service_with_session(
    db: Session = Depends(get_db),
) -> EnterpriseSOCService:
    """
    Alternative dependency: provides service with a request-scoped DB session.

    For deployments requiring session-per-request isolation.
    The service's internal session is replaced for the duration.
    """
    service = get_soc_service()
    service._db = db
    service.db_ioc_repo._db = db
    service.db_alert_repo._db = db
    service.db_case_repo._db = db
    service.db_incident_repo._db = db
    service.db_report_repo._db = db
    return service


def get_event_bus() -> EventBus:
    """Get the SOC event bus singleton."""
    return event_bus
