"""
PhishGuard AI – Connector Registry
====================================
Phase 12.5: Dynamic connector registration and lifecycle management.

Features:
  - Register/unregister connectors dynamically
  - Enable/disable connectors at runtime
  - Health check all registered connectors
  - Permission checking per action
  - Credential validation
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Dict, List, Optional, Type

from src.services.enterprise_soc.security_connectors.base_connector import (
    BaseSecurityConnector,
)
from src.services.enterprise_soc.security_connectors.connector_models import (
    ConnectorAction,
    ConnectorExecutionResponse,
    ConnectorResult,
    ConnectorStatus,
    ConnectorType,
    HealthCheckResult,
    ACTION_REQUIRED_PERMISSIONS_MAP,
    ACTION_CONNECTOR_TYPE_MAP,
    ACTION_RISK_MAP,
    ACTION_ROLE_MAP,
    ActionRiskLevel,
)
from src.services.enterprise_soc.security_connectors.credential_manager import (
    credential_manager,
)
from src.services.enterprise_soc.rbac.roles import (
    ROLE_HIERARCHY,
    get_role_level,
)

logger = logging.getLogger(__name__)


def _check_action_permission(action: ConnectorAction, user_role: str = "AUDITOR") -> bool:
    """
    Phase 12.6 Complete RBAC: Check if a user role has permission for an action.

    Uses ACTION_ROLE_MAP with centralized ROLE_HIERARCHY from rbac/roles.py:
      - SYSTEM (level 6) can perform any action
      - ADMIN (level 5) inherits all permissions below
      - SOC_MANAGER (level 4) inherits SENIOR_ANALYST permissions
      - etc.

    Args:
        action: The connector action to check
        user_role: The SOC role requesting the action

    Returns:
        True if permitted, False if denied
    """
    allowed_roles = ACTION_ROLE_MAP.get(action, [])
    if not allowed_roles:
        logger.warning("Action %s not in ACTION_ROLE_MAP, denying", action.value)
        return False

    user_level = get_role_level(user_role)
    if user_level < 0:
        return False

    # SYSTEM (level 6) bypasses all permission checks
    if user_role.upper() == "SYSTEM":
        return True

    # Check hierarchy: user's level >= required level for any allowed role
    for allowed_role in allowed_roles:
        required_level = get_role_level(allowed_role)
        if required_level >= 0 and user_level >= required_level:
            return True

    logger.warning(
        "RBAC denied: %s (L%s) cannot execute %s (needs: %s)",
        user_role, user_level, action.value, allowed_roles,
    )
    return False


class ConnectorRegistry:
    """
    Dynamic connector registry for security tool connectors.

    Manages the full lifecycle of all registered connectors including
    registration, health monitoring, and action permission checks.
    """

    def __init__(self) -> None:
        self._connectors: Dict[str, BaseSecurityConnector] = {}
        self._connector_classes: Dict[str, Type[BaseSecurityConnector]] = {}
        self._initialized: bool = False

    # ══════════════════════════════════════════════════════════════
    #  REGISTRATION
    # ══════════════════════════════════════════════════════════════

    def register(
        self,
        name: str,
        connector_class: Type[BaseSecurityConnector],
        credentials: Optional[Dict[str, str]] = None,
        config_overrides: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """
        Register a connector class with the registry.

        Args:
            name: Unique connector name (e.g., "cloudflare", "crowdstrike")
            connector_class: Connector class implementing BaseSecurityConnector
            credentials: Optional credentials to pass to the connector
            config_overrides: Optional config overrides

        Returns:
            True if registered successfully
        """
        if name in self._connectors:
            logger.warning("Connector %s already registered, replacing", name)

        self._connector_classes[name] = connector_class

        # Create instance with credentials
        connector = connector_class(
            credentials=credentials or {},
        )

        # Apply config overrides
        if config_overrides:
            for key, value in config_overrides.items():
                if hasattr(connector.config, key):
                    setattr(connector.config, key, value)

        self._connectors[name] = connector
        logger.info(
            "Registered connector: %s (type=%s, provider=%s, actions=%d)",
            name,
            connector.connector_type.value,
            connector.provider,
            len(connector.supported_actions),
        )
        return True

    def unregister(self, name: str) -> bool:
        """Unregister a connector."""
        if name in self._connectors:
            del self._connectors[name]
            self._connector_classes.pop(name, None)
            logger.info("Unregistered connector: %s", name)
            return True
        return False

    def is_registered(self, name: str) -> bool:
        """Check if a connector is registered."""
        return name in self._connectors

    # ══════════════════════════════════════════════════════════════
    #  INITIALIZATION
    # ══════════════════════════════════════════════════════════════

    async def initialize_all(self) -> Dict[str, bool]:
        """
        Initialize and authenticate all registered connectors.

        Attempts to authenticate each connector. Connectors that fail
        authentication will be marked as UNAUTHORIZED but remain registered.

        Returns:
            Dict mapping connector name → authentication success
        """
        results: Dict[str, bool] = {}
        self._initialized = True

        # Initialize credential manager
        credential_manager.initialize()

        for name, connector in self._connectors.items():
            try:
                # Load credentials from credential manager
                if credential_manager.has_credentials(name):
                    creds = credential_manager.get_all_credentials(name)
                    connector._credentials = creds

                # Attempt authentication
                auth_ok = await connector.authenticate()
                results[name] = auth_ok

                if auth_ok:
                    connector._authenticated = True
                    connector._status = ConnectorStatus.ACTIVE
                    logger.info("Connector %s initialized and authenticated", name)
                else:
                    connector._status = ConnectorStatus.UNAUTHORIZED
                    logger.warning("Connector %s authentication failed", name)

            except Exception as e:
                results[name] = False
                connector._status = ConnectorStatus.ERROR
                logger.error("Connector %s initialization failed: %s", name, e)

        return results

    # ══════════════════════════════════════════════════════════════
    #  HEALTH CHECKS
    # ══════════════════════════════════════════════════════════════

    async def health_check(self, name: str) -> HealthCheckResult:
        """Run a health check on a single connector."""
        connector = self._connectors.get(name)
        if not connector:
            return HealthCheckResult(
                healthy=False, connector_name=name,
                error="Connector not registered",
                status=ConnectorStatus.INACTIVE,
            )
        try:
            return await connector.health_check()
        except Exception as e:
            return HealthCheckResult(
                healthy=False, connector_name=name,
                error=str(e), status=ConnectorStatus.ERROR,
            )

    async def health_check_all(self) -> Dict[str, HealthCheckResult]:
        """Run health checks on all registered connectors in parallel."""
        tasks = {
            name: self.health_check(name)
            for name in self._connectors
        }
        results = await asyncio.gather(*tasks.values(), return_exceptions=True)
        return {
            name: (
                result if isinstance(result, HealthCheckResult)
                else HealthCheckResult(
                    healthy=False, connector_name=name,
                    error=str(result), status=ConnectorStatus.ERROR,
                )
            )
            for name, result in zip(tasks.keys(), results)
        }

    # ══════════════════════════════════════════════════════════════
    #  ACTION EXECUTION
    # ══════════════════════════════════════════════════════════════

    async def execute_action(
        self,
        connector_name: str,
        action: ConnectorAction,
        target: str,
        parameters: Optional[Dict[str, Any]] = None,
        check_permission: bool = True,
        user_role: str = "AUDITOR",
    ) -> ConnectorExecutionResponse:
        """
        Execute an action through a specific connector.

        Args:
            connector_name: Name of the registered connector
            action: The action to execute
            target: The target (domain, IP, email, etc.)
            parameters: Additional parameters
            check_permission: Whether to check RBAC permissions (default: True)
            user_role: The SOC role requesting the action (default: AUDITOR — most restrictive)

        Returns:
            ConnectorExecutionResponse with standardized status

        Phase 12.6 Security:
          - Complete RBAC check via ACTION_ROLE_MAP (User Role + Action)
          - Risk level assessment via ACTION_RISK_MAP
          - Verifies connector availability
          - Emits audit events via base connector
        """
        connector = self._connectors.get(connector_name)
        if not connector:
            return ConnectorExecutionResponse(
                success=False,
                action=action.value,
                target=target,
                error_type="CONNECTOR_ERROR",
                message=f"Connector '{connector_name}' not registered",
            )

        if not connector.is_available():
            return ConnectorExecutionResponse(
                success=False,
                action=action.value,
                target=target,
                error_type="CONNECTOR_ERROR",
                message=(
                    f"Connector '{connector_name}' is not available "
                    f"(status: {connector._status.value})"
                ),
            )

        # Phase 12.6 Complete RBAC: User Role + Permission + Risk Level
        if check_permission:
            if not _check_action_permission(action, user_role):
                allowed_roles = ACTION_ROLE_MAP.get(action, [])
                risk_level = self.get_action_risk(action).value
                return ConnectorExecutionResponse(
                    success=False,
                    action=action.value,
                    target=target,
                    error_type="RBAC_DENIED",
                    message=(
                        f"Role '{user_role}' cannot execute '{action.value}' "
                        f"(risk: {risk_level}, requires one of: {allowed_roles})"
                    ),
                )

        result = await connector.safe_execute(action, target, parameters)
        return ConnectorExecutionResponse(
            success=result.success,
            action=result.action,
            target=result.target,
            error_type="" if result.success else "CONNECTOR_ERROR",
            message=result.error or result.message,
            connector_name=connector_name,
            duration_ms=result.duration_ms,
            retry_count=result.retry_count,
            data=result.data,
        )

    async def find_and_execute(
        self,
        action: ConnectorAction,
        target: str,
        parameters: Optional[Dict[str, Any]] = None,
        check_permission: bool = True,
        user_role: str = "AUDITOR",
    ) -> Dict[str, ConnectorExecutionResponse]:
        """
        Find all connectors that support an action and execute it.

        Useful for redundant execution (e.g., block domain across
        multiple firewalls).

        Args:
            action: The action to perform
            target: The target of the action
            parameters: Additional parameters
            check_permission: Whether to check RBAC permissions (default: True)
            user_role: The SOC role requesting the action

        Returns:
            Dict mapping connector name → ConnectorExecutionResponse

        NOTE: This method returns a standardized ConnectorExecutionResponse
        for every execution path. No more dict keys like "_permission_denied"
        or "_no_connector". Callers should check result.success.
        """
        results: Dict[str, ConnectorExecutionResponse] = {}

        # Phase 12.6 Complete RBAC check
        if check_permission:
            if not _check_action_permission(action, user_role):
                allowed_roles = ACTION_ROLE_MAP.get(action, [])
                risk_level = self.get_action_risk(action).value
                results["_rbac_denied"] = ConnectorExecutionResponse(
                    success=False,
                    action=action.value,
                    target=target,
                    error_type="RBAC_DENIED",
                    message=(
                        f"Role '{user_role}' cannot execute '{action.value}' "
                        f"(risk: {risk_level}, requires one of: {allowed_roles})"
                    ),
                )
                return results

        for name, connector in self._connectors.items():
            if action in connector.supported_actions and connector.is_available():
                result = await connector.safe_execute(action, target, parameters)
                results[name] = ConnectorExecutionResponse(
                    success=result.success,
                    action=result.action,
                    target=result.target,
                    error_type="" if result.success else "CONNECTOR_ERROR",
                    message=result.error or result.message,
                    connector_name=name,
                    duration_ms=result.duration_ms,
                    retry_count=result.retry_count,
                    data=result.data,
                )

        if not results:
            results["_no_connector"] = ConnectorExecutionResponse(
                success=False,
                action=action.value,
                target=target,
                error_type="CONNECTOR_ERROR",
                message=f"No available connector supports action '{action.value}'",
            )

        return results

    # ══════════════════════════════════════════════════════════════
    #  PERMISSION CHECKING
    # ══════════════════════════════════════════════════════════════

    def get_required_permission(self, action: ConnectorAction) -> str:
        """Get the RBAC permission required to execute an action."""
        return ACTION_REQUIRED_PERMISSIONS_MAP.get(action, "connector:execute")

    def get_action_risk(self, action: ConnectorAction) -> ActionRiskLevel:
        """Get risk level for an action."""
        return ACTION_RISK_MAP.get(action, ActionRiskLevel.MEDIUM)

    def can_connector_execute_action(
        self, connector_name: str, action: ConnectorAction,
    ) -> bool:
        """Check if a connector supports a specific action."""
        connector = self._connectors.get(connector_name)
        if not connector:
            return False
        return action in connector.supported_actions

    def get_connectors_for_action(
        self, action: ConnectorAction,
    ) -> List[str]:
        """Get all connectors that support a given action."""
        return [
            name
            for name, connector in self._connectors.items()
            if action in connector.supported_actions
        ]

    # ══════════════════════════════════════════════════════════════
    #  ENABLE/DISABLE
    # ══════════════════════════════════════════════════════════════

    def enable_connector(self, name: str) -> bool:
        """Enable a connector."""
        connector = self._connectors.get(name)
        if not connector:
            return False
        connector.config.enabled = True
        logger.info("Connector %s enabled", name)
        return True

    def disable_connector(self, name: str) -> bool:
        """Disable a connector."""
        connector = self._connectors.get(name)
        if not connector:
            return False
        connector.config.enabled = False
        logger.info("Connector %s disabled", name)
        return True

    # ══════════════════════════════════════════════════════════════
    #  STATUS & REPORTING
    # ══════════════════════════════════════════════════════════════

    def get_connector_status(self, name: str) -> Optional[Dict[str, Any]]:
        """Get detailed status for a specific connector."""
        connector = self._connectors.get(name)
        if not connector:
            return None
        return connector.get_status()

    def get_all_status(self) -> Dict[str, Dict[str, Any]]:
        """Get status of all registered connectors."""
        return {
            name: connector.get_status()
            for name, connector in self._connectors.items()
        }

    def get_summary(self) -> Dict[str, Any]:
        """Get a summary of all registered connectors."""
        total = len(self._connectors)
        active = sum(
            1 for c in self._connectors.values()
            if c._status == ConnectorStatus.ACTIVE
        )
        by_type: Dict[str, int] = {}
        for c in self._connectors.values():
            t = c.connector_type.value
            by_type[t] = by_type.get(t, 0) + 1

        return {
            "total_connectors": total,
            "active": active,
            "inactive": total - active,
            "by_type": by_type,
            "initialized": self._initialized,
        }

    def list_connectors(self) -> List[Dict[str, Any]]:
        """List all registered connectors with basic info."""
        return [
            {
                "name": name,
                "type": connector.connector_type.value,
                "provider": connector.provider,
                "status": connector._status.value,
                "authenticated": connector._authenticated,
                "enabled": connector.config.enabled,
                "actions": [a.value for a in connector.supported_actions],
            }
            for name, connector in self._connectors.items()
        ]


# Module-level singleton
connector_registry = ConnectorRegistry()
