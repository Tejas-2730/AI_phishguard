"""
PhishGuard AI – Base Security Connector
=========================================
Phase 12.5: Abstract base class for all security tool connectors.

Every connector implements:
  - authenticate()
  - health_check()
  - execute_action()
  - rollback_action()
  - get_status()

Features:
  - Async support with timeout handling
  - Automatic retry with exponential backoff
  - Structured logging for all operations
  - Audit event emission
  - Credential isolation via SecretManager
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
import uuid
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.security_connectors.connector_models import (
    ConnectorAction,
    ConnectorConfig,
    ConnectorExecution,
    ConnectorExecutionResponse,
    ConnectorResult,
    ConnectorStatus,
    ConnectorType,
    HealthCheckResult,
    BACKOFF_SEQUENCE,
)

# Lazy imports to avoid circular deps
_event_bus_instance = None
_db_session_instance = None
_db_models_instance = None


def _get_event_bus():
    """Get the EventBus singleton (lazy import)."""
    global _event_bus_instance
    if _event_bus_instance is None:
        from src.services.enterprise_soc.event_bus import EventType, event_bus
        _event_bus_instance = (EventType, event_bus)
    return _event_bus_instance


def _get_db_session():
    """Get a DB session (lazy import to avoid circular deps)."""
    global _db_session_instance
    if _db_session_instance is None:
        from src.database.database import SessionLocal
        _db_session_instance = SessionLocal
    return _db_session_instance


def _get_db_models():
    """Get DB model classes (lazy import to avoid circular deps)."""
    global _db_models_instance
    if _db_models_instance is None:
        from src.database.models_soc import (
            SOCSecurityConnectorExecution as DBExec,
            SOCSecurityConnectorAudit as DBAudit,
        )
        _db_models_instance = (DBExec, DBAudit)
    return _db_models_instance


def _compute_audit_hash(previous_hash: str, action: str, timestamp: str, result: str) -> str:
    """
    Compute a SHA-256 hash for audit chain integrity.

    Phase 12.6 immutable audit chain:
      current_hash = SHA256(previous_hash + action + timestamp + result)

    Changing any record invalidates all subsequent records.
    """
    raw = f"{previous_hash}|{action}|{timestamp}|{result}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _get_env_credential(key: str) -> str:
    """Get a credential from environment variables with PhishGuard prefix."""
    import os
    # Try with PHISHGUARD_CONNECTOR_ prefix first
    prefixed = f"PHISHGUARD_CONNECTOR_{key}"
    val = os.environ.get(prefixed) or os.environ.get(key, "")
    return val


logger = logging.getLogger(__name__)


class BaseSecurityConnector(ABC):
    """
    Abstract base class for all security tool connectors.

    Provides:
      - Standard interface for all connectors
      - Retry logic with exponential backoff
      - Timeout handling
      - Audit logging
      - Health check framework
    """

    connector_name: str = ""
    connector_type: ConnectorType = ConnectorType.OTHER
    provider: str = ""
    supported_actions: List[ConnectorAction] = []

    def __init__(
        self,
        config: Optional[ConnectorConfig] = None,
        credentials: Optional[Dict[str, str]] = None,
        emit_audit_events: bool = True,
    ) -> None:
        self.config = config or ConnectorConfig(
            connector_name=self.connector_name,
            connector_type=self.connector_type,
            provider=self.provider,
            supported_actions=self.supported_actions,
        )
        self._credentials: Dict[str, str] = credentials or {}
        self._status = ConnectorStatus.CONFIGURING
        self._authenticated: bool = False
        self._execution_history: List[ConnectorExecution] = []
        self._error_count: int = 0
        self._total_executions: int = 0
        self._emit_audit = emit_audit_events

        logger.info(
            "Connector %s initialized (type=%s, provider=%s)%s",
            self.connector_name,
            self.connector_type.value,
            self.provider,
            " with audit" if emit_audit_events else "",
        )

    # ══════════════════════════════════════════════════════════════
    #  REQUIRED INTERFACE
    # ══════════════════════════════════════════════════════════════

    @abstractmethod
    async def authenticate(self) -> bool:
        """
        Authenticate with the external security tool.

        Should store session tokens / API configuration for subsequent calls.
        Returns True if authentication succeeded.
        """
        ...

    @abstractmethod
    async def health_check(self) -> HealthCheckResult:
        """
        Check if the external security tool is reachable and operational.

        Should verify:
          - Network connectivity to the API endpoint
          - Authentication token validity
          - API version compatibility
        """
        ...

    @abstractmethod
    async def execute_action(
        self,
        action: ConnectorAction,
        target: str,
        parameters: Optional[Dict[str, Any]] = None,
    ) -> ConnectorResult:
        """
        Execute a security action against the external tool.

        Args:
            action: The action to perform (e.g., BLOCK_DOMAIN)
            target: The target of the action (e.g., "evil.com", "10.0.0.1")
            parameters: Additional parameters for the action

        Returns:
            ConnectorResult with success/failure status and response data
        """
        ...

    @abstractmethod
    async def rollback_action(
        self,
        original_action: ConnectorAction,
        target: str,
        original_result: ConnectorResult,
    ) -> ConnectorResult:
        """
        Rollback a previously executed action.

        Args:
            original_action: The original action to reverse
            target: The target of the original action
            original_result: The result of the original execution

        Returns:
            ConnectorResult with rollback status
        """
        ...

    # ══════════════════════════════════════════════════════════════
    #  STATUS
    # ══════════════════════════════════════════════════════════════

    def get_status(self) -> Dict[str, Any]:
        """Get the current status of this connector."""
        return {
            "connector_name": self.connector_name,
            "connector_type": self.connector_type.value,
            "provider": self.provider,
            "status": self._status.value,
            "authenticated": self._authenticated,
            "enabled": self.config.enabled,
            "supported_actions": [a.value for a in self.supported_actions],
            "total_executions": self._total_executions,
            "error_count": self._error_count,
            "config": self.config.to_dict(),
        }

    def is_available(self) -> bool:
        """Check if the connector is available for use."""
        return (
            self.config.enabled
            and self._status == ConnectorStatus.ACTIVE
            and self._authenticated
        )

    # ══════════════════════════════════════════════════════════════
    #  EXECUTION WRAPPER (with retry, timeout, audit)
    # ══════════════════════════════════════════════════════════════

    async def safe_execute(
        self,
        action: ConnectorAction,
        target: str,
        parameters: Optional[Dict[str, Any]] = None,
    ) -> ConnectorResult:
        """
        Safely execute an action with retry, timeout, and logging.

        This is the recommended entry point for executing actions.
        It wraps execute_action with:
          - Authentication check (auto-authenticates if needed)
          - Retry with exponential backoff
          - Timeout handling
          - Structured logging
          - Execution history tracking
        """
        execution = ConnectorExecution(
            connector_name=self.connector_name,
            connector_type=self.connector_type,
            action=action.value,
            target=target,
            request=parameters or {},
        )

        start_time = time.time()

        try:
            # Ensure authenticated
            if not self._authenticated:
                logger.info("Connector %s: Authenticating before action", self.connector_name)
                auth_ok = await self.authenticate()
                if not auth_ok:
                    self._status = ConnectorStatus.UNAUTHORIZED
                    execution.status = "failed"
                    execution.error = "Authentication failed"
                    execution.completed_at = execution.started_at
                    self._record_execution(execution)
                    return ConnectorResult(
                        success=False,
                        action=action.value,
                        target=target,
                        error="Authentication failed",
                        duration_ms=(time.time() - start_time) * 1000,
                    )

            # Execute with retry
            result = await self._execute_with_retry(action, target, parameters)
            execution.response = result.data
            execution.duration_ms = (time.time() - start_time) * 1000
            execution.retry_count = result.retry_count

            if result.success:
                execution.status = "completed"
                self._status = ConnectorStatus.ACTIVE
            else:
                execution.status = "failed"
                execution.error = result.error
                self._error_count += 1

        except asyncio.TimeoutError:
            duration = (time.time() - start_time) * 1000
            execution.status = "failed"
            execution.error = f"Action timed out after {self.config.timeout_seconds}s"
            execution.duration_ms = duration
            self._error_count += 1
            result = ConnectorResult(
                success=False,
                action=action.value,
                target=target,
                error=execution.error,
                duration_ms=duration,
            )

        except Exception as e:
            duration = (time.time() - start_time) * 1000
            execution.status = "failed"
            execution.error = str(e)
            execution.duration_ms = duration
            self._error_count += 1
            result = ConnectorResult(
                success=False,
                action=action.value,
                target=target,
                error=str(e),
                duration_ms=duration,
            )

        execution.completed_at = execution.started_at
        self._record_execution(execution)

        # Emit audit event
        self._emit_audit_event(
            "CONNECTOR_ACTION_COMPLETED" if result.success else "CONNECTOR_ACTION_FAILED",
            action=action.value, target=target,
            duration_ms=result.duration_ms, retry_count=result.retry_count,
            success=result.success, error=result.error,
        )

        # Phase 12.6: Persist execution + audit records to database
        self._persist_execution_to_db(
            action=action.value,
            target=target,
            parameters=parameters,
            result=result,
            error_type="" if result.success else "CONNECTOR_ERROR",
            user_role="system",
        )

        logger.info(
            "Connector %s: %s %s → %s (%.1fms, %d retries)",
            self.connector_name,
            action.value, target,
            "OK" if result.success else "FAIL",
            result.duration_ms,
            result.retry_count,
        )

        return result

    async def safe_rollback(
        self,
        original_action: ConnectorAction,
        target: str,
        original_result: ConnectorResult,
    ) -> ConnectorResult:
        """
        Safely rollback an action with retry and logging.
        """
        self._emit_audit_event(
            "CONNECTOR_ROLLBACK_STARTED",
            action=original_action.value, target=target,
        )

        start_time = time.time()

        try:
            result = await self._execute_with_retry_rollback(
                original_action, target, original_result,
            )
            result.duration_ms = (time.time() - start_time) * 1000

            self._emit_audit_event(
                "CONNECTOR_ROLLBACK_COMPLETED" if result.success else "CONNECTOR_ROLLBACK_FAILED",
                action=original_action.value, target=target,
                duration_ms=result.duration_ms, error=result.error,
            )

            # Phase 12.6: Persist rollback audit to database
            self._persist_execution_to_db(
                action=f"rollback_{original_action.value}",
                target=target,
                parameters={},
                result=result,
                error_type="" if result.success else "CONNECTOR_ERROR",
                user_role="system",
            )

            return result
        except Exception as e:
            self._emit_audit_event(
                "CONNECTOR_ROLLBACK_FAILED",
                action=original_action.value, target=target,
                error=str(e),
            )
            return ConnectorResult(
                success=False,
                action=f"rollback_{original_action.value}",
                target=target,
                error=str(e),
                duration_ms=(time.time() - start_time) * 1000,
            )

    # ══════════════════════════════════════════════════════════════
    #  DATABASE AUDIT PERSISTENCE (Phase 12.6)
    # ══════════════════════════════════════════════════════════════

    def _persist_execution_to_db(
        self,
        action: str,
        target: str,
        parameters: Optional[Dict[str, Any]],
        result: ConnectorResult,
        error_type: str = "",
        user_role: str = "system",
    ) -> None:
        """
        Persist connector execution + audit records to the database.

        Creates:
          1. SOCSecurityConnectorExecution — execution record with request/response/duration
          2. SOCSecurityConnectorAudit — immutable audit record with SHA-256 hash chain

        Phase 12.6: Every action produces both records.
        Hash chain ensures tamper-evident audit trail.
        """
        if not self._emit_audit:
            return
        try:
            SessionLocal = _get_db_session()
            DBExec, DBAudit = _get_db_models()
            db = SessionLocal()
            now = datetime.now(timezone.utc)
            now_iso = now.isoformat()

            # 1. Create SOCSecurityConnectorExecution
            exec_record = DBExec(
                id=str(uuid.uuid4()),
                connector_name=self.connector_name,
                action=action,
                target=target,
                status="completed" if result.success else "failed",
                risk_level="medium",
                user_role=user_role,
                approval_status="approved",
                request=json.dumps(parameters or {}),
                response=json.dumps(result.data),
                error_message=result.error or "",
                duration_ms=result.duration_ms,
                retry_count=result.retry_count,
                created_at=now,
            )
            db.add(exec_record)
            db.flush()  # Get the ID generated

            # 2. Look up previous audit to chain the hash
            previous_hash = ""
            try:
                last_audit = (
                    db.query(DBAudit)
                    .order_by(DBAudit.timestamp.desc())
                    .first()
                )
                if last_audit:
                    previous_hash = last_audit.integrity_hash or ""
            except Exception:
                previous_hash = ""

            # 3. Create SOCSecurityConnectorAudit with hash chain
            result_str = "success" if result.success else "failed"
            integrity_hash = _compute_audit_hash(
                previous_hash, action, now_iso, result_str,
            )

            audit_record = DBAudit(
                id=str(uuid.uuid4()),
                user_role=user_role,
                user_id="system",
                connector_name=self.connector_name,
                action=action,
                target=target,
                risk_level="medium",
                approval_status="approved",
                result=result_str,
                details=json.dumps({
                    "duration_ms": result.duration_ms,
                    "retry_count": result.retry_count,
                    "error": result.error,
                }),
                integrity_hash=integrity_hash,
                previous_hash=previous_hash,
                timestamp=now,
            )
            db.add(audit_record)
            db.commit()

            logger.debug(
                "Persisted execution+audit for %s/%s (hash=%s...)",
                self.connector_name, action,
                integrity_hash[:12],
            )

        except Exception as e:
            logger.warning(
                "Failed to persist connector audit to DB: %s", e,
            )
            try:
                db.rollback()
            except Exception:
                pass
        finally:
            try:
                db.close()
            except Exception:
                pass

    # ══════════════════════════════════════════════════════════════
    #  AUDIT EVENT EMISSION
    # ══════════════════════════════════════════════════════════════

    def _emit_audit_event(
        self,
        event_name: str,
        **kwargs: Any,
    ) -> None:
        """
        Emit an audit event to the EventBus.

        Event mapping:
          - "CONNECTOR_ACTION_COMPLETED" → CONNECTOR_ACTION_COMPLETED
          - "CONNECTOR_ACTION_FAILED" → CONNECTOR_ACTION_FAILED
          - "CONNECTOR_ROLLBACK_STARTED" → CONNECTOR_ROLLBACK_STARTED
          - "CONNECTOR_ROLLBACK_COMPLETED" → CONNECTOR_ROLLBACK_COMPLETED
          - "CONNECTOR_ROLLBACK_FAILED" → CONNECTOR_ROLLBACK_FAILED
          - "CONNECTOR_AUTH_FAILED" → CONNECTOR_AUTH_FAILED
          - "CONNECTOR_AUTH_SUCCESS" → CONNECTOR_AUTH_SUCCESS
        """
        if not self._emit_audit:
            return
        try:
            event_types, bus = _get_event_bus()
            event_type_map = {
                "CONNECTOR_ACTION_COMPLETED": event_types.CONNECTOR_ACTION_COMPLETED,
                "CONNECTOR_ACTION_FAILED": event_types.CONNECTOR_ACTION_FAILED,
                "CONNECTOR_ROLLBACK_STARTED": event_types.CONNECTOR_ROLLBACK_STARTED,
                "CONNECTOR_ROLLBACK_COMPLETED": event_types.CONNECTOR_ROLLBACK_COMPLETED,
                "CONNECTOR_ROLLBACK_FAILED": event_types.CONNECTOR_ROLLBACK_FAILED,
                "CONNECTOR_AUTH_FAILED": event_types.CONNECTOR_AUTH_FAILED,
                "CONNECTOR_AUTH_SUCCESS": event_types.CONNECTOR_AUTH_SUCCESS,
                "CONNECTOR_STARTED": event_types.CONNECTOR_STARTED,
                "CONNECTOR_HEALTH_CHECK": event_types.CONNECTOR_HEALTH_CHECK,
            }
            event_type = event_type_map.get(event_name)
            if event_type:
                bus.publish(
                    event_type,
                    source=f"connector:{self.connector_name}",
                    data={
                        "connector_name": self.connector_name,
                        "connector_type": self.connector_type.value,
                        "provider": self.provider,
                        **kwargs,
                    },
                )
        except Exception as e:
            logger.debug("Failed to emit connector audit event: %s", e)

    # ══════════════════════════════════════════════════════════════
    #  RETRY LOGIC
    # ══════════════════════════════════════════════════════════════

    async def _execute_with_retry(
        self,
        action: ConnectorAction,
        target: str,
        parameters: Optional[Dict[str, Any]] = None,
    ) -> ConnectorResult:
        """Execute with Phase 12.6 backoff sequence (1s, 5s, 30s)."""
        max_retries = self.config.max_retries
        timeout = self.config.timeout_seconds

        last_error: Optional[str] = None
        retry_count = 0

        for attempt in range(max_retries + 1):
            try:
                result = await asyncio.wait_for(
                    self.execute_action(action, target, parameters),
                    timeout=timeout,
                )
                result.retry_count = retry_count
                return result

            except asyncio.TimeoutError:
                last_error = f"Timeout after {timeout}s (attempt {attempt + 1}/{max_retries + 1})"
                logger.warning(
                    "Connector %s: %s timeout on attempt %d/%d",
                    self.connector_name, action.value,
                    attempt + 1, max_retries + 1,
                )

            except Exception as e:
                last_error = str(e)
                logger.warning(
                    "Connector %s: %s failed on attempt %d/%d: %s",
                    self.connector_name, action.value,
                    attempt + 1, max_retries + 1, e,
                )

            if attempt < max_retries:
                delay = BACKOFF_SEQUENCE[attempt] if attempt < len(BACKOFF_SEQUENCE) else BACKOFF_SEQUENCE[-1]
                await asyncio.sleep(delay)
                retry_count += 1

        return ConnectorResult(
            success=False,
            action=action.value,
            target=target,
            error=f"All {max_retries + 1} attempts failed. Last error: {last_error}",
            retry_count=retry_count,
        )

    async def _execute_with_retry_rollback(
        self,
        original_action: ConnectorAction,
        target: str,
        original_result: ConnectorResult,
    ) -> ConnectorResult:
        """Execute rollback with Phase 12.6 backoff sequence (1s, 5s, 30s)."""
        max_retries = self.config.max_retries
        timeout = self.config.timeout_seconds

        last_error: Optional[str] = None
        retry_count = 0

        for attempt in range(max_retries + 1):
            try:
                result = await asyncio.wait_for(
                    self.rollback_action(original_action, target, original_result),
                    timeout=timeout,
                )
                result.retry_count = retry_count
                return result

            except asyncio.TimeoutError:
                last_error = f"Rollback timeout after {timeout}s (attempt {attempt + 1}/{max_retries + 1})"
            except Exception as e:
                last_error = str(e)

            if attempt < max_retries:
                delay = BACKOFF_SEQUENCE[attempt] if attempt < len(BACKOFF_SEQUENCE) else BACKOFF_SEQUENCE[-1]
                await asyncio.sleep(delay)
                retry_count += 1

        return ConnectorResult(
            success=False,
            action=f"rollback_{original_action.value}",
            target=target,
            error=f"Rollback failed after {max_retries + 1} attempts. Last error: {last_error}",
            retry_count=retry_count,
        )

    # ══════════════════════════════════════════════════════════════
    #  INTERNAL
    # ══════════════════════════════════════════════════════════════

    def _record_execution(self, execution: ConnectorExecution) -> None:
        """Record an execution in the history."""
        self._execution_history.append(execution)
        self._total_executions += 1

        # Keep only last 1000 executions in memory
        if len(self._execution_history) > 1000:
            self._execution_history = self._execution_history[-1000:]

    def _get_credential(self, key: str) -> str:
        """
        Retrieve a credential by key from the connector's credential store.

        Checks (in order):
          1. The connector's _credentials dict (set via constructor or registry)
          2. Environment variables with PHISHGUARD_CONNECTOR_ prefix
          3. Environment variables with the raw key name

        Never exposes credentials in logs.
        """
        # 1. Check explicit credentials dict
        val = self._credentials.get(key, "")
        if val:
            return val

        # 2. Check environment variables (lowercase key first, then uppercase)
        import os
        for candidate in [key, key.upper(), key.lower()]:
            env_key = f"PHISHGUARD_CONNECTOR_{candidate}"
            val = os.environ.get(env_key, "")
            if val:
                return val

        # 3. Check raw env var
        val = os.environ.get(key, "")
        if val:
            return val

        return ""

    def get_execution_history(
        self, limit: int = 50,
    ) -> List[ConnectorExecution]:
        """Get recent execution history."""
        return self._execution_history[-limit:]

    def get_stats(self) -> Dict[str, Any]:
        """Get connector statistics."""
        completed = sum(
            1 for e in self._execution_history if e.status == "completed"
        )
        failed = sum(
            1 for e in self._execution_history if e.status == "failed"
        )
        return {
            "connector_name": self.connector_name,
            "total_executions": self._total_executions,
            "completed": completed,
            "failed": failed,
            "error_count": self._error_count,
            "status": self._status.value,
            "authenticated": self._authenticated,
        }
