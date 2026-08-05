"""
PhishGuard AI – Rollback Manager
===================================
Phase 12.4: Defines and manages rollback operations for executed actions.

Every action type has a defined rollback action (where applicable).
The RollbackManager tracks which actions can be rolled back and
executes the reverse operation.

Example:
  Action: DISABLE_ACCOUNT → Rollback: ENABLE_ACCOUNT
  Action: BLOCK_DOMAIN    → Rollback: UNBLOCK_DOMAIN
  Action: KILL_PROCESS    → Rollback: None (irreversible)

Phase 12.4 Hardening:
  - Emits ACTION_ROLLED_BACK audit events via EventBus
"""

from __future__ import annotations

import logging
from typing import Any, Callable, Dict, List, Optional
from datetime import datetime, timezone

from src.services.enterprise_soc.agent.response.response_models import (
    ResponseAction,
    ResponseActionType,
    ResponsePlan,
    ActionStatus,
    ROLLBACK_MAP,
)

logger = logging.getLogger(__name__)


class RollbackManager:
    """
    Rollback Manager — handles reversing executed actions.

    Tracks which actions have rollbacks available and provides
    the mechanism to execute rollback operations.
    """

    def __init__(self, event_bus: Optional[Any] = None) -> None:
        self._rollback_history: Dict[str, List[Dict[str, Any]]] = {}
        self._event_bus = event_bus
        self._publish_event: Optional[Callable] = None
        if event_bus is not None:
            from src.services.enterprise_soc.event_bus import EventType
            self._publish_event = lambda et, **kw: event_bus.publish(
                et, source="rollback_manager", data=kw,
            )
        logger.info("RollbackManager initialized" + (" with audit" if event_bus else ""))

    # ══════════════════════════════════════════════════════════════
    #  ROLLBACK AVAILABILITY
    # ══════════════════════════════════════════════════════════════

    def get_rollback_action(
        self, action_type: ResponseActionType,
    ) -> Optional[ResponseActionType]:
        """Get the rollback action type for a given action."""
        return ROLLBACK_MAP.get(action_type)

    def can_rollback(self, action: ResponseAction) -> bool:
        """Check if an action can be rolled back."""
        if action.status != ActionStatus.COMPLETED:
            return False
        return ROLLBACK_MAP.get(action.action_type) is not None

    def get_rollbackable_actions(self, plan: ResponsePlan) -> List[ResponseAction]:
        """Get all completed actions that can be rolled back."""
        return [
            a for a in plan.actions
            if a.status == ActionStatus.COMPLETED and self.can_rollback(a)
        ]

    # ══════════════════════════════════════════════════════════════
    #  ROLLBACK EXECUTION
    # ══════════════════════════════════════════════════════════════

    def rollback_action(
        self, action: ResponseAction,
    ) -> Optional[ResponseAction]:
        """
        Create and execute rollback for a single action.

        Returns the rollback action if successful, None otherwise.
        """
        rollback_type = ROLLBACK_MAP.get(action.action_type)
        if not rollback_type:
            logger.warning(
                "No rollback defined for %s", action.action_type.value,
            )
            return None

        if action.status != ActionStatus.COMPLETED:
            logger.warning(
                "Cannot rollback action %s: status is %s (must be completed)",
                action.id[:8], action.status.value,
            )
            return None

        # Create rollback action
        rollback_action = ResponseAction(
            action_type=rollback_type,
            target=action.target,
            priority=action.priority,
            reasoning=f"Rollback of {action.action_type.value} on {action.target}",
            confidence=action.confidence,
            requires_approval=True,
        )

        # Mark original as rolled back
        action.status = ActionStatus.ROLLED_BACK

        # Record rollback
        self._record_rollback(action, rollback_action)

        # Emit audit event
        self._emit_rollback_audit(action, rollback_action)

        logger.info(
            "Rollback created: %s → %s for %s",
            action.action_type.value, rollback_type.value, action.target,
        )

        return rollback_action

    def rollback_plan(
        self, plan: ResponsePlan,
    ) -> List[ResponseAction]:
        """
        Rollback all completed actions in a plan (in reverse order).

        Returns list of created rollback actions.
        """
        rollback_actions: List[ResponseAction] = []

        # Rollback in reverse order
        for action in reversed(plan.actions):
            if action.status == ActionStatus.COMPLETED and self.can_rollback(action):
                rb = self.rollback_action(action)
                if rb:
                    rollback_actions.append(rb)

        plan.status = "rolled_back"
        plan.updated_at = datetime.now(timezone.utc).isoformat()

        logger.info(
            "Plan %s rolled back: %d actions reversed",
            plan.id[:8], len(rollback_actions),
        )

        return rollback_actions

    # ══════════════════════════════════════════════════════════════
    #  HISTORY & REPORTING
    # ══════════════════════════════════════════════════════════════

    def _record_rollback(
        self, original: ResponseAction, rollback: ResponseAction,
    ) -> None:
        """Record a rollback operation."""
        record = {
            "original_action_id": original.id,
            "original_type": original.action_type.value,
            "original_target": original.target,
            "rollback_action_id": rollback.id,
            "rollback_type": rollback.action_type.value,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

        if original.id not in self._rollback_history:
            self._rollback_history[original.id] = []
        self._rollback_history[original.id].append(record)

    def _emit_rollback_audit(
        self, original: ResponseAction, rollback: ResponseAction,
    ) -> None:
        """Emit an audit event for the rollback operation."""
        if not self._publish_event:
            return
        try:
            from src.services.enterprise_soc.event_bus import EventType
            self._publish_event(
                EventType.ACTION_ROLLED_BACK,
                original_action_id=original.id,
                original_action_type=original.action_type.value,
                original_target=original.target,
                rollback_action_id=rollback.id,
                rollback_action_type=rollback.action_type.value,
                rollback_target=rollback.target,
            )
        except Exception as e:
            logger.warning("Failed to emit rollback audit event: %s", e)

    def get_rollback_history(
        self, action_id: Optional[str] = None,
    ) -> Dict[str, List[Dict[str, Any]]]:
        """Get rollback history for all or a specific action."""
        if action_id:
            return {action_id: self._rollback_history.get(action_id, [])}
        return dict(self._rollback_history)

    def get_summary(self) -> Dict[str, Any]:
        """Get a summary of rollback operations."""
        total_rollbacks = sum(len(v) for v in self._rollback_history.values())
        return {
            "total_rolled_back_actions": len(self._rollback_history),
            "total_rollback_operations": total_rollbacks,
            "action_types_rolled_back": list(
                set(
                    r[0]["original_type"]
                    for r in self._rollback_history.values()
                    if r
                )
            ) if self._rollback_history else [],
        }
