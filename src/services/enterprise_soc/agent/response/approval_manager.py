"""
PhishGuard AI – Approval Manager
==================================
Phase 12.4: Handles the approval workflow for response actions.

Approval tiers (based on risk level):
  - LOW:    Automatic — no approval needed
  - MEDIUM: SOC analyst (ANALYST role) approval required
  - HIGH:   Senior analyst (SENIOR_ANALYST role) approval required
  - CRITICAL: SOC manager (SOC_MANAGER role) approval required

Every approval records: who approved, when, decision, reason.
Rejected actions are logged with the rejection reason.

Phase 12.4 Hardening:
  - Integrated with RBAC Permission.CASE_APPROVE_ACTION
  - Emits audit events via EventBus for ACTION_APPROVED / ACTION_REJECTED
"""

from __future__ import annotations

import logging
from typing import Any, Callable, Dict, List, Optional

from src.services.enterprise_soc.agent.response.response_models import (
    ResponseAction,
    ResponsePlan,
    ApprovalRecord,
    ApprovalDecision,
    ActionStatus,
    RiskLevel,
    APPROVAL_ROLE_MAP,
)
from src.services.enterprise_soc.rbac.roles import (
    ROLE_HIERARCHY,
)

logger = logging.getLogger(__name__)


class ApprovalManager:
    """
    Approval Manager — handles the role-based approval workflow.

    Routes actions to the appropriate approver based on risk level.
    Stores all approval decisions for audit.
    """

    def __init__(self, event_bus: Optional[Any] = None) -> None:
        self._approvals: Dict[str, List[ApprovalRecord]] = {}
        self._event_bus = event_bus
        self._publish_event: Optional[Callable] = None
        if event_bus is not None:
            from src.services.enterprise_soc.event_bus import EventType
            self._publish_event = lambda et, **kw: event_bus.publish(
                et, source="approval_manager", data=kw,
            )
        logger.info("ApprovalManager initialized" + (" with audit" if event_bus else ""))

    # ══════════════════════════════════════════════════════════════
    #  APPROVAL ROUTING
    # ══════════════════════════════════════════════════════════════

    def determine_approval_requirements(
        self, plan: ResponsePlan,
    ) -> Dict[str, str]:
        """
        Determine approval requirements for each action in a plan.

        Returns dict of action_id → required_approver_role.
        Actions that don't require approval are marked 'AUTO'.
        """
        requirements: Dict[str, str] = {}

        for action in plan.actions:
            if not action.requires_approval:
                requirements[action.id] = "AUTO"
                action.status = ActionStatus.APPROVED
            else:
                required_role = APPROVAL_ROLE_MAP.get(
                    action.risk_level, "SOC_MANAGER"
                )
                requirements[action.id] = required_role
                action.status = ActionStatus.PENDING_APPROVAL

        return requirements

    # ══════════════════════════════════════════════════════════════
    #  APPROVAL EXECUTION
    # ══════════════════════════════════════════════════════════════

    def approve_action(
        self,
        action: ResponseAction,
        approver_role: str,
        reason: str = "",
    ) -> ApprovalRecord:
        """
        Approve a single action.

        Checks that the approver has sufficient authority for the
        action's risk level. Returns the ApprovalRecord.

        Phase 12.4 Hardening:
          - Validates approver has CASE_APPROVE_ACTION permission
          - Emits ACTION_APPROVED or ACTION_REJECTED audit event
        """
        required_role = APPROVAL_ROLE_MAP.get(action.risk_level, "SOC_MANAGER")

        # RBAC permission check: ensure the role has CASE_APPROVE_ACTION
        has_rbac_perm = self._check_rbac_permission(approver_role)

        if not self._has_sufficient_role(approver_role, required_role) or not has_rbac_perm:
            decision = ApprovalDecision.REJECTED
            action.status = ActionStatus.REJECTED
            effective_reason = (
                reason or f"Insufficient role: {approver_role} cannot approve "
                f"{action.risk_level.value} risk actions (requires {required_role})"
            )
            # Emit rejection audit event
            self._emit_audit("REJECTED", approver_role, action, effective_reason)
        else:
            decision = ApprovalDecision.APPROVED
            action.status = ActionStatus.APPROVED
            effective_reason = reason or f"Approved by {approver_role}"
            # Emit approval audit event
            self._emit_audit("APPROVED", approver_role, action, effective_reason)

        record = ApprovalRecord(
            response_id="",
            action_id=action.id,
            approver_role=approver_role,
            decision=decision,
            reason=effective_reason,
        )

        self._store_approval(action.id, record)
        logger.info(
            "Action %s (%s): %s by %s (required: %s)",
            action.id[:8], action.action_type.value,
            decision.value, approver_role, required_role,
        )

        return record

    def approve_plan(
        self,
        plan: ResponsePlan,
        approver_role: str,
        action_ids: Optional[List[str]] = None,
        reason: str = "",
    ) -> List[ApprovalRecord]:
        """
        Approve all (or specific) actions in a plan.

        Args:
            plan: The response plan
            approver_role: Role of the approver
            action_ids: If provided, only approve these specific actions
            reason: Reason for approval

        Returns:
            List of ApprovalRecord objects
        """
        records: List[ApprovalRecord] = []

        for action in plan.actions:
            if action_ids and action.id not in action_ids:
                continue
            if action.status != ActionStatus.PENDING_APPROVAL:
                continue

            record = self.approve_action(action, approver_role, reason)
            records.append(record)

        self._update_plan_status(plan)
        return records

    def reject_action(
        self,
        action: ResponseAction,
        approver_role: str,
        reason: str,
    ) -> ApprovalRecord:
        """Reject a single action with a reason."""
        action.status = ActionStatus.REJECTED

        record = ApprovalRecord(
            response_id="",
            action_id=action.id,
            approver_role=approver_role,
            decision=ApprovalDecision.REJECTED,
            reason=reason,
        )

        self._store_approval(action.id, record)
        self._emit_audit("REJECTED", approver_role, action, reason)
        logger.info(
            "Action %s (%s) rejected by %s: %s",
            action.id[:8], action.action_type.value, approver_role, reason,
        )

        return record

    # ══════════════════════════════════════════════════════════════
    #  STATUS CHECKS
    # ══════════════════════════════════════════════════════════════

    def _update_plan_status(self, plan: ResponsePlan) -> None:
        """Update plan status based on action statuses."""
        statuses = {a.status for a in plan.actions}

        if all(s == ActionStatus.APPROVED for s in statuses if s):
            plan.status = "pending_approval" if ActionStatus.PENDING_APPROVAL in statuses else "ready"
        elif ActionStatus.REJECTED in statuses:
            plan.status = "partially_rejected" if ActionStatus.APPROVED in statuses else "rejected"

    def get_approvals_for_action(self, action_id: str) -> List[ApprovalRecord]:
        """Get all approval records for an action."""
        return self._approvals.get(action_id, [])

    def get_approval_summary(self, plan: ResponsePlan) -> Dict[str, Any]:
        """Get a summary of the approval status of a plan."""
        stats = {
            "total": len(plan.actions),
            "auto_approved": 0,
            "pending_approval": 0,
            "approved": 0,
            "rejected": 0,
        }

        for action in plan.actions:
            if action.status == ActionStatus.APPROVED:
                if not action.requires_approval:
                    stats["auto_approved"] += 1
                else:
                    stats["approved"] += 1
            elif action.status == ActionStatus.PENDING_APPROVAL:
                stats["pending_approval"] += 1
            elif action.status == ActionStatus.REJECTED:
                stats["rejected"] += 1

        return stats

    # ══════════════════════════════════════════════════════════════
    #  INTERNAL
    # ══════════════════════════════════════════════════════════════

    def _has_sufficient_role(self, user_role: str, required_role: str) -> bool:
        """Check if a user's role is sufficient to approve."""
        user_level = ROLE_HIERARCHY.get(user_role.upper(), -1)
        required_level = ROLE_HIERARCHY.get(required_role, 99)

        if required_role == "AUTO":
            return True

        return user_level >= required_level

    def _check_rbac_permission(self, role: str) -> bool:
        """
        Check if the given role has CASE_APPROVE_ACTION permission.

        Uses the existing RBAC system for granular permission checks.
        Fails closed: if RBAC is not available, denies approval.
        """
        try:
            from src.services.enterprise_soc.rbac import has_permission, Permission
            return has_permission(role, Permission.CASE_APPROVE_ACTION)
        except ImportError:
            logger.warning("RBAC module not available; denying approval (fail closed)")
            return False

    def _emit_audit(
        self,
        decision_type: str,
        approver_role: str,
        action: ResponseAction,
        reason: str,
    ) -> None:
        """Emit an audit event for the approval/rejection."""
        if not self._publish_event:
            return
        try:
            from src.services.enterprise_soc.event_bus import EventType
            event_type = (
                EventType.ACTION_APPROVED
                if decision_type == "APPROVED"
                else EventType.ACTION_REJECTED
            )
            self._publish_event(
                event_type,
                action_id=action.id,
                action_type=action.action_type.value,
                target=action.target,
                approver_role=approver_role,
                decision=decision_type,
                reason=reason,
                risk_level=action.risk_level.value,
            )
        except Exception as e:
            logger.warning("Failed to emit audit event: %s", e)

    def _store_approval(self, action_id: str, record: ApprovalRecord) -> None:
        """Store an approval record."""
        if action_id not in self._approvals:
            self._approvals[action_id] = []
        self._approvals[action_id].append(record)
