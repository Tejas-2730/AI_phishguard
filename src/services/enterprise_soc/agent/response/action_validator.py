"""
PhishGuard AI – Action Validator
==================================
Phase 12.4: Validates response actions before execution.

Checks performed:
  - Permission check: Does the executing role have permission?
  - Target validity: Is the target well-formed?
  - Duplicate check: Has this action already been taken?
  - Confidence threshold: Is confidence high enough?
  - Approval requirement: Does action require approval based on risk?
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

from src.services.enterprise_soc.agent.response.response_models import (
    ResponseAction,
    ResponseActionType,
    ResponsePriority,
    ActionStatus,
    RiskLevel,
    ApprovalDecision,
)

logger = logging.getLogger(__name__)

# Confidence thresholds by action type
CONFIDENCE_THRESHOLDS: Dict[ResponseActionType, float] = {
    ResponseActionType.BLOCK_DOMAIN: 0.7,
    ResponseActionType.BLOCK_IP: 0.7,
    ResponseActionType.BLOCK_HASH: 0.8,
    ResponseActionType.DISABLE_ACCOUNT: 0.85,
    ResponseActionType.ISOLATE_HOST: 0.8,
    ResponseActionType.KILL_PROCESS: 0.9,
    ResponseActionType.QUARANTINE_EMAIL: 0.7,
    ResponseActionType.FORCE_PASSWORD_RESET: 0.8,
    ResponseActionType.ADD_TO_BLACKLIST: 0.7,
}

# Default confidence threshold
DEFAULT_CONFIDENCE_THRESHOLD: float = 0.5

# Roles that can auto-approve each risk level
AUTO_APPROVE_ROLES: Dict[RiskLevel, str] = {
    RiskLevel.LOW: "ANY",         # Anyone can auto-approve
    RiskLevel.MEDIUM: "ANALYST",
    RiskLevel.HIGH: "SENIOR_ANALYST",
    RiskLevel.CRITICAL: "SOC_MANAGER",
}


@dataclass
class ValidationResult:
    """Result of validating a single action."""
    action_id: str = ""
    is_valid: bool = True
    confidence_ok: bool = True
    evidence_ok: bool = True
    permission_ok: bool = True
    target_valid: bool = True
    not_duplicate: bool = True
    approval_required: bool = True
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action_id": self.action_id,
            "is_valid": self.is_valid,
            "confidence_ok": self.confidence_ok,
            "evidence_ok": self.evidence_ok,
            "permission_ok": self.permission_ok,
            "target_valid": self.target_valid,
            "not_duplicate": self.not_duplicate,
            "approval_required": self.approval_required,
            "errors": self.errors,
            "warnings": self.warnings,
        }


class ActionValidator:
    """
    Action Validator — performs pre-flight checks on response actions.

    Ensures every action meets security, confidence, and operational
    requirements before entering the approval or execution pipeline.
    """

    def __init__(self) -> None:
        logger.info("ActionValidator initialized")

    # ══════════════════════════════════════════════════════════════
    #  VALIDATION
    # ══════════════════════════════════════════════════════════════

    def validate(
        self,
        action: ResponseAction,
        existing_actions: Optional[List[ResponseAction]] = None,
        user_role: Optional[str] = None,
    ) -> ValidationResult:
        """
        Run all validation checks on a single action.

        Args:
            action: The action to validate
            existing_actions: Previously planned actions for duplicate check
            user_role: Role of the user requesting execution

        Returns:
            ValidationResult with per-check status
        """
        result = ValidationResult(action_id=action.id)

        # Check 1: Confidence threshold
        threshold = CONFIDENCE_THRESHOLDS.get(
            action.action_type, DEFAULT_CONFIDENCE_THRESHOLD
        )
        if action.confidence < threshold:
            result.confidence_ok = False
            result.is_valid = False
            result.errors.append(
                f"Confidence {action.confidence:.2f} below threshold {threshold:.2f} "
                f"for {action.action_type.value}"
            )

        # Check 2: Evidence presence
        if not action.evidence_refs or len(action.evidence_refs) == 0:
            # Non-critical actions may pass with warning
            if action.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
                result.evidence_ok = False
                result.is_valid = False
                result.errors.append(
                    f"Missing evidence references for {action.risk_level.value} risk action "
                    f"{action.action_type.value}"
                )
            else:
                result.evidence_ok = True
                result.warnings.append(
                    f"No evidence references provided for {action.action_type.value}"
                )

        # Check 3: Reasoning presence
        if not action.reasoning or not action.reasoning.strip():
            result.is_valid = False
            result.errors.append(
                f"Missing reasoning for action {action.action_type.value}"
            )

        # Check 4: Target validity
        if not self._validate_target(action.target):
            result.target_valid = False
            result.is_valid = False
            result.errors.append(f"Invalid or empty target: '{action.target}'")

        # Check 5: Duplicate check
        if existing_actions:
            if self._is_duplicate(action, existing_actions):
                result.not_duplicate = False
                result.warnings.append(
                    f"Action {action.action_type.value} on '{action.target}' "
                    f"appears to be a duplicate of an existing action"
                )

        # Check 6: Permission check
        if user_role:
            if not self._check_permission(action, user_role):
                result.permission_ok = False
                result.is_valid = False
                result.errors.append(
                    f"Role '{user_role}' lacks permission for {action.action_type.value}"
                )

        # Check 7: Approval requirement
        result.approval_required = action.requires_approval

        return result

    def validate_all(
        self,
        actions: List[ResponseAction],
        user_role: Optional[str] = None,
    ) -> List[ValidationResult]:
        """
        Validate a list of actions.

        Returns list of ValidationResult objects, one per action.
        """
        return [self.validate(action, actions, user_role) for action in actions]

    # ══════════════════════════════════════════════════════════════
    #  VALIDATION CHECKS
    # ══════════════════════════════════════════════════════════════

    def _validate_target(self, target: str) -> bool:
        """Check that a target is minimally valid."""
        if not target or not target.strip():
            return False
        if len(target) > 1024:
            return False
        return True

    def _is_duplicate(
        self, action: ResponseAction, existing: List[ResponseAction],
    ) -> bool:
        """Check if an action duplicates an existing one."""
        for existing_action in existing:
            if existing_action.id == action.id:
                continue
            if (existing_action.action_type == action.action_type
                    and existing_action.target == action.target):
                return True
        return False

    def _check_permission(self, action: ResponseAction, role: str) -> bool:
        """Check if a role has permission to execute this action type.

        Uses the existing RBAC permission system.
        """
        from src.services.enterprise_soc.rbac import has_permission, Permission

        # Map action categories to permissions
        category_to_permission = {
            "block": Permission.IOC_CREATE,
            "identity": Permission.CASE_UPDATE,
            "endpoint": Permission.CASE_UPDATE,
            "email": Permission.CASE_UPDATE,
            "network": Permission.IOC_CREATE,
            "notify": Permission.ASSISTANT_ASK,
            "investigate": Permission.CASE_CREATE,
            "document": Permission.CASE_UPDATE,
        }

        perm = category_to_permission.get(action.category.value)
        if perm:
            return has_permission(role, perm)

        return has_permission(role, Permission.IOC_CREATE)
