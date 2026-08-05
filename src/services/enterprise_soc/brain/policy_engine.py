"""
PhishGuard AI – SOC Brain Policy Engine
==========================================
Phase 16: Policy-as-Code engine for the SOC Brain.

Supports:
  - Allow / Deny rules
  - Maximum automation level
  - Approval gates
  - Executive approval requirements
  - Emergency mode
  - Maintenance mode
  - Risk tolerance
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional, Tuple

from src.services.enterprise_soc.brain.brain_models import (
    BrainDecisionType,
    BrainPriority,
    PriorityScores,
    BrainPolicy,
)

logger = logging.getLogger(__name__)


class PolicyEngine:
    """
    Policy Engine — Policy-as-Code for the SOC Brain.

    Policies are evaluated in order of priority. Each policy contains
    rules that can allow, deny, or modify decisions based on context.
    """

    def __init__(self) -> None:
        self._policies: Dict[str, BrainPolicy] = {}
        self._emergency_mode: bool = False
        self._maintenance_mode: bool = False
        self._default_max_automation: str = "full"  # full, partial, manual
        self._executive_approval_threshold: float = 0.95
        self._risk_tolerance: float = 0.7

        # Create default policies
        self._create_default_policies()
        logger.info("PolicyEngine initialized with %d policies", len(self._policies))

    # ════════════════════════════════════════════════════════════════════════
    #  Policy Evaluation
    # ════════════════════════════════════════════════════════════════════════

    def apply_policies(
        self,
        decision_type: BrainDecisionType,
        context: Dict[str, Any],
        priority_scores: PriorityScores,
        confidence: float,
    ) -> Tuple[BrainDecisionType, BrainPriority, bool]:
        """
        Apply all enabled policies to a decision.

        Args:
            decision_type: Proposed decision type
            context: Full decision context
            priority_scores: Calculated priority scores
            confidence: Calibrated confidence score

        Returns:
            Tuple of (modified_decision_type, modified_priority, requires_approval)
        """
        modified_type = decision_type
        modified_priority = self._priority_from_score(priority_scores.global_priority)
        requires_approval = False

        # Check emergency mode
        if self._emergency_mode:
            modified_type = self._apply_emergency_mode(modified_type, context)
            requires_approval = self._check_emergency_approval(modified_type, context)
        else:
            requires_approval = self._check_approval_required(
                modified_type, confidence, priority_scores,
            )

        # Check maintenance mode
        if self._maintenance_mode:
            modified_type = self._apply_maintenance_mode(modified_type, context)

        # Evaluate policies in priority order
        sorted_policies = sorted(
            [p for p in self._policies.values() if p.enabled],
            key=lambda p: p.priority,
        )

        for policy in sorted_policies:
            for rule in policy.rules:
                try:
                    rule_decision_type = rule.get("decision_type", "")
                    if rule_decision_type and rule_decision_type != modified_type.value:
                        continue

                    condition = rule.get("condition", {})
                    if self._evaluate_condition(condition, context, priority_scores, confidence):
                        action = rule.get("action", "allow")
                        if action == "deny":
                            # Deny: override to monitor with explanation
                            modified_type = BrainDecisionType.MONITOR
                            context["_policy_hit"] = f"Denied by policy: {policy.policy_name}"
                            requires_approval = True
                            logger.info(
                                "Policy '%s' denied decision type %s",
                                policy.policy_name, decision_type.value,
                            )
                        elif action == "override":
                            override_to = rule.get("override_to", "monitor")
                            try:
                                modified_type = BrainDecisionType(override_to)
                                context["_policy_hit"] = f"Overridden by policy: {policy.policy_name}"
                                logger.info(
                                    "Policy '%s' overrode decision to %s",
                                    policy.policy_name, override_to,
                                )
                            except ValueError:
                                pass
                        elif action == "require_approval":
                            requires_approval = True
                            context["_policy_hit"] = f"Approval required by: {policy.policy_name}"

                except Exception as e:
                    logger.warning("Policy rule evaluation error: %s", e)

        return modified_type, modified_priority, requires_approval

    def _evaluate_condition(
        self,
        condition: Dict[str, Any],
        context: Dict[str, Any],
        priority_scores: PriorityScores,
        confidence: float,
    ) -> bool:
        """Evaluate a policy condition against the current context."""
        if not condition:
            return True

        # Risk score condition
        if "min_risk" in condition:
            if context.get("risk_score", 0) < condition["min_risk"]:
                return False

        # Confidence condition
        if "min_confidence" in condition:
            if confidence < condition["min_confidence"]:
                return False
        if "max_confidence" in condition:
            if confidence > condition["max_confidence"]:
                return False

        # Priority condition
        if "min_priority" in condition:
            if priority_scores.global_priority < condition["min_priority"]:
                return False

        # Business criticality condition
        if "min_business_criticality" in condition:
            if context.get("business_criticality", 0) < condition["min_business_criticality"]:
                return False

        # Severity condition
        if "severity" in condition:
            target_levels = condition["severity"]
            if isinstance(target_levels, list):
                if context.get("severity", "") not in target_levels:
                    return False
            elif context.get("severity", "") != target_levels:
                return False

        # Has threat actor
        if condition.get("has_threat_actor", False) and not context.get("has_threat_actor", False):
            return False

        # Has campaign
        if condition.get("has_campaign", False) and not context.get("has_campaign", False):
            return False

        # Is active attack
        if condition.get("is_active_attack", False) and not context.get("is_active_attack", False):
            return False

        return True

    # ════════════════════════════════════════════════════════════════════════
    #  Mode Handling
    # ════════════════════════════════════════════════════════════════════════

    def _apply_emergency_mode(
        self, decision_type: BrainDecisionType, context: Dict[str, Any],
    ) -> BrainDecisionType:
        """In emergency mode, only critical actions are allowed."""
        risk_score = context.get("risk_score", 0)
        if risk_score >= 90:
            return decision_type
        if decision_type in (BrainDecisionType.CONTAIN, BrainDecisionType.BLOCK):
            return decision_type
        if decision_type == BrainDecisionType.ESCALATE:
            return decision_type
        # Downgrade non-critical decisions
        return BrainDecisionType.NOTIFY

    def _apply_maintenance_mode(
        self, decision_type: BrainDecisionType, context: Dict[str, Any],
    ) -> BrainDecisionType:
        """In maintenance mode, only monitoring and notification are allowed."""
        if decision_type in (BrainDecisionType.MONITOR, BrainDecisionType.NOTIFY, BrainDecisionType.IGNORE):
            return decision_type
        return BrainDecisionType.MONITOR

    def _check_approval_required(
        self,
        decision_type: BrainDecisionType,
        confidence: float,
        priority_scores: PriorityScores,
    ) -> bool:
        """Check if a decision requires approval based on policies."""
        # High-risk decisions always require approval
        if decision_type in (BrainDecisionType.CONTAIN, BrainDecisionType.BLOCK):
            if priority_scores.global_priority >= self._executive_approval_threshold:
                return True
            if confidence < 0.8:
                return True

        # Escalation with low confidence requires approval
        if decision_type == BrainDecisionType.ESCALATE and confidence < 0.6:
            return True

        # Very high priority decisions require approval
        if priority_scores.global_priority >= self._executive_approval_threshold:
            return True

        return False

    def _check_emergency_approval(
        self, decision_type: BrainDecisionType, context: Dict[str, Any],
    ) -> bool:
        """In emergency mode, destructive actions require executive approval."""
        if decision_type in (BrainDecisionType.CONTAIN, BrainDecisionType.BLOCK):
            return True
        return False

    # ════════════════════════════════════════════════════════════════════════
    #  Policy Management
    # ════════════════════════════════════════════════════════════════════════

    def add_policy(self, policy: BrainPolicy) -> bool:
        """Add or update a policy."""
        self._policies[policy.policy_id] = policy
        logger.info("Policy added: %s (type=%s, priority=%d)", policy.policy_name, policy.policy_type, policy.priority)
        return True

    def remove_policy(self, policy_id: str) -> bool:
        """Remove a policy by ID."""
        if policy_id in self._policies:
            del self._policies[policy_id]
            return True
        return False

    def enable_policy(self, policy_id: str) -> bool:
        """Enable a policy."""
        policy = self._policies.get(policy_id)
        if not policy:
            return False
        policy.enabled = True
        return True

    def disable_policy(self, policy_id: str) -> bool:
        """Disable a policy."""
        policy = self._policies.get(policy_id)
        if not policy:
            return False
        policy.enabled = False
        return True

    def get_policies(
        self,
        policy_type: Optional[str] = None,
        enabled_only: bool = False,
    ) -> List[BrainPolicy]:
        """Get all policies with optional filtering."""
        policies = list(self._policies.values())
        if policy_type:
            policies = [p for p in policies if p.policy_type == policy_type]
        if enabled_only:
            policies = [p for p in policies if p.enabled]
        policies.sort(key=lambda p: p.priority)
        return policies

    def get_policy(self, policy_id: str) -> Optional[BrainPolicy]:
        return self._policies.get(policy_id)

    # ════════════════════════════════════════════════════════════════════════
    #  Mode Management
    # ════════════════════════════════════════════════════════════════════════

    def set_emergency_mode(self, enabled: bool = True) -> None:
        """Enable or disable emergency mode."""
        self._emergency_mode = enabled
        logger.info("Emergency mode %s", "enabled" if enabled else "disabled")

    def set_maintenance_mode(self, enabled: bool = True) -> None:
        """Enable or disable maintenance mode."""
        self._maintenance_mode = enabled
        logger.info("Maintenance mode %s", "enabled" if enabled else "disabled")

    def set_risk_tolerance(self, tolerance: float) -> None:
        """Set risk tolerance level (0-1)."""
        self._risk_tolerance = max(0.0, min(1.0, tolerance))
        logger.info("Risk tolerance set to %.2f", self._risk_tolerance)

    def get_mode_status(self) -> Dict[str, Any]:
        """Get current mode and automation settings."""
        return {
            "emergency_mode": self._emergency_mode,
            "maintenance_mode": self._maintenance_mode,
            "default_max_automation": self._default_max_automation,
            "executive_approval_threshold": self._executive_approval_threshold,
            "risk_tolerance": self._risk_tolerance,
        }

    # ════════════════════════════════════════════════════════════════════════
    #  Default Policies
    # ════════════════════════════════════════════════════════════════════════

    def _create_default_policies(self) -> None:
        """Create default policies for common scenarios."""
        # 1. Critical severity requires approval for destructive actions
        self.add_policy(BrainPolicy(
            policy_name="Critical Severity Approval",
            description="Contain/Block actions on critical severity incidents require approval",
            policy_type="approval",
            rules=[{
                "condition": {"severity": "critical"},
                "action": "require_approval",
            }],
            priority=10,
        ))

        # 2. Low confidence prevents destructive actions
        self.add_policy(BrainPolicy(
            policy_name="Low Confidence Protection",
            description="Prevent destructive actions when confidence is low",
            policy_type="automation",
            rules=[{
                "condition": {"min_confidence": 0.0, "max_confidence": 0.6},
                "decision_type": "block",
                "action": "deny",
            }],
            priority=20,
        ))

        # 3. Executive approval for very high risk
        self.add_policy(BrainPolicy(
            policy_name="Executive Approval Gate",
            description="Require executive approval for global priority > 0.9",
            policy_type="approval",
            rules=[{
                "condition": {"min_priority": 0.9},
                "action": "require_approval",
            }],
            priority=30,
        ))

        # 4. Active attack override to contain
        self.add_policy(BrainPolicy(
            policy_name="Active Attack Response",
            description="Override to contain if active attack detected with high confidence",
            policy_type="escalation",
            rules=[{
                "condition": {"is_active_attack": True, "min_confidence": 0.7},
                "action": "override",
                "override_to": "contain",
            }],
            priority=5,
        ))

    def _priority_from_score(self, score: float) -> BrainPriority:
        """Convert a numerical priority score to BrainPriority enum."""
        if score >= 0.9:
            return BrainPriority.CRITICAL
        elif score >= 0.7:
            return BrainPriority.HIGH
        elif score >= 0.4:
            return BrainPriority.MEDIUM
        elif score >= 0.2:
            return BrainPriority.LOW
        return BrainPriority.INFO
