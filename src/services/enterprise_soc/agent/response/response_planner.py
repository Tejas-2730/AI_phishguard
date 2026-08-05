"""
PhishGuard AI – Response Planner
===================================
Phase 12.4: Converts AI recommendations from the Reasoning Engine
into executable ResponseAction objects with validation metadata.

Maps:
  - RecommendationPriority → ResponsePriority/RiskLevel
  - RecommendationCategory → ResponseActionType
  - Template reasoning → Action reasoning with evidence references
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.response.response_models import (
    ResponseAction,
    ResponseActionType,
    ResponseActionCategory,
    ResponsePriority,
    ActionStatus,
    RiskLevel,
    ROLLBACK_MAP,
    ACTION_CATEGORY_MAP,
)
from src.services.enterprise_soc.agent.reasoning.reasoning_models import (
    Recommendation,
    RecommendationPriority,
    RecommendationCategory,
    SecurityReasoningReport,
)

logger = logging.getLogger(__name__)

# ── Recommendation → Action Mapping ───────────────────────────────

RECOMMENDATION_TO_ACTION: Dict[str, ResponseActionType] = {
    "block": ResponseActionType.BLOCK_DOMAIN,
    "block_domain": ResponseActionType.BLOCK_DOMAIN,
    "block_ip": ResponseActionType.BLOCK_IP,
    "block_hash": ResponseActionType.BLOCK_HASH,
    "password_reset": ResponseActionType.FORCE_PASSWORD_RESET,
    "disable_account": ResponseActionType.DISABLE_ACCOUNT,
    "isolate": ResponseActionType.ISOLATE_HOST,
    "isolate_host": ResponseActionType.ISOLATE_HOST,
    "quarantine": ResponseActionType.QUARANTINE_EMAIL,
    "quarantine_email": ResponseActionType.QUARANTINE_EMAIL,
    "notify": ResponseActionType.NOTIFY_ANALYST,
    "notify_analyst": ResponseActionType.NOTIFY_ANALYST,
    "notify_manager": ResponseActionType.NOTIFY_MANAGER,
    "escalate": ResponseActionType.ESCALATE_INCIDENT,
    "investigate": ResponseActionType.ESCALATE_INCIDENT,
    "create_case": ResponseActionType.CREATE_CASE,
    "monitor": ResponseActionType.ESCALATE_INCIDENT,
    "remediate": ResponseActionType.DOCUMENT_FINDINGS,
}

# Priority mapping from recommendation to response
PRIORITY_TO_RISK: Dict[RecommendationPriority, RiskLevel] = {
    RecommendationPriority.IMMEDIATE: RiskLevel.CRITICAL,
    RecommendationPriority.INVESTIGATION: RiskLevel.HIGH,
    RecommendationPriority.LONG_TERM: RiskLevel.MEDIUM,
}

PRIORITY_TO_RESPONSE_PRIORITY: Dict[RecommendationPriority, ResponsePriority] = {
    RecommendationPriority.IMMEDIATE: ResponsePriority.IMMEDIATE,
    RecommendationPriority.INVESTIGATION: ResponsePriority.HIGH,
    RecommendationPriority.LONG_TERM: ResponsePriority.MEDIUM,
}


class ResponsePlanner:
    """
    Response Planner — converts AI recommendations into executable actions.

    Pipeline:
      1. Analyze each recommendation for action type, target, priority
      2. Map to appropriate ResponseActionType
      3. Assign risk level and approval requirements
      4. Link rollback actions
      5. Return list of validated ResponseAction objects
    """

    def __init__(self) -> None:
        logger.info("ResponsePlanner initialized")

    # ══════════════════════════════════════════════════════════════
    #  MAIN PLANNING
    # ══════════════════════════════════════════════════════════════

    def plan(
        self,
        reasoning_report: SecurityReasoningReport,
    ) -> List[ResponseAction]:
        """
        Generate a list of response actions from a reasoning report.

        Processes each recommendation and extracts:
        - Action type from recommendation text keywords
        - Target from evidence or root cause
        - Priority/risk from recommendation priority
        - Rollback action from ROLLBACK_MAP
        - Approval requirement based on risk level
        """
        actions: List[ResponseAction] = []

        for rec in reasoning_report.recommendations:
            action = self._convert_recommendation(rec, reasoning_report)
            if action:
                actions.append(action)

        # If no actions could be mapped, create a default escalate action
        if not actions:
            actions.append(self._create_default_action(reasoning_report))

        return actions

    # ══════════════════════════════════════════════════════════════
    #  CONVERSION
    # ══════════════════════════════════════════════════════════════

    def _convert_recommendation(
        self,
        rec: Recommendation,
        report: SecurityReasoningReport,
    ) -> Optional[ResponseAction]:
        """Convert a single recommendation to a response action."""
        # Determine action type from recommendation text
        action_type = self._extract_action_type(rec)
        if not action_type:
            logger.debug("Could not map recommendation to action: %s", rec.action[:50])
            return None

        # Extract target from recommendation or investigation data
        target = self._extract_target(action_type, rec, report)

        # Map priority
        response_priority = PRIORITY_TO_RESPONSE_PRIORITY.get(
            rec.priority, ResponsePriority.MEDIUM
        )
        risk_level = PRIORITY_TO_RISK.get(rec.priority, RiskLevel.MEDIUM)

        # Determine approval requirement
        requires_approval = self._requires_approval(action_type, risk_level)

        # Get rollback action
        rollback_action = ROLLBACK_MAP.get(action_type)

        # Build evidence refs
        evidence_refs = rec.evidence[:3] if rec.evidence else []

        return ResponseAction(
            action_type=action_type,
            target=target,
            priority=response_priority,
            category=ACTION_CATEGORY_MAP.get(action_type, ResponseActionCategory.NOTIFY),
            reasoning=rec.reasoning or rec.action,
            confidence=report.confidence if report.confidence else 0.5,
            evidence_refs=evidence_refs,
            risk_level=risk_level,
            requires_approval=requires_approval,
            rollback_action=rollback_action,
        )

    # ══════════════════════════════════════════════════════════════
    #  EXTRACTION HELPERS
    # ══════════════════════════════════════════════════════════════

    def _extract_action_type(self, rec: Recommendation) -> Optional[ResponseActionType]:
        """Extract the best matching action type from a recommendation."""
        action_lower = rec.action.lower()

        # Check for IP-specific keywords first (before generic "block")
        if "ip" in action_lower and ("block" in action_lower or "associated" in action_lower):
            return ResponseActionType.BLOCK_IP

        # Try direct keyword matching
        for keyword, action_type in RECOMMENDATION_TO_ACTION.items():
            if keyword in action_lower:
                return action_type

        # Try category-based matching
        if rec.category:
            cat_lower = rec.category.value.lower()
            if "block" in cat_lower:
                return ResponseActionType.BLOCK_DOMAIN
            elif "notify" in cat_lower:
                return ResponseActionType.NOTIFY_ANALYST
            elif "remediate" in cat_lower:
                return ResponseActionType.DOCUMENT_FINDINGS
            elif "investigate" in cat_lower:
                return ResponseActionType.ESCALATE_INCIDENT
            elif "monitor" in cat_lower:
                return ResponseActionType.ESCALATE_INCIDENT

        # Fallback
        return ResponseActionType.NOTIFY_ANALYST

    def _extract_target(
        self,
        action_type: ResponseActionType,
        rec: Recommendation,
        report: SecurityReasoningReport,
    ) -> str:
        """Extract the target for an action from available context."""
        # Try evidence refs first
        if rec.evidence:
            return rec.evidence[0]

        # Try threat analysis data
        if report.threat_analysis:
            ta = report.threat_analysis
            if ta.attacker_goal:
                return ta.attacker_goal

        # Default
        return "unknown"

    def _requires_approval(
        self, action_type: ResponseActionType, risk_level: RiskLevel,
    ) -> bool:
        """Determine if an action requires approval."""
        # Destructive actions always require approval
        destructive_actions = {
            ResponseActionType.BLOCK_DOMAIN,
            ResponseActionType.BLOCK_IP,
            ResponseActionType.BLOCK_HASH,
            ResponseActionType.DISABLE_ACCOUNT,
            ResponseActionType.ISOLATE_HOST,
            ResponseActionType.KILL_PROCESS,
            ResponseActionType.QUARANTINE_EMAIL,
            ResponseActionType.ADD_TO_BLACKLIST,
            ResponseActionType.FORCE_PASSWORD_RESET,
        }

        if action_type in destructive_actions:
            return True

        # Auto-approve low risk
        if risk_level == RiskLevel.LOW:
            return False

        return True

    def _create_default_action(
        self, report: SecurityReasoningReport,
    ) -> ResponseAction:
        """Create a default escalate action when no specific mapping exists."""
        return ResponseAction(
            action_type=ResponseActionType.ESCALATE_INCIDENT,
            target=report.investigation_id,
            priority=ResponsePriority.MEDIUM,
            category=ResponseActionCategory.INVESTIGATE,
            reasoning="AI generated recommendations that could not be automatically mapped to specific actions. Manual review required.",
            confidence=0.5,
            risk_level=RiskLevel.MEDIUM,
            requires_approval=True,
        )
