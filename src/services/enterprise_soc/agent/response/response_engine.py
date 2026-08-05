"""
PhishGuard AI – Autonomous Response Engine
============================================
Phase 12.4: Orchestrates the complete SOAR response pipeline.

Pipeline:
  SecurityReasoningReport
    → ResponsePlanner (recommendation → actions)
    → ActionValidator (pre-flight checks)
    → ApprovalManager (role-based approval routing)
    → PlaybookExecutor (action execution)
    → RollbackManager (reversal capability)
    → ResponseMemory (persistent storage)

Supports full pipeline and individual step execution.

Phase 12.4 Hardening:
  - Audit events emitted at every pipeline stage
  - RBAC permission checks integrated
  - Evidence validation required for high/critical risk actions
"""

from __future__ import annotations

import logging
import time
from typing import Any, Callable, Dict, List, Optional
from datetime import datetime, timezone

from src.services.enterprise_soc.agent.response.response_models import (
    ResponseAction,
    ResponseActionType,
    ResponsePlan,
    ApprovalRecord,
    ExecutionReport,
    ActionStatus,
    RiskLevel,
)
from src.services.enterprise_soc.agent.response.response_planner import (
    ResponsePlanner,
)
from src.services.enterprise_soc.agent.response.action_validator import (
    ActionValidator,
    ValidationResult,
)
from src.services.enterprise_soc.agent.response.approval_manager import (
    ApprovalManager,
)
from src.services.enterprise_soc.agent.response.playbook_executor import (
    PlaybookExecutor,
)
from src.services.enterprise_soc.agent.response.rollback_manager import (
    RollbackManager,
)
from src.services.enterprise_soc.agent.response.response_memory import (
    ResponseMemory,
)
from src.services.enterprise_soc.agent.reasoning.reasoning_models import (
    SecurityReasoningReport,
)

logger = logging.getLogger(__name__)


class AutonomousResponseEngine:
    """
    Autonomous Response Engine — orchestrates the complete SOAR pipeline.

    Takes a SecurityReasonningReport and:
      1. Plans response actions
      2. Validates actions
      3. Routes through approvals
      4. Executes approved actions
      5. Enables rollback
      6. Stores everything in memory

    Security: The engine NEVER executes destructive actions without
    approval. It only plans, validates, and recommends.

    Phase 12.4 Hardening:
      - Optional EventBus integration for audit events
      - RBAC-backed approval flow
      - Evidence validation for high/critical risk actions
      - PHISHING_RESPONSE and MALWARE_RESPONSE playbook support
    """

    def __init__(
        self,
        playbook_engine: Optional[Any] = None,
        incident_response_engine: Optional[Any] = None,
        event_bus: Optional[Any] = None,
    ) -> None:
        self.planner = ResponsePlanner()
        self.validator = ActionValidator()
        self.approval_manager = ApprovalManager(event_bus=event_bus)
        self.executor = PlaybookExecutor(
            playbook_engine=playbook_engine,
            incident_response_engine=incident_response_engine,
            event_bus=event_bus,
        )
        self.rollback_manager = RollbackManager(event_bus=event_bus)
        self.memory = ResponseMemory()
        self._event_bus = event_bus

        # Emit plan creation event if event bus available
        self._publish_event: Optional[Callable] = None
        if event_bus is not None:
            from src.services.enterprise_soc.event_bus import EventType
            self._publish_event = lambda et, **kw: event_bus.publish(
                et, source="response_engine", data=kw,
            )

        logger.info("AutonomousResponseEngine initialized" + (" with audit" if event_bus else ""))

    # ══════════════════════════════════════════════════════════════
    #  FULL PIPELINE
    # ══════════════════════════════════════════════════════════════

    def respond(
        self,
        reasoning_report: SecurityReasoningReport,
    ) -> Dict[str, Any]:
        """
        Run the complete response pipeline.

        Steps:
          1. Plan actions from reasoning report
          2. Validate all actions
          3. Route through approvals
          4. Execute approved actions
          5. Enable rollback
          6. Store results
          7. Return full response report
        """
        start_time = time.time()

        # Step 1: Plan
        actions = self.planner.plan(reasoning_report)
        risk_score = self._calculate_risk_score(reasoning_report)

        plan = ResponsePlan(
            reasoning_id=reasoning_report.reasoning_id,
            investigation_id=reasoning_report.investigation_id,
            actions=actions,
            risk_score=risk_score,
            risk_level=self._risk_to_level(risk_score),
            summary=f"Response plan with {len(actions)} actions",
        )

        # Emit plan creation audit event
        self._emit_audit("CREATED", plan)

        # Step 2: Validate
        validation_results = self.validator.validate_all(actions)
        self._apply_validation(plan, validation_results)

        # Step 3: Approvals
        self.approval_manager.determine_approval_requirements(plan)

        # Step 4: Execute approved actions
        execution_report = self.executor.execute_plan(plan)

        # Step 5: Track rollback availability
        rollback_actions = self.rollback_manager.get_rollbackable_actions(plan)

        # Step 6: Store
        self.memory.store_plan(plan)
        self.memory.store_execution(execution_report)

        # Emit plan completion audit
        if plan.status in ("completed", "partially_completed", "failed"):
            self._emit_audit("COMPLETED", plan, status=plan.status)

        elapsed_ms = (time.time() - start_time) * 1000

        return self._build_response(plan, execution_report, validation_results, elapsed_ms)

    # ══════════════════════════════════════════════════════════════
    #  INDIVIDUAL STEPS
    # ══════════════════════════════════════════════════════════════

    def plan_response(
        self, reasoning_report: SecurityReasoningReport,
    ) -> ResponsePlan:
        """Step 1 only: Plan actions from a reasoning report."""
        actions = self.planner.plan(reasoning_report)
        risk_score = self._calculate_risk_score(reasoning_report)

        plan = ResponsePlan(
            reasoning_id=reasoning_report.reasoning_id,
            investigation_id=reasoning_report.investigation_id,
            actions=actions,
            risk_score=risk_score,
            risk_level=self._risk_to_level(risk_score),
            summary=f"Response plan with {len(actions)} actions",
        )

        self.memory.store_plan(plan)
        return plan

    def validate_plan(self, plan: ResponsePlan) -> List[ValidationResult]:
        """Step 2 only: Validate all actions in a plan."""
        return self.validator.validate_all(plan.actions)

    def process_approvals(self, plan: ResponsePlan) -> Dict[str, str]:
        """Step 3 only: Determine approval requirements."""
        return self.approval_manager.determine_approval_requirements(plan)

    def execute_plan(self, plan: ResponsePlan) -> ExecutionReport:
        """Step 4 only: Execute approved actions."""
        return self.executor.execute_plan(plan)

    # ══════════════════════════════════════════════════════════════
    #  APPROVAL & ROLLBACK HELPERS
    # ══════════════════════════════════════════════════════════════

    def approve_action(
        self, plan_id: str, action_id: str,
        approver_role: str, reason: str = "",
    ) -> Optional[ApprovalRecord]:
        """Approve a specific action in a plan."""
        plan = self.memory.get_plan(plan_id)
        if not plan:
            logger.warning("Plan not found: %s", plan_id)
            return None

        action = next((a for a in plan.actions if a.id == action_id), None)
        if not action:
            logger.warning("Action not found: %s in plan %s", action_id, plan_id)
            return None

        record = self.approval_manager.approve_action(action, approver_role, reason)
        self.memory.store_approval(record)
        return record

    def rollback_plan(self, plan_id: str) -> List[ResponseAction]:
        """Rollback all completed actions in a plan."""
        plan = self.memory.get_plan(plan_id)
        if not plan:
            logger.warning("Plan not found for rollback: %s", plan_id)
            return []

        return self.rollback_manager.rollback_plan(plan)

    # ══════════════════════════════════════════════════════════════
    #  STATUS & REPORTING
    # ══════════════════════════════════════════════════════════════

    def get_status(self, plan_id: str) -> Optional[Dict[str, Any]]:
        """Get the status of a response plan."""
        plan = self.memory.get_plan(plan_id)
        if not plan:
            return None

        return {
            "plan_id": plan.id,
            "status": plan.status,
            "risk_level": plan.risk_level.value,
            "risk_score": plan.risk_score,
            "action_count": len(plan.actions),
            "approval_summary": self.approval_manager.get_approval_summary(plan),
            "created_at": plan.created_at,
            "updated_at": plan.updated_at,
        }

    def get_response_report(self, plan_id: str) -> Optional[Dict[str, Any]]:
        """Get a complete response report."""
        plan = self.memory.get_plan(plan_id)
        if not plan:
            return None

        executions = self.memory.list_executions(response_id=plan_id, limit=1)
        execution = executions[0] if executions else None

        approvals = self.memory.get_approvals_for_plan(plan_id)

        return {
            "plan": plan.to_dict(),
            "execution": execution.to_dict() if execution else None,
            "approvals": [a.to_dict() for a in approvals],
            "rollback_summary": self.rollback_manager.get_summary(),
        }

    def list_plans(
        self, status: Optional[str] = None, limit: int = 50,
    ) -> List[Dict[str, Any]]:
        plans = self.memory.list_plans(status=status, limit=limit)
        return [p.to_dict() for p in plans]

    # ══════════════════════════════════════════════════════════════
    #  INTERNAL
    # ══════════════════════════════════════════════════════════════

    def _calculate_risk_score(
        self, report: SecurityReasoningReport,
    ) -> float:
        """Calculate overall risk score from a reasoning report."""
        score = 0.0

        if report.threat_analysis:
            severity_map = {"low": 0.2, "medium": 0.5, "high": 0.8, "critical": 1.0}
            severity_value = report.threat_analysis.severity
            if isinstance(severity_value, str):
                severity_score = severity_map.get(severity_value.lower(), 0.5)
            else:
                severity_score = severity_map.get(severity_value.value, 0.5)
            score += severity_score * 40  # 40% weight

        if report.confidence:
            score += report.confidence * 30  # 30% weight

        if report.attack_classification:
            score += 0.3 * 30  # 30% weight for classified attacks

        return min(score, 100.0)

    def _risk_to_level(self, score: float) -> RiskLevel:
        if score >= 90:
            return RiskLevel.CRITICAL
        elif score >= 70:
            return RiskLevel.HIGH
        elif score >= 40:
            return RiskLevel.MEDIUM
        return RiskLevel.LOW

    def _apply_validation(
        self, plan: ResponsePlan, results: List[ValidationResult],
    ) -> None:
        """Apply validation results to plan actions."""
        result_map = {r.action_id: r for r in results}
        for action in plan.actions:
            result = result_map.get(action.id)
            if result:
                if not result.is_valid:
                    action.status = ActionStatus.FAILED
                elif not result.confidence_ok:
                    action.status = ActionStatus.PENDING

    def _emit_audit(
        self,
        event_name: str,
        plan: ResponsePlan,
        status: Optional[str] = None,
    ) -> None:
        """Emit an audit event for the response plan lifecycle."""
        if not self._publish_event:
            return
        try:
            from src.services.enterprise_soc.event_bus import EventType

            if event_name == "CREATED":
                self._publish_event(
                    EventType.RESPONSE_PLAN_CREATED,
                    plan_id=plan.id,
                    reasoning_id=plan.reasoning_id,
                    investigation_id=plan.investigation_id,
                    action_count=len(plan.actions),
                    risk_level=plan.risk_level.value,
                    risk_score=plan.risk_score,
                )
            elif event_name == "COMPLETED":
                self._publish_event(
                    EventType.RESPONSE_PLAN_COMPLETED,
                    plan_id=plan.id,
                    status=status or plan.status,
                    action_count=len(plan.actions),
                    risk_level=plan.risk_level.value,
                )
        except Exception as e:
            logger.warning("Failed to emit plan audit event: %s", e)

    def _build_response(
        self, plan: ResponsePlan, execution: ExecutionReport,
        validation: List[ValidationResult], elapsed_ms: float,
    ) -> Dict[str, Any]:
        """Build the final response dictionary."""
        return {
            "response_id": plan.id,
            "reasoning_id": plan.reasoning_id,
            "investigation_id": plan.investigation_id,
            "status": plan.status,
            "risk_score": plan.risk_score,
            "risk_level": plan.risk_level.value,
            "action_count": len(plan.actions),
            "actions": [a.to_dict() for a in plan.actions],
            "validation": [v.to_dict() for v in validation],
            "execution": execution.to_dict(),
            "rollback_available": execution.rollback_available,
            "approval_summary": self.approval_manager.get_approval_summary(plan),
            "execution_time_ms": round(elapsed_ms, 1),
        }
