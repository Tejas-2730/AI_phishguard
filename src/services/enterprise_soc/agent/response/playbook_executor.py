"""
PhishGuard AI – Playbook Executor
===================================
Phase 12.4 Final: Executes validated & approved response actions.

Integrates:
  - PlaybookEngine: Registers and executes real PHISHING/MALWARE/RANSOMWARE playbooks
  - IncidentResponseEngine: Creates ResponseWorkflows with full lifecycle tracking

Each action execution:
  validate → register playbook → create incident workflow → execute steps → report

Phase 12.4 Hardening:
  - PHISHING_RESPONSE: Block domain → Search similar → Identify victims → Create case → Report
  - MALWARE_RESPONSE: Isolate host → Collect evidence → Endpoint scan → Memory capture → Report
  - RANSOMWARE_RESPONSE: Isolate host → Disable shares → Collect artifacts → Preserve evidence → Notify SOC
  - Emits PLAYBOOK_STARTED/COMPLETED/FAILED + INCIDENT_CREATED/UPDATED audit events
  - Creates IncidentResponseWorkflow for every execution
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
    ExecutionReport,
    ExecutionStep,
    ActionStatus,
    ROLLBACK_MAP,
)
from src.services.enterprise_soc.security_connectors import (
    connector_registry,
    ConnectorAction,
    ConnectorExecutionResponse,
    ConnectorResult,
)


def await_find_and_execute(
    registry: Any,
    action: ConnectorAction,
    response_action: ResponseAction,
    user_role: str = "SYSTEM",
) -> Dict[str, ConnectorExecutionResponse]:
    """Helper to run async find_and_execute in sync context.

    Returns Dict[str, ConnectorExecutionResponse] — standardized format.
    No more special dict keys like "_permission_denied".
    Callers should check result.success on each entry.

    Args:
        registry: The security connector registry
        action: The connector action to execute
        response_action: The original response action (for target/params)
        user_role: The role to use for RBAC check. Defaults to "SYSTEM"
                   which bypasses RBAC (since actions were already approved
                   by the ApprovalManager earlier in the pipeline).
    """
    import asyncio
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        results = loop.run_until_complete(
            registry.find_and_execute(
                action=action,
                target=response_action.target,
                parameters={
                    "reasoning": response_action.reasoning,
                    "priority": response_action.priority.value,
                },
                check_permission=user_role != "SYSTEM",
                user_role=user_role,
            )
        )
        return results
    finally:
        loop.close()

logger = logging.getLogger(__name__)

# ── Playbook Name Constants ─────────────────────────────────────────────

PLAYBOOK_PHISHING = "PHISHING_RESPONSE"
PLAYBOOK_MALWARE = "MALWARE_RESPONSE"
PLAYBOOK_RANSOMWARE = "RANSOMWARE_RESPONSE"

# ── Action Type to Playbook Mapping ─────────────────────────────────────

ACTION_TO_PLAYBOOK: Dict[ResponseActionType, str] = {
    ResponseActionType.BLOCK_DOMAIN: PLAYBOOK_PHISHING,
    ResponseActionType.QUARANTINE_EMAIL: PLAYBOOK_PHISHING,
    ResponseActionType.ISOLATE_HOST: PLAYBOOK_MALWARE,
    ResponseActionType.BLOCK_IP: PLAYBOOK_MALWARE,
}

ACTION_TO_RANSOMWARE: Dict[ResponseActionType, str] = {
    ResponseActionType.ISOLATE_HOST: PLAYBOOK_RANSOMWARE,
    ResponseActionType.DISABLE_ACCOUNT: PLAYBOOK_RANSOMWARE,
}


class PlaybookExecutor:
    """
    Playbook Executor — executes validated & approved response actions.

    Integrates with PlaybookEngine for step execution and IncidentResponseEngine
    for lifecycle tracking. Registers playbooks on first use.

    Supported playbooks:
      - PHISHING_RESPONSE: Block domain → Search similar → Identify victims → Create case → Report
      - MALWARE_RESPONSE: Isolate host → Collect evidence → Endpoint scan → Memory capture → Report
      - RANSOMWARE_RESPONSE: Isolate host → Disable shares → Collect artifacts → Preserve evidence → Notify SOC
    """

    def __init__(
        self,
        playbook_engine: Optional[Any] = None,
        incident_response_engine: Optional[Any] = None,
        event_bus: Optional[Any] = None,
        security_connector_registry: Optional[Any] = None,
    ) -> None:
        self.playbook_engine = playbook_engine
        self.security_connectors = security_connector_registry
        self.incident_response_engine = incident_response_engine
        self._executions: Dict[str, ExecutionReport] = {}
        self._playbooks_registered: bool = False
        self._event_bus = event_bus
        self._publish_event: Optional[Callable] = None
        if event_bus is not None:
            from src.services.enterprise_soc.event_bus import EventType
            self._publish_event = lambda et, **kw: event_bus.publish(
                et, source="playbook_executor", data=kw,
            )
        parts = []
        if event_bus:
            parts.append("audit")
        if security_connector_registry:
            parts.append("security connectors")
        if incident_response_engine:
            parts.append("IncidentResponse")
        extras = f" with {', '.join(parts)}" if parts else ""
        logger.info("PlaybookExecutor initialized%s", extras)

    # ══════════════════════════════════════════════════════════════
    #  PLAYBOOK REGISTRATION
    # ══════════════════════════════════════════════════════════════

    def _ensure_playbooks_registered(self) -> None:
        """Register SOAR playbooks with PlaybookEngine if not already done."""
        if self._playbooks_registered or not self.playbook_engine:
            return

        from src.services.enterprise_soc.playbook_engine import PlaybookTrigger, PlaybookStep

        # ── PHISHING_RESPONSE ────────────────────────────────────
        phishing = self.playbook_engine.register_playbook(
            name=PLAYBOOK_PHISHING,
            description="Automated phishing response: block domain, search similar domains, "
                        "identify victims, create investigation case, generate report.",
            trigger=PlaybookTrigger.RISK_THRESHOLD,
            tags=["phishing", "soar", "automated"],
        )
        phishing.steps = [
            PlaybookStep(name="Block Domain",
                         step_type="recommend",
                         config={"action": "block_domain", "priority": "immediate"}),
            PlaybookStep(name="Search Similar Domains",
                         step_type="correlate",
                         config={"depth": "full"},
                         depends_on=["Block Domain"]),
            PlaybookStep(name="Identify Victims",
                         step_type="custom",
                         config={"action": "identify_users"},
                         depends_on=["Search Similar Domains"]),
            PlaybookStep(name="Create Investigation Case",
                         step_type="create_case",
                         config={"priority": "high"},
                         depends_on=["Identify Victims"]),
            PlaybookStep(name="Generate Report",
                         step_type="report",
                         config={"format": "incident"},
                         depends_on=["Create Investigation Case"]),
        ]

        # ── MALWARE_RESPONSE ─────────────────────────────────────
        malware = self.playbook_engine.register_playbook(
            name=PLAYBOOK_MALWARE,
            description="Automated malware response: isolate host, collect evidence, "
                        "scan endpoint, capture memory, generate report.",
            trigger=PlaybookTrigger.RISK_THRESHOLD,
            tags=["malware", "soar", "automated", "endpoint"],
        )
        malware.steps = [
            PlaybookStep(name="Isolate Host",
                         step_type="recommend",
                         config={"action": "isolate_host", "priority": "immediate"}),
            PlaybookStep(name="Collect Evidence",
                         step_type="collect_evidence",
                         config={"sources": ["filesystem", "registry", "network"]},
                         depends_on=["Isolate Host"]),
            PlaybookStep(name="Endpoint Scan",
                         step_type="custom",
                         config={"scan_type": "full", "depth": "deep"},
                         depends_on=["Collect Evidence"]),
            PlaybookStep(name="Memory Capture",
                         step_type="collect_evidence",
                         config={"sources": ["memory", "processes"]},
                         depends_on=["Endpoint Scan"]),
            PlaybookStep(name="Generate Report",
                         step_type="report",
                         config={"format": "forensics"},
                         depends_on=["Memory Capture"]),
        ]

        # ── RANSOMWARE_RESPONSE ──────────────────────────────────
        ransomware = self.playbook_engine.register_playbook(
            name=PLAYBOOK_RANSOMWARE,
            description="Automated ransomware response: isolate host, disable shares, "
                        "collect artifacts, preserve evidence, notify SOC manager.",
            trigger=PlaybookTrigger.RISK_THRESHOLD,
            tags=["ransomware", "soar", "automated", "critical"],
        )
        ransomware.steps = [
            PlaybookStep(name="Isolate Host",
                         step_type="recommend",
                         config={"action": "isolate_host", "priority": "immediate"}),
            PlaybookStep(name="Disable Shares",
                         step_type="recommend",
                         config={"action": "disable_shares", "priority": "immediate"},
                         depends_on=["Isolate Host"]),
            PlaybookStep(name="Collect Artifacts",
                         step_type="collect_evidence",
                         config={"sources": ["filesystem", "registry", "event_logs"]},
                         depends_on=["Disable Shares"]),
            PlaybookStep(name="Preserve Evidence",
                         step_type="custom",
                         config={"action": "preserve_evidence", "method": "forensic_image"},
                         depends_on=["Collect Artifacts"]),
            PlaybookStep(name="Notify SOC Manager",
                         step_type="notify",
                         config={"channel": "alert", "priority": "critical"},
                         depends_on=["Preserve Evidence"]),
        ]

        self._playbooks_registered = True
        logger.info("SOAR playbooks registered: PHISHING_RESPONSE, MALWARE_RESPONSE, RANSOMWARE_RESPONSE")

    # ══════════════════════════════════════════════════════════════
    #  EXECUTION
    # ══════════════════════════════════════════════════════════════

    def execute_plan(self, plan: ResponsePlan) -> ExecutionReport:
        """
        Execute all approved actions in a response plan.

        Only executes actions with status APPROVED.
        Returns an ExecutionReport with step-by-step results.
        """
        # Ensure playbooks are registered before execution
        self._ensure_playbooks_registered()

        report = ExecutionReport(response_id=plan.id)
        report.total_steps = len([a for a in plan.actions if a.status == ActionStatus.APPROVED])

        for action in plan.actions:
            if action.status != ActionStatus.APPROVED:
                continue

            step = self._execute_single_action(action)
            report.steps.append(step)

            if step.status == "completed":
                report.completed_steps += 1
                action.status = ActionStatus.COMPLETED
            elif step.status == "failed":
                report.failed_steps += 1
                action.status = ActionStatus.FAILED
                if step.error:
                    report.errors.append(step.error)

        # Check rollback availability (any completed action with a rollback)
        report.rollback_available = any(
            ROLLBACK_MAP.get(a.action_type) is not None
            for a in plan.actions
            if a.status == ActionStatus.COMPLETED
        )

        # Determine overall status
        report.status = self._determine_status(report)

        # Record duration
        now = datetime.now(timezone.utc).isoformat()
        report.completed_at = now
        plan.completed_at = now
        plan.updated_at = now

        if report.status in ("completed", "partially_completed", "failed"):
            plan.status = report.status

        self._executions[report.id] = report

        logger.info(
            "Plan %s executed: %s (%d/%d steps completed, %d failed)",
            plan.id[:8], report.status,
            report.completed_steps, report.total_steps, report.failed_steps,
        )

        return report

    def execute_single_action(
        self, action: ResponseAction,
    ) -> ExecutionStep:
        """Execute a single, pre-approved action."""
        self._ensure_playbooks_registered()
        return self._execute_single_action(action)

    # ══════════════════════════════════════════════════════════════
    #  INTERNAL EXECUTION
    # ══════════════════════════════════════════════════════════════

    def _execute_single_action(self, action: ResponseAction) -> ExecutionStep:
        """Execute a single action and return the step result."""
        step = ExecutionStep(action_id=action.id)
        step.step_type = action.action_type.value
        step.status = "running"
        step.started_at = datetime.now(timezone.utc).isoformat()

        start_time = time.time()

        # Determine playbook name before try block so audit has it on failure
        playbook_name = self._get_playbook_name(action)

        try:
            # If a registered playbook matches, execute through PlaybookEngine
            if playbook_name and self.playbook_engine:
                result = self._execute_playbook_action(action, playbook_name)
                self._emit_playbook_audit("PLAYBOOK_STARTED", action, playbook_name)
            elif playbook_name:
                # Playbook detected but engine not available — report the playbook name
                result = self._execute_direct(action)
                result["playbook"] = playbook_name
                result["note"] = f"{playbook_name} playbook detected. PlaybookEngine required for full execution."
            elif self.playbook_engine:
                result = self._execute_via_playbook(action)
            else:
                result = self._execute_direct(action)

            step.result = result
            step.status = "completed"

            # Create IncidentResponseWorkflow if engine available
            if self.incident_response_engine and playbook_name:
                self._create_incident_workflow(action, playbook_name, result)
                self._emit_playbook_audit("PLAYBOOK_COMPLETED", action, playbook_name)

            logger.info(
                "Action %s (%s) completed in %.2fs",
                action.id[:8], action.action_type.value,
                time.time() - start_time,
            )
            self._emit_audit("EXECUTED", action, result)

        except Exception as e:
            step.status = "failed"
            step.error = str(e)
            logger.error(
                "Action %s (%s) failed: %s",
                action.id[:8], action.action_type.value, e,
            )
            self._emit_playbook_audit("PLAYBOOK_FAILED", action, playbook_name or "")
            self._emit_audit("FAILED", action, {"error": str(e)})

        step.completed_at = datetime.now(timezone.utc).isoformat()
        return step

    def _get_playbook_name(self, action: ResponseAction) -> Optional[str]:
        """Determine which playbook to run for this action."""
        # RANSOMWARE has higher priority check
        if action.risk_level.value == "critical" and action.action_type in ACTION_TO_RANSOMWARE:
            return ACTION_TO_RANSOMWARE[action.action_type]

        return ACTION_TO_PLAYBOOK.get(action.action_type)

    def _execute_playbook_action(
        self, action: ResponseAction, playbook_name: str,
    ) -> Dict[str, Any]:
        """Execute an action through a registered PlaybookEngine playbook."""
        from src.services.enterprise_soc.playbook_engine import PlaybookTrigger

        # Find the registered playbook by name
        playbooks = self.playbook_engine.list_playbooks(enabled_only=True)
        target_playbook = None
        for pb in playbooks:
            if pb.name == playbook_name:
                target_playbook = pb
                break

        if not target_playbook:
            logger.warning("Playbook %s not found, falling back to direct execution", playbook_name)
            return self._execute_direct(action)

        # Execute through PlaybookEngine
        execution = self.playbook_engine.execute_playbook(
            playbook_id=target_playbook.id,
            trigger=PlaybookTrigger.MANUAL,
            target_domain=action.target,
            triggered_by="soar_agent",
        )

        if execution:
            return {
                "playbook": playbook_name,
                "action_type": action.action_type.value,
                "target": action.target,
                "status": execution.status,
                "steps_completed": execution.steps_completed,
                "total_steps": execution.total_steps,
                "execution_id": execution.id,
                "errors": execution.errors,
                "results": execution.results,
            }

        return self._execute_direct(action)

    def _create_incident_workflow(
        self,
        action: ResponseAction,
        playbook_name: str,
        result: Dict[str, Any],
    ) -> Any:
        """Create an IncidentResponseWorkflow for this action execution."""
        if not self.incident_response_engine:
            return None

        from src.services.enterprise_soc.incident_response import ActionType

        workflow = self.incident_response_engine.create_workflow(
            name=f"{playbook_name}: {action.target}",
            target_domain=action.target,
            actor="soar_agent",
            initial_actions=[
                {
                    "action_type": action.action_type.value,
                    "reason": action.reasoning,
                    "evidence": [{"ref": e} for e in action.evidence_refs],
                },
            ],
        )

        # Emit IR_CREATED audit event (incident response workflow created)
        self._emit_incident_audit("IR_CREATED", workflow, playbook_name, action)

        # Mark the action as executed in the workflow
        if workflow.actions:
            self.incident_response_engine.execute_action(
                workflow.actions[0].id,
                notes=f"Executed via {playbook_name} - {result.get('status', 'completed')}",
            )

        self._emit_incident_audit("IR_UPDATED", workflow, playbook_name, action)

        return workflow

    def _execute_via_playbook(self, action: ResponseAction) -> Dict[str, Any]:
        """Execute an action through the PlaybookEngine by naming convention."""
        playbook_name = f"soar_{action.action_type.value}"

        # Find a playbook for this action type
        playbooks = self.playbook_engine.list_playbooks(enabled_only=True)
        target_playbook = None

        for pb in playbooks:
            if playbook_name in pb.name.lower():
                target_playbook = pb
                break

        if target_playbook:
            from src.services.enterprise_soc.playbook_engine import PlaybookTrigger
            execution = self.playbook_engine.execute_playbook(
                playbook_id=target_playbook.id,
                trigger=PlaybookTrigger.MANUAL,
                target_domain=action.target,
                triggered_by="soar_agent",
            )
            if execution:
                return execution.to_dict()

        # Fallback: direct execution
        return self._execute_direct(action)

    def _execute_direct(self, action: ResponseAction) -> Dict[str, Any]:
        """
        Execute an action through the security connector framework.

        Routes to the appropriate security tool connector (Cloudflare,
        CrowdStrike, Microsoft 365, etc.) based on action type.

        Falls back to simulation if no connector is available.
        """
        # Map ResponseActionType → ConnectorAction
        action_map: Dict[ResponseActionType, ConnectorAction] = {
            ResponseActionType.BLOCK_DOMAIN: ConnectorAction.BLOCK_DOMAIN,
            ResponseActionType.UNBLOCK_DOMAIN: ConnectorAction.UNBLOCK_DOMAIN,
            ResponseActionType.BLOCK_IP: ConnectorAction.BLOCK_IP,
            ResponseActionType.UNBLOCK_IP: ConnectorAction.UNBLOCK_IP,
            ResponseActionType.BLOCK_HASH: ConnectorAction.BLOCK_URL,
            ResponseActionType.ISOLATE_HOST: ConnectorAction.ISOLATE_HOST,
            ResponseActionType.RELEASE_HOST: ConnectorAction.RELEASE_HOST,
            ResponseActionType.QUARANTINE_EMAIL: ConnectorAction.QUARANTINE_EMAIL,
            ResponseActionType.RELEASE_EMAIL: ConnectorAction.RELEASE_EMAIL,
        }

        connector_action = action_map.get(action.action_type)
        if not connector_action:
            return {
                "action_type": action.action_type.value,
                "target": action.target,
                "status": "simulated",
                "note": f"No connector mapping for {action.action_type.value}. Action simulated.",
            }

        # If security connector registry is available, route through it
        if self.security_connectors:
            try:
                # Use asyncio.run with a newly created loop to avoid
                # issues with running loop detection across Python versions
                import asyncio
                results = await_find_and_execute(
                    self.security_connectors, connector_action, action,
                )

            except Exception as e:
                logger.warning("Security connector execution failed: %s", e)
                return {
                    "action_type": action.action_type.value,
                    "target": action.target,
                    "status": "failed",
                    "error": str(e),
                    "note": f"Security connector execution failed: {e}",
                }

            # Build response from results using standardized ConnectorExecutionResponse
            connector_results = []
            overall_success = False
            for conn_name, result in results.items():
                # Handle special result keys (now formatted as ConnectorExecutionResponse)
                if conn_name in ("_no_connector", "_rbac_denied"):
                    return {
                        "action_type": action.action_type.value,
                        "target": action.target,
                        "status": "simulated" if conn_name == "_no_connector" else "failed",
                        "note": result.message,
                        "error_type": result.error_type,
                    }
                if result.success:
                    overall_success = True

                result_dict = result.to_dict()
                connector_results.append({
                    "connector": conn_name,
                    **result_dict,
                })

            return {
                "action_type": action.action_type.value,
                "target": action.target,
                "status": "completed" if overall_success else "failed",
                "connector_results": connector_results,
                "note": f"Executed via {len(connector_results)} security connector(s)",
            }

        # No security connectors — fall back to simulation
        return {
            "action_type": action.action_type.value,
            "target": action.target,
            "status": "simulated",
            "note": (
                "No security connectors registered. "
                "Configure a connector (e.g., Cloudflare, CrowdStrike) via the API."
            ),
        }

    # ══════════════════════════════════════════════════════════════
    #  AUDIT HELPERS
    # ══════════════════════════════════════════════════════════════

    def _emit_audit(
        self,
        status: str,
        action: ResponseAction,
        result: Dict[str, Any],
    ) -> None:
        """Emit audit event for action execution."""
        if not self._publish_event:
            return
        try:
            from src.services.enterprise_soc.event_bus import EventType
            event_type = (
                EventType.ACTION_EXECUTED
                if status == "EXECUTED"
                else EventType.ACTION_FAILED
            )
            self._publish_event(
                event_type,
                action_id=action.id,
                action_type=action.action_type.value,
                target=action.target,
                status=status,
                playbook=result.get("playbook", "direct"),
                steps_completed=result.get("steps_completed", 0),
            )
        except Exception as e:
            logger.warning("Failed to emit execution audit event: %s", e)

    def _emit_playbook_audit(
        self,
        event_name: str,
        action: ResponseAction,
        playbook_name: str,
    ) -> None:
        """Emit PLAYBOOK_STARTED/COMPLETED/FAILED audit event."""
        if not self._publish_event:
            return
        try:
            from src.services.enterprise_soc.event_bus import EventType
            event_map = {
                "PLAYBOOK_STARTED": EventType.PLAYBOOK_STARTED,
                "PLAYBOOK_COMPLETED": EventType.PLAYBOOK_COMPLETED,
                "PLAYBOOK_FAILED": EventType.PLAYBOOK_FAILED,
            }
            event_type = event_map.get(event_name)
            if event_type:
                self._publish_event(
                    event_type,
                    action_id=action.id,
                    action_type=action.action_type.value,
                    target=action.target,
                    playbook=playbook_name,
                    event=event_name,
                )
        except Exception as e:
            logger.warning("Failed to emit playbook audit event: %s", e)

    def _emit_incident_audit(
        self,
        event_name: str,
        workflow: Any,
        playbook_name: str,
        action: ResponseAction,
    ) -> None:
        """Emit IR_CREATED/IR_UPDATED audit event."""
        if not self._publish_event:
            return
        try:
            from src.services.enterprise_soc.event_bus import EventType
            event_type = (
                EventType.IR_CREATED
                if event_name == "IR_CREATED"
                else EventType.IR_UPDATED
            )
            self._publish_event(
                event_type,
                workflow_id=workflow.id,
                workflow_name=workflow.name,
                target_domain=workflow.target_domain,
                playbook=playbook_name,
                action_id=action.id,
                action_type=action.action_type.value,
                action_count=len(workflow.actions),
                status=workflow.status,
            )
        except Exception as e:
            logger.warning("Failed to emit incident audit event: %s", e)

    # ══════════════════════════════════════════════════════════════
    #  STATUS & REPORTING
    # ══════════════════════════════════════════════════════════════

    def _determine_status(self, report: ExecutionReport) -> str:
        """Determine overall execution status."""
        if report.completed_steps == report.total_steps and report.failed_steps == 0:
            return "completed"
        elif report.completed_steps > 0 and report.failed_steps > 0:
            return "partially_completed"
        elif report.failed_steps == report.total_steps:
            return "failed"
        else:
            return "completed" if report.completed_steps > 0 else "failed"

    def get_execution(self, report_id: str) -> Optional[ExecutionReport]:
        return self._executions.get(report_id)

    def list_executions(
        self, response_id: Optional[str] = None, limit: int = 50,
    ) -> List[ExecutionReport]:
        executions = sorted(
            self._executions.values(),
            key=lambda x: x.started_at, reverse=True,
        )
        if response_id:
            executions = [e for e in executions if e.response_id == response_id]
        return executions[:limit]
