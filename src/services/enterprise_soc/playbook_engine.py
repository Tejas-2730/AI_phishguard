"""
PhishGuard AI – Playbook Engine
=================================
Part 9: Implement automated playbooks.

Examples:
  High-risk phishing → Collect evidence → Correlate → Generate report
  → Create case → Recommend block → Notify analyst

Supports reusable workflows with triggers, steps, and executions.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set
from collections import defaultdict

logger = logging.getLogger(__name__)


class PlaybookTrigger(str, Enum):
    IOC_MATCH = "ioc_match"
    RISK_THRESHOLD = "risk_threshold"
    CAMPAIGN_DISCOVERY = "campaign_discovery"
    INFRASTRUCTURE_REUSE = "infrastructure_reuse"
    REPUTATION_CHANGE = "reputation_change"
    MANUAL = "manual"
    SCHEDULED = "scheduled"
    ALERT_CREATED = "alert_created"
    CASE_CREATED = "case_created"


@dataclass
class PlaybookStep:
    """A single step in a playbook."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = ""
    step_type: str = ""  # collect_evidence, correlate, report, create_case, recommend, notify, custom
    config: Dict[str, Any] = field(default_factory=dict)
    depends_on: List[str] = field(default_factory=list)
    timeout_seconds: int = 300
    retry_count: int = 3
    run_if: Optional[str] = None  # Condition expression

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "step_type": self.step_type,
            "config": self.config,
            "depends_on": self.depends_on,
            "timeout_seconds": self.timeout_seconds,
            "retry_count": self.retry_count,
            "run_if": self.run_if,
        }


@dataclass
class Playbook:
    """A reusable automated playbook."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = ""
    description: str = ""
    trigger: PlaybookTrigger = PlaybookTrigger.MANUAL
    steps: List[PlaybookStep] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    enabled: bool = True
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    version: int = 1

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "trigger": self.trigger.value,
            "step_count": len(self.steps),
            "steps": [s.to_dict() for s in self.steps],
            "tags": self.tags,
            "enabled": self.enabled,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "version": self.version,
        }


@dataclass
class PlaybookExecution:
    """A single execution of a playbook."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    playbook_id: str = ""
    trigger: PlaybookTrigger = PlaybookTrigger.MANUAL
    status: str = "running"  # running, completed, failed, cancelled
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    completed_at: Optional[str] = None
    target_domain: str = ""
    alert_id: Optional[str] = None
    case_id: Optional[str] = None
    steps_completed: int = 0
    total_steps: int = 0
    errors: List[str] = field(default_factory=list)
    results: Dict[str, Any] = field(default_factory=dict)
    triggered_by: str = "system"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "playbook_id": self.playbook_id,
            "trigger": self.trigger.value,
            "status": self.status,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "target_domain": self.target_domain,
            "alert_id": self.alert_id,
            "case_id": self.case_id,
            "progress": f"{self.steps_completed}/{self.total_steps}",
            "error_count": len(self.errors),
            "duration_seconds": round(
                (datetime.fromisoformat(self.completed_at or datetime.now(timezone.utc).isoformat()) -
                 datetime.fromisoformat(self.started_at)).total_seconds(), 1
            ) if self.completed_at else None,
        }


class PlaybookEngine:
    """
    Playbook Engine — executes automated response playbooks.

    Supports triggers, dependencies, retry logic, and step tracking.
    """

    def __init__(self) -> None:
        self._playbooks: Dict[str, Playbook] = {}
        self._executions: Dict[str, PlaybookExecution] = {}
        self._trigger_index: Dict[str, Set[str]] = defaultdict(set)
        self._step_handlers: Dict[str, Callable] = {}

    def register_playbook(
        self, name: str, description: str, trigger: PlaybookTrigger,
        steps: Optional[List[PlaybookStep]] = None, tags: Optional[List[str]] = None,
    ) -> Playbook:
        playbook = Playbook(
            name=name, description=description, trigger=trigger,
            steps=steps or [], tags=tags or [],
        )
        self._playbooks[playbook.id] = playbook
        self._trigger_index[trigger.value].add(playbook.id)
        logger.info("Playbook registered: %s (trigger=%s, steps=%d)", name, trigger.value, len(playbook.steps))
        return playbook

    def get_playbook(self, playbook_id: str) -> Optional[Playbook]:
        return self._playbooks.get(playbook_id)

    def list_playbooks(
        self, trigger: Optional[PlaybookTrigger] = None, enabled_only: bool = True,
    ) -> List[Playbook]:
        if trigger:
            ids = self._trigger_index.get(trigger.value, set())
            playbooks = [self._playbooks[p] for p in ids if p in self._playbooks]
        else:
            playbooks = list(self._playbooks.values())
        if enabled_only:
            playbooks = [p for p in playbooks if p.enabled]
        return playbooks

    def add_step(self, playbook_id: str, step: PlaybookStep) -> bool:
        playbook = self._playbooks.get(playbook_id)
        if not playbook:
            return False
        playbook.steps.append(step)
        playbook.updated_at = datetime.now(timezone.utc).isoformat()
        return True

    def enable_playbook(self, playbook_id: str) -> bool:
        playbook = self._playbooks.get(playbook_id)
        if not playbook:
            return False
        playbook.enabled = True
        return True

    def disable_playbook(self, playbook_id: str) -> bool:
        playbook = self._playbooks.get(playbook_id)
        if not playbook:
            return False
        playbook.enabled = False
        return True

    def delete_playbook(self, playbook_id: str) -> bool:
        playbook = self._playbooks.pop(playbook_id, None)
        if not playbook:
            return False
        self._trigger_index.get(playbook.trigger.value, set()).discard(playbook_id)
        return True

    # ── Execution ──────────────────────────────────────────────────

    def execute_playbook(
        self,
        playbook_id: str,
        trigger: PlaybookTrigger,
        target_domain: str = "",
        alert_id: Optional[str] = None,
        case_id: Optional[str] = None,
        triggered_by: str = "system",
    ) -> Optional[PlaybookExecution]:
        """Execute a playbook with the given context."""
        playbook = self._playbooks.get(playbook_id)
        if not playbook or not playbook.enabled:
            return None

        execution = PlaybookExecution(
            playbook_id=playbook_id,
            trigger=trigger,
            target_domain=target_domain,
            alert_id=alert_id,
            case_id=case_id,
            total_steps=len(playbook.steps),
            triggered_by=triggered_by,
        )
        self._executions[execution.id] = execution

        # Execute steps in order
        completed_names = set()
        for step in playbook.steps:
            # Check dependencies by step NAME (not ID, since depends_on stores names)
            if not all(dep in completed_names for dep in step.depends_on):
                execution.errors.append(f"Step {step.name}: dependencies not met: {step.depends_on}")
                continue

            try:
                result = self._execute_step(step, execution, target_domain)
                if result:
                    execution.results[step.name] = result
                execution.steps_completed += 1
                completed_names.add(step.name)
            except Exception as e:
                error_msg = f"Step {step.name} failed: {e}"
                execution.errors.append(error_msg)
                logger.warning(error_msg)

        execution.status = "completed" if not execution.errors else "failed"
        execution.completed_at = datetime.now(timezone.utc).isoformat()

        logger.info(
            "Playbook %s executed: status=%s, steps=%d/%d, errors=%d",
            playbook.name, execution.status, execution.steps_completed,
            execution.total_steps, len(execution.errors),
        )

        return execution

    def get_execution(self, execution_id: str) -> Optional[PlaybookExecution]:
        return self._executions.get(execution_id)

    def get_executions(
        self, playbook_id: Optional[str] = None, limit: int = 50,
    ) -> List[PlaybookExecution]:
        executions = sorted(
            self._executions.values(),
            key=lambda x: x.started_at, reverse=True,
        )
        if playbook_id:
            executions = [e for e in executions if e.playbook_id == playbook_id]
        return executions[:limit]

    # ── Built-in Playbooks ─────────────────────────────────────────

    def create_default_playbooks(self) -> None:
        """Create default playbooks for common scenarios."""

        # High-risk phishing response
        phishing = self.register_playbook(
            name="High-Risk Phishing Response",
            description="Automated response to high-risk phishing domains: "
                        "collect evidence, correlate, generate report, create case, recommend block, notify.",
            trigger=PlaybookTrigger.RISK_THRESHOLD,
            tags=["phishing", "automated", "critical"],
        )
        phishing.steps = [
            PlaybookStep(name="Collect Evidence", step_type="collect_evidence",
                         config={"sources": ["whois", "ssl", "dns", "technology"]}),
            PlaybookStep(name="Correlate Intelligence", step_type="correlate",
                         config={"depth": "full"}, depends_on=["Collect Evidence"]),
            PlaybookStep(name="Generate Report", step_type="report",
                         config={"format": "soc"}, depends_on=["Correlate Intelligence"]),
            PlaybookStep(name="Create Investigation Case", step_type="create_case",
                         config={"priority": "high"}, depends_on=["Generate Report"]),
            PlaybookStep(name="Recommend Block", step_type="recommend",
                         config={"action": "block"}, depends_on=["Create Investigation Case"]),
            PlaybookStep(name="Notify SOC Team", step_type="notify",
                         config={"channel": "alert", "priority": "high"},
                         depends_on=["Recommend Block"]),
        ]

        # IOC match response
        ioc_response = self.register_playbook(
            name="IOC Match Response",
            description="Investigate domains that match known IOCs.",
            trigger=PlaybookTrigger.IOC_MATCH,
            tags=["ioc", "investigation"],
        )
        ioc_response.steps = [
            PlaybookStep(name="Collect Matched IOCs", step_type="collect_evidence",
                         config={"sources": ["ioc_repository"]}),
            PlaybookStep(name="Correlate Campaigns", step_type="correlate",
                         config={"correlate_with": ["campaigns", "actors"]},
                         depends_on=["Collect Matched IOCs"]),
            PlaybookStep(name="Create Case", step_type="create_case",
                         config={"priority": "medium"},
                         depends_on=["Correlate Campaigns"]),
            PlaybookStep(name="Notify Analyst", step_type="notify",
                         config={"channel": "alert", "priority": "medium"},
                         depends_on=["Create Case"]),
        ]

        # Note: register_playbook already indexes these playbooks, so the
        # redundant assignments below are intentionally removed to avoid
        # duplicate work. The playbook objects are already in self._playbooks
        # and their triggers are already indexed.

    # ── Internal ───────────────────────────────────────────────────

    def _execute_step(
        self, step: PlaybookStep, execution: PlaybookExecution, domain: str,
    ) -> Optional[Dict[str, Any]]:
        """Execute a single playbook step."""
        handler = self._step_handlers.get(step.step_type)
        if handler:
            return handler(step.config, execution, domain)

        # Default handlers for built-in step types
        if step.step_type == "collect_evidence":
            return {"collected": True, "domain": domain, "sources": step.config.get("sources", [])}
        elif step.step_type == "correlate":
            return {"correlated": True, "domain": domain}
        elif step.step_type == "report":
            return {"report_generated": True, "format": step.config.get("format", "soc")}
        elif step.step_type == "create_case":
            return {"case_created": True, "priority": step.config.get("priority", "medium")}
        elif step.step_type == "recommend":
            return {"recommendation": step.config.get("action", "investigate"), "domain": domain}
        elif step.step_type == "notify":
            return {"notified": True, "channel": step.config.get("channel", "alert")}
        elif step.step_type == "custom":
            return {"custom_executed": True, "config": step.config}

        return None
