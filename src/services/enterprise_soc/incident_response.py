"""
PhishGuard AI – Incident Response Engine
===========================================
Part 8: Support response workflows.

Examples: Investigate, Block, Monitor, Rescan, Escalate,
Notify, Whitelist, Blacklist.

Each action stores: Actor, Timestamp, Reason, Evidence.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set
from collections import defaultdict

from src.services.enterprise_soc.alert_engine import Alert, AlertPriority

logger = logging.getLogger(__name__)


class ActionType(str, Enum):
    INVESTIGATE = "investigate"
    BLOCK = "block"
    MONITOR = "monitor"
    RESCAN = "rescan"
    ESCALATE = "escalate"
    NOTIFY = "notify"
    WHITELIST = "whitelist"
    BLACKLIST = "blacklist"
    CLOSE = "close"
    ARCHIVE = "archive"


@dataclass
class ResponseAction:
    """A single response action."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    action_type: ActionType = ActionType.INVESTIGATE
    target_domain: str = ""
    target_type: str = "domain"
    actor: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    reason: str = ""
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    status: str = "pending"  # pending, approved, executed, rejected
    approved_by: str = ""
    executed_at: Optional[str] = None
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "action_type": self.action_type.value,
            "target_domain": self.target_domain,
            "target_type": self.target_type,
            "actor": self.actor,
            "timestamp": self.timestamp,
            "reason": self.reason,
            "evidence_count": len(self.evidence),
            "status": self.status,
            "approved_by": self.approved_by,
            "executed_at": self.executed_at,
            "notes": self.notes,
        }


@dataclass
class ResponseWorkflow:
    """A complete response workflow with multiple actions."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = ""
    alert_id: Optional[str] = None
    case_id: Optional[str] = None
    target_domain: str = ""
    actions: List[ResponseAction] = field(default_factory=list)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    status: str = "open"  # open, in_progress, completed, rejected

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "alert_id": self.alert_id,
            "case_id": self.case_id,
            "target_domain": self.target_domain,
            "action_count": len(self.actions),
            "actions": [a.to_dict() for a in self.actions],
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "status": self.status,
        }


class IncidentResponseEngine:
    """
    Incident Response Engine — manages response workflows.

    Supports creating, approving, and executing response actions
    with full evidence tracking and audit trails.
    """

    def __init__(self) -> None:
        self._workflows: Dict[str, ResponseWorkflow] = {}
        self._domain_actions: Dict[str, List[str]] = defaultdict(list)
        self._alert_workflows: Dict[str, str] = {}

    def create_workflow(
        self,
        name: str,
        target_domain: str,
        alert_id: Optional[str] = None,
        case_id: Optional[str] = None,
        initial_actions: Optional[List[Dict[str, Any]]] = None,
        actor: str = "system",
    ) -> ResponseWorkflow:
        """Create a new response workflow."""
        workflow = ResponseWorkflow(
            name=name,
            alert_id=alert_id,
            case_id=case_id,
            target_domain=target_domain,
        )

        if initial_actions:
            for action_data in initial_actions:
                action = ResponseAction(
                    action_type=ActionType(action_data.get("action_type", "investigate")),
                    target_domain=target_domain,
                    actor=action_data.get("actor", actor),
                    reason=action_data.get("reason", ""),
                    evidence=action_data.get("evidence", []),
                )
                workflow.actions.append(action)

        self._workflows[workflow.id] = workflow
        self._domain_actions[target_domain].append(workflow.id)
        if alert_id:
            self._alert_workflows[alert_id] = workflow.id

        logger.info(
            "Response workflow created: %s for %s (actions: %d)",
            workflow.id, target_domain, len(workflow.actions),
        )

        return workflow

    def add_action(
        self, workflow_id: str, action_type: ActionType,
        actor: str = "", reason: str = "", evidence: Optional[List[Dict[str, Any]]] = None,
    ) -> Optional[ResponseAction]:
        workflow = self._workflows.get(workflow_id)
        if not workflow:
            return None

        action = ResponseAction(
            action_type=action_type,
            target_domain=workflow.target_domain,
            actor=actor,
            reason=reason,
            evidence=evidence or [],
        )
        workflow.actions.append(action)
        workflow.updated_at = datetime.now(timezone.utc).isoformat()
        return action

    def approve_action(self, action_id: str, approved_by: str) -> bool:
        """Approve a response action."""
        for workflow in self._workflows.values():
            for action in workflow.actions:
                if action.id == action_id:
                    action.status = "approved"
                    action.approved_by = approved_by
                    workflow.updated_at = datetime.now(timezone.utc).isoformat()
                    return True
        return False

    def execute_action(self, action_id: str, notes: str = "") -> bool:
        """Mark an action as executed."""
        for workflow in self._workflows.values():
            for action in workflow.actions:
                if action.id == action_id:
                    action.status = "executed"
                    action.executed_at = datetime.now(timezone.utc).isoformat()
                    action.notes = notes
                    workflow.updated_at = datetime.now(timezone.utc).isoformat()
                    self._check_workflow_completion(workflow)
                    return True
        return False

    def reject_action(self, action_id: str, reason: str = "") -> bool:
        for workflow in self._workflows.values():
            for action in workflow.actions:
                if action.id == action_id:
                    action.status = "rejected"
                    action.notes = reason
                    workflow.updated_at = datetime.now(timezone.utc).isoformat()
                    return True
        return False

    def get_workflow(self, workflow_id: str) -> Optional[ResponseWorkflow]:
        return self._workflows.get(workflow_id)

    def get_domain_workflows(self, domain: str) -> List[ResponseWorkflow]:
        ids = self._domain_actions.get(domain, [])
        return [self._workflows[w] for w in ids if w in self._workflows]

    def get_alert_workflow(self, alert_id: str) -> Optional[ResponseWorkflow]:
        wid = self._alert_workflows.get(alert_id)
        return self._workflows.get(wid) if wid else None

    def list_workflows(
        self, status: Optional[str] = None, target_domain: Optional[str] = None,
    ) -> List[ResponseWorkflow]:
        workflows = list(self._workflows.values())
        if status:
            workflows = [w for w in workflows if w.status == status]
        if target_domain:
            workflows = [w for w in workflows if w.target_domain == target_domain]
        return sorted(workflows, key=lambda x: x.updated_at, reverse=True)

    def get_workflow_stats(self) -> Dict[str, Any]:
        workflows = list(self._workflows.values())
        all_actions = [a for w in workflows for a in w.actions]
        return {
            "total_workflows": len(workflows),
            "by_status": {
                s: sum(1 for w in workflows if w.status == s)
                for s in ("open", "in_progress", "completed", "rejected")
            },
            "total_actions": len(all_actions),
            "actions_by_status": {
                s: sum(1 for a in all_actions if a.status == s)
                for s in ("pending", "approved", "executed", "rejected")
            },
            "actions_by_type": {
                t.value: sum(1 for a in all_actions if a.action_type == t)
                for t in ActionType
            },
        }

    def _check_workflow_completion(self, workflow: ResponseWorkflow) -> None:
        """Check if all actions are executed/rejected and mark completed."""
        if all(a.status in ("executed", "rejected") for a in workflow.actions):
            workflow.status = "completed"
            logger.info("Workflow %s completed", workflow.id)
