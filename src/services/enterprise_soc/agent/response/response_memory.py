"""
PhishGuard AI – Response Memory
==================================
Phase 12.4: Persistent storage for response operations.

Stores response plans, actions, executions, and approvals.
Supports queries like "What actions were taken for this investigation?"
and "Have we executed this action type before?"
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional
from datetime import datetime, timezone

from src.services.enterprise_soc.agent.response.response_models import (
    ResponseAction,
    ResponseActionType,
    ResponsePlan,
    ApprovalRecord,
    ExecutionReport,
    ActionStatus,
)

logger = logging.getLogger(__name__)


class ResponseMemory:
    """
    Response Memory — persistent storage for all response data.

    Stores response plans, individual actions, execution reports,
    and approval records. Supports queries for auditing and
    learning from past responses.
    """

    def __init__(self) -> None:
        # In-memory storage (can be backed by DB)
        self._plans: Dict[str, ResponsePlan] = {}
        self._executions: Dict[str, ExecutionReport] = {}
        self._approvals: Dict[str, List[ApprovalRecord]] = {}
        logger.info("ResponseMemory initialized")

    # ══════════════════════════════════════════════════════════════
    #  STORE
    # ══════════════════════════════════════════════════════════════

    def store_plan(self, plan: ResponsePlan) -> None:
        """Store a response plan."""
        self._plans[plan.id] = plan
        logger.debug("Stored response plan: %s", plan.id[:8])

    def store_execution(self, report: ExecutionReport) -> None:
        """Store an execution report."""
        self._executions[report.id] = report
        logger.debug("Stored execution report: %s", report.id[:8])

    def store_approval(self, record: ApprovalRecord) -> None:
        """Store an approval record."""
        if record.action_id not in self._approvals:
            self._approvals[record.action_id] = []
        self._approvals[record.action_id].append(record)

    # ══════════════════════════════════════════════════════════════
    #  RETRIEVE
    # ══════════════════════════════════════════════════════════════

    def get_plan(self, plan_id: str) -> Optional[ResponsePlan]:
        return self._plans.get(plan_id)

    def get_execution(self, report_id: str) -> Optional[ExecutionReport]:
        return self._executions.get(report_id)

    def list_plans(
        self,
        status: Optional[str] = None,
        risk_level: Optional[str] = None,
        reasoning_id: Optional[str] = None,
        limit: int = 50,
    ) -> List[ResponsePlan]:
        plans = list(self._plans.values())
        if status:
            plans = [p for p in plans if p.status == status]
        if risk_level:
            plans = [p for p in plans if p.risk_level.value == risk_level]
        if reasoning_id:
            plans = [p for p in plans if p.reasoning_id == reasoning_id]
        plans.sort(key=lambda p: p.created_at, reverse=True)
        return plans[:limit]

    def list_executions(
        self,
        status: Optional[str] = None,
        response_id: Optional[str] = None,
        limit: int = 50,
    ) -> List[ExecutionReport]:
        executions = list(self._executions.values())
        if status:
            executions = [e for e in executions if e.status == status]
        if response_id:
            executions = [e for e in executions if e.response_id == response_id]
        executions.sort(key=lambda e: e.started_at, reverse=True)
        return executions[:limit]

    def get_approvals_for_action(self, action_id: str) -> List[ApprovalRecord]:
        return self._approvals.get(action_id, [])

    def get_approvals_for_plan(self, plan_id: str) -> List[ApprovalRecord]:
        plan = self._plans.get(plan_id)
        if not plan:
            return []
        records = []
        for action in plan.actions:
            records.extend(self._approvals.get(action.id, []))
        return records

    # ══════════════════════════════════════════════════════════════
    #  QUERIES
    # ══════════════════════════════════════════════════════════════

    def find_similar_responses(
        self, action_type: ResponseActionType, target: str, limit: int = 5,
    ) -> List[ResponsePlan]:
        """Find previous responses for the same action type and target."""
        matching: List[ResponsePlan] = []
        for plan in self._plans.values():
            for action in plan.actions:
                if (action.action_type == action_type
                        and action.target == target):
                    matching.append(plan)
                    break
        return matching[:limit]

    def get_statistics(self) -> Dict[str, Any]:
        """Get statistics about stored response data."""
        all_actions = [
            a for p in self._plans.values()
            for a in p.actions
        ]

        status_counts: Dict[str, int] = {}
        type_counts: Dict[str, int] = {}

        for action in all_actions:
            s = action.status.value
            status_counts[s] = status_counts.get(s, 0) + 1
            t = action.action_type.value
            type_counts[t] = type_counts.get(t, 0) + 1

        return {
            "total_plans": len(self._plans),
            "total_actions": len(all_actions),
            "total_executions": len(self._executions),
            "total_approvals": sum(len(v) for v in self._approvals.values()),
            "actions_by_status": status_counts,
            "actions_by_type": type_counts,
        }
