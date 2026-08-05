"""
PhishGuard AI – Multi-Agent Planner
======================================
Phase 17: Break objectives into tasks, estimate cost, estimate priority,
assign agents, monitor execution, retry failures, escalate unresolved work.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

from src.services.enterprise_soc.multi_agent.agent_registry import AgentRegistry

logger = logging.getLogger(__name__)


@dataclass
class PlanStep:
    """A single step in a multi-agent execution plan."""
    step_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    objective: str = ""
    description: str = ""
    required_capability: str = ""
    assigned_agent_id: str = ""
    depends_on: List[str] = field(default_factory=list)
    priority: int = 50  # 0-100
    estimated_cost: float = 0.0
    estimated_duration_ms: float = 0.0
    timeout_ms: float = 30000.0
    max_retries: int = 3
    retry_count: int = 0
    status: str = "pending"  # pending, assigned, running, completed, failed, escalated
    result: Dict[str, Any] = field(default_factory=dict)
    error: str = ""


@dataclass
class Plan:
    """A complete multi-agent execution plan."""
    plan_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    objective: str = ""
    description: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    steps: List[PlanStep] = field(default_factory=list)
    status: str = "created"  # created, executing, completed, failed, escalated
    total_estimated_cost: float = 0.0
    total_estimated_duration_ms: float = 0.0
    priority: int = 50
    source_type: str = ""
    source_id: str = ""
    tags: List[str] = field(default_factory=list)


class PlannerAgent:
    """
    Planner Agent — receives high-level objectives and breaks them into
    executable task plans.

    Responsibilities:
      - Receive objective from SOC Brain
      - Break into tasks
      - Estimate cost and priority
      - Assign agents
      - Monitor execution
      - Retry failures
      - Escalate unresolved work
    """

    def __init__(self, agent_registry: Optional[AgentRegistry] = None) -> None:
        self.agent_registry = agent_registry or AgentRegistry()
        self._active_plans: Dict[str, Plan] = {}
        self._plan_history: List[Plan] = []
        logger.info("PlannerAgent initialized")

    def create_plan(
        self,
        objective: str,
        description: str = "",
        source_type: str = "",
        source_id: str = "",
        priority: int = 50,
        tags: Optional[List[str]] = None,
    ) -> Plan:
        """
        Create a plan from a high-level objective.

        Breaks the objective into concrete steps based on the objective type.
        Each step is assigned to the best available agent.
        """
        plan = Plan(
            objective=objective,
            description=description,
            priority=priority,
            source_type=source_type,
            source_id=source_id,
            tags=tags or [],
        )

        # Decompose objective into steps
        plan.steps = self._decompose_objective(objective, context={
            "source_type": source_type,
            "source_id": source_id,
            "description": description,
        })

        # Estimate costs
        plan.total_estimated_cost = sum(s.estimated_cost for s in plan.steps)
        plan.total_estimated_duration_ms = sum(s.estimated_duration_ms for s in plan.steps)

        # Assign agents
        self._assign_agents(plan)

        self._active_plans[plan.plan_id] = plan

        logger.info(
            "Plan created: %s objective='%s' steps=%d cost=%.2f duration=%.0fms",
            plan.plan_id[:8], objective[:50], len(plan.steps),
            plan.total_estimated_cost, plan.total_estimated_duration_ms,
        )

        return plan

    def _decompose_objective(
        self, objective: str, context: Dict[str, Any],
    ) -> List[PlanStep]:
        """Decompose a high-level objective into concrete steps."""
        objective_lower = objective.lower()
        steps: List[PlanStep] = []
        step_id_counter = [0]

        def next_step_id() -> str:
            step_id_counter[0] += 1
            return f"step_{step_id_counter[0]}"

        # Determine objective type and decompose accordingly
        if any(word in objective_lower for word in ["investigate", "analyze", "examine"]):
            steps = self._decompose_investigation(objective, context, next_step_id)

        elif any(word in objective_lower for word in ["hunt", "proactive", "search"]):
            steps = self._decompose_hunt(objective, context, next_step_id)

        elif any(word in objective_lower for word in ["campaign", "correlate", "cluster"]):
            steps = self._decompose_campaign(objective, context, next_step_id)

        elif any(word in objective_lower for word in ["respond", "contain", "block", "mitigate"]):
            steps = self._decompose_response(objective, context, next_step_id)

        elif any(word in objective_lower for word in ["report", "summarize", "executive"]):
            steps = self._decompose_report(objective, context, next_step_id)

        elif any(word in objective_lower for word in ["predict", "forecast", "trend"]):
            steps = self._decompose_prediction(objective, context, next_step_id)

        else:
            # Generic: gather evidence, analyze, decide
            steps = [
                PlanStep(step_id=next_step_id(), objective="Gather Evidence",
                         required_capability="investigation", priority=60,
                         estimated_cost=2.0, estimated_duration_ms=5000.0),
                PlanStep(step_id=next_step_id(), objective="Analyze Findings",
                         required_capability="reasoning", priority=50,
                         depends_on=["step_1"], estimated_cost=3.0, estimated_duration_ms=8000.0),
                PlanStep(step_id=next_step_id(), objective="Assess Risk",
                         required_capability="risk_assessment", priority=40,
                         depends_on=["step_2"], estimated_cost=1.0, estimated_duration_ms=3000.0),
                PlanStep(step_id=next_step_id(), objective="Recommend Actions",
                         required_capability="soar_execution", priority=30,
                         depends_on=["step_3"], estimated_cost=1.0, estimated_duration_ms=2000.0),
            ]

        return steps

    def _decompose_investigation(
        self, objective: str, context: Dict[str, Any], next_id,
    ) -> List[PlanStep]:
        return [
            PlanStep(step_id=next_id(), objective="Collect IOC Evidence",
                     required_capability="investigation", priority=80,
                     estimated_cost=3.0, estimated_duration_ms=10000.0),
            PlanStep(step_id=next_id(), objective="Analyze Attack Patterns",
                     required_capability="reasoning", priority=70,
                     depends_on=["step_1"], estimated_cost=4.0, estimated_duration_ms=12000.0),
            PlanStep(step_id=next_id(), objective="Correlate with Campaigns",
                     required_capability="campaign_analysis", priority=60,
                     depends_on=["step_2"], estimated_cost=3.0, estimated_duration_ms=8000.0),
            PlanStep(step_id=next_id(), objective="Assess Risk & Impact",
                     required_capability="risk_assessment", priority=50,
                     depends_on=["step_3"], estimated_cost=1.0, estimated_duration_ms=3000.0),
            PlanStep(step_id=next_id(), objective="Generate Investigation Report",
                     required_capability="executive_advising", priority=40,
                     depends_on=["step_4"], estimated_cost=2.0, estimated_duration_ms=5000.0),
        ]

    def _decompose_hunt(self, objective: str, context: Dict[str, Any], next_id) -> List[PlanStep]:
        return [
            PlanStep(step_id=next_id(), objective="Query Knowledge Graph",
                     required_capability="knowledge_graph", priority=70,
                     estimated_cost=2.0, estimated_duration_ms=5000.0),
            PlanStep(step_id=next_id(), objective="Execute Threat Hunt",
                     required_capability="threat_hunting", priority=60,
                     depends_on=["step_1"], estimated_cost=5.0, estimated_duration_ms=20000.0),
            PlanStep(step_id=next_id(), objective="Predict Attack Patterns",
                     required_capability="prediction", priority=50,
                     depends_on=["step_2"], estimated_cost=3.0, estimated_duration_ms=10000.0),
            PlanStep(step_id=next_id(), objective="Generate Hunt Report",
                     required_capability="executive_advising", priority=40,
                     depends_on=["step_3"], estimated_cost=1.0, estimated_duration_ms=5000.0),
        ]

    def _decompose_campaign(self, objective: str, context: Dict[str, Any], next_id) -> List[PlanStep]:
        return [
            PlanStep(step_id=next_id(), objective="Correlate Threat Intelligence",
                     required_capability="campaign_analysis", priority=70,
                     estimated_cost=3.0, estimated_duration_ms=10000.0),
            PlanStep(step_id=next_id(), objective="Attribute to Threat Actors",
                     required_capability="campaign_analysis", priority=60,
                     depends_on=["step_1"], estimated_cost=3.0, estimated_duration_ms=8000.0),
            PlanStep(step_id=next_id(), objective="Update Knowledge Graph",
                     required_capability="knowledge_graph", priority=50,
                     depends_on=["step_2"], estimated_cost=2.0, estimated_duration_ms=5000.0),
            PlanStep(step_id=next_id(), objective="Governance Recording",
                     required_capability="governance", priority=40,
                     depends_on=["step_3"], estimated_cost=0.5, estimated_duration_ms=1000.0),
        ]

    def _decompose_response(self, objective: str, context: Dict[str, Any], next_id) -> List[PlanStep]:
        return [
            PlanStep(step_id=next_id(), objective="Assess Risk of Response",
                     required_capability="risk_assessment", priority=90,
                     estimated_cost=1.0, estimated_duration_ms=3000.0),
            PlanStep(step_id=next_id(), objective="Execute SOAR Playbook",
                     required_capability="soar_execution", priority=80,
                     depends_on=["step_1"], estimated_cost=4.0, estimated_duration_ms=15000.0),
            PlanStep(step_id=next_id(), objective="Governance Recording",
                     required_capability="governance", priority=70,
                     depends_on=["step_2"], estimated_cost=0.5, estimated_duration_ms=1000.0),
        ]

    def _decompose_report(self, objective: str, context: Dict[str, Any], next_id) -> List[PlanStep]:
        return [
            PlanStep(step_id=next_id(), objective="Gather Intelligence",
                     required_capability="investigation", priority=50,
                     estimated_cost=2.0, estimated_duration_ms=5000.0),
            PlanStep(step_id=next_id(), objective="Generate Executive Report",
                     required_capability="executive_advising", priority=40,
                     depends_on=["step_1"], estimated_cost=2.0, estimated_duration_ms=8000.0),
            PlanStep(step_id=next_id(), objective="Governance Recording",
                     required_capability="governance", priority=30,
                     depends_on=["step_2"], estimated_cost=0.5, estimated_duration_ms=1000.0),
        ]

    def _decompose_prediction(self, objective: str, context: Dict[str, Any], next_id) -> List[PlanStep]:
        return [
            PlanStep(step_id=next_id(), objective="Query Historical Data",
                     required_capability="knowledge_graph", priority=60,
                     estimated_cost=2.0, estimated_duration_ms=5000.0),
            PlanStep(step_id=next_id(), objective="Run Predictions",
                     required_capability="prediction", priority=50,
                     depends_on=["step_1"], estimated_cost=4.0, estimated_duration_ms=15000.0),
            PlanStep(step_id=next_id(), objective="Generate Forecast Report",
                     required_capability="executive_advising", priority=40,
                     depends_on=["step_2"], estimated_cost=1.0, estimated_duration_ms=5000.0),
        ]

    def _assign_agents(self, plan: Plan) -> None:
        """Assign the best available agent to each step."""
        for step in plan.steps:
            agent = self.agent_registry.find_best_agent(step.required_capability)
            if agent:
                step.assigned_agent_id = agent.agent_id
                step.status = "assigned"
                self.agent_registry.increment_load(agent.agent_id)
            else:
                step.status = "pending"
                logger.warning("No agent available for capability: %s", step.required_capability)

    def get_ready_steps(self, plan_id: str) -> List[PlanStep]:
        """Get steps that are ready to execute (dependencies met)."""
        plan = self._active_plans.get(plan_id)
        if not plan:
            return []

        completed_ids = {
            s.step_id for s in plan.steps if s.status == "completed"
        }

        ready = []
        for step in plan.steps:
            if step.status not in ("assigned", "pending"):
                continue
            if step.retry_count >= step.max_retries:
                continue
            if all(dep in completed_ids for dep in step.depends_on):
                ready.append(step)

        return ready

    def mark_step_completed(self, plan_id: str, step_id: str, result: Dict[str, Any]) -> bool:
        plan = self._active_plans.get(plan_id)
        if not plan:
            return False
        for step in plan.steps:
            if step.step_id == step_id:
                step.status = "completed"
                step.result = result
                self.agent_registry.record_success(
                    step.assigned_agent_id,
                    result.get("duration_ms", 0),
                    result.get("cost", 0),
                )
                return self._check_plan_completion(plan)
        return False

    def mark_step_failed(self, plan_id: str, step_id: str, error: str) -> bool:
        plan = self._active_plans.get(plan_id)
        if not plan:
            return False
        for step in plan.steps:
            if step.step_id == step_id:
                step.retry_count += 1
                step.error = error
                self.agent_registry.record_failure(step.assigned_agent_id)

                if step.retry_count >= step.max_retries:
                    step.status = "escalated"
                    plan.status = "escalated"
                    logger.warning("Step %s escalated after %d retries: %s",
                                   step_id, step.max_retries, error)
                else:
                    step.status = "assigned"
                    # Re-assign to a different agent if possible
                    new_agent = self.agent_registry.find_best_agent(step.required_capability)
                    if new_agent and new_agent.agent_id != step.assigned_agent_id:
                        step.assigned_agent_id = new_agent.agent_id
                        self.agent_registry.increment_load(new_agent.agent_id)
                return False
        return False

    def _check_plan_completion(self, plan: Plan) -> bool:
        all_completed = all(s.status == "completed" for s in plan.steps)
        if all_completed:
            plan.status = "completed"
            self._plan_history.append(plan)
            self._active_plans.pop(plan.plan_id, None)
            logger.info("Plan %s completed successfully", plan.plan_id[:8])
        return all_completed

    def get_plan(self, plan_id: str) -> Optional[Plan]:
        return self._active_plans.get(plan_id)

    def get_all_plans(self) -> List[Plan]:
        return list(self._active_plans.values()) + self._plan_history

    def get_stats(self) -> Dict[str, Any]:
        all_plans = self.get_all_plans()
        return {
            "active_plans": len(self._active_plans),
            "total_plans": len(all_plans),
            "completed_plans": sum(1 for p in all_plans if p.status == "completed"),
            "failed_plans": sum(1 for p in all_plans if p.status == "failed"),
            "escalated_plans": sum(1 for p in all_plans if p.status == "escalated"),
        }
