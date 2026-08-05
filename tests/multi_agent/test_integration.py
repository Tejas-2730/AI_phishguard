"""Integration tests for the Multi-Agent System pipeline.

Tests end-to-end flow: Planner → Marketplace → Coordinator → Consensus
"""

from __future__ import annotations

import pytest
from src.services.enterprise_soc.multi_agent.planner import PlannerAgent
from src.services.enterprise_soc.multi_agent.task_marketplace import (
    TaskMarketplace, MarketplaceTask, TaskPriority,
)
from src.services.enterprise_soc.multi_agent.coordinator import AgentCoordinator
from src.services.enterprise_soc.multi_agent.consensus_engine import (
    ConsensusEngine, AgentOpinion, AgreementLevel,
)
from src.services.enterprise_soc.multi_agent.agent_registry import (
    AgentRegistry, AgentInstance, AgentCapability,
)


def _int_to_task_priority(value: int) -> TaskPriority:
    """Map an integer priority (0-100) to the nearest TaskPriority enum."""
    if value >= 90:
        return TaskPriority.CRITICAL
    elif value >= 65:
        return TaskPriority.HIGH
    elif value >= 35:
        return TaskPriority.MEDIUM
    elif value >= 15:
        return TaskPriority.LOW
    else:
        return TaskPriority.INFO


def _step_to_marketplace_task(step) -> MarketplaceTask:
    """Convert a PlanStep to a MarketplaceTask with correct types."""
    return MarketplaceTask(
        task_id=step.step_id,
        title=step.objective,
        capability=step.required_capability,
        priority=_int_to_task_priority(step.priority),
        plan_id="test-plan",
        step_id=step.step_id,
    )


class TestPipelineIntegration:
    """Test the full agent pipeline."""

    def setup_method(self):
        self.planner = PlannerAgent()
        self.marketplace = TaskMarketplace()
        self.coordinator = AgentCoordinator(task_marketplace=self.marketplace)
        self.consensus = ConsensusEngine()
        self.registry = AgentRegistry()

    def _opinion(self, agent_id, agent_type, recommendation, confidence, evidence=None):
        return AgentOpinion(
            agent_id=agent_id,
            agent_type=agent_type,
            recommendation=recommendation,
            confidence=confidence,
            reasoning=f"Reasoning from {agent_type}",
            evidence=evidence or [],
        )

    def test_plan_to_marketplace_flow(self):
        """Test that a plan creates tasks that can be submitted to the marketplace."""
        plan = self.planner.create_plan(
            objective="Investigate suspicious domain",
            description="Investigate a suspicious phishing domain",
            source_type="alert",
            source_id="alert-123",
            priority=7,
        )

        assert plan.plan_id is not None
        assert len(plan.steps) > 0
        assert plan.status == "created"

        # Submit all steps to marketplace
        for step in plan.steps:
            task = _step_to_marketplace_task(step)
            self.marketplace.submit_task(task)

        stats = self.marketplace.get_stats()
        assert stats["total_tasks"] >= len(plan.steps)

    def test_marketplace_to_coordinator_flow(self):
        """Test that marketplace tasks can be leased and result tracked."""
        plan = self.planner.create_plan(
            objective="Investigate alert",
            description="Coordinator integration test",
            source_type="alert",
            source_id="alert-456",
            priority=5,
        )

        # Submit tasks to marketplace
        for step in plan.steps:
            task = _step_to_marketplace_task(step)
            self.marketplace.submit_task(task)

        # Lease all tasks
        leased_count = 0
        for step in plan.steps:
            leased = self.marketplace.lease_task(step.required_capability, "coordinator-test-agent")
            if leased:
                leased_count += 1
                self.marketplace.complete_task(leased.task_id, {"status": "completed"})

        stats = self.marketplace.get_stats()
        assert stats["completed"] >= 1

    def test_consensus_with_agent_opinions(self):
        """Test consensus engine with realistic agent opinions."""
        opinions = [
            self._opinion("investigator-1", "investigator", "BLOCK", 0.85,
                          ["Suspicious domain registered 3 days ago"]),
            self._opinion("analyst-1", "analyst", "BLOCK", 0.92,
                          ["Matches known phishing pattern"]),
            self._opinion("threat-hunter-1", "threat_hunter", "MONITOR", 0.65,
                          ["No active C2 communication detected"]),
        ]

        result = self.consensus.reach_consensus(
            topic="Should we block domain example-malicious.com?",
            opinions=opinions,
        )

        assert result.primary_recommendation == "BLOCK"
        assert result.consensus_score > 0.5
        assert len(result.minority_opinions) == 1
        assert result.minority_opinions[0].alternative_recommendation == "MONITOR"
        assert result.conflict_analysis is not None

    def test_end_to_end_pipeline(self):
        """Test the complete pipeline: plan → marketplace → consensus."""
        # Phase 1: Plan
        plan = self.planner.create_plan(
            objective="Respond to threat",
            description="Contain confirmed threat",
            source_type="campaign",
            source_id="campaign-789",
            priority=9,
        )

        # Phase 2: Marketplace - submit tasks
        for step in plan.steps:
            task = _step_to_marketplace_task(step)
            self.marketplace.submit_task(task)

        # Phase 3: Lease and complete tasks
        stats_before = self.marketplace.get_stats()
        assert stats_before["total_tasks"] > 0

        for step in plan.steps:
            leased = self.marketplace.lease_task(step.required_capability, "orchestrator-agent")
            if leased:
                self.marketplace.complete_task(leased.task_id, {"status": "completed"})

        # Phase 4: Consensus
        opinions = [
            self._opinion("i-1", "investigator", "CONTAIN", 0.9, ["evidence-1"]),
            self._opinion("a-1", "analyst", "CONTAIN", 0.88, ["evidence-2"]),
        ]
        result = self.consensus.reach_consensus(
            topic=f"Response to {plan.objective}",
            opinions=opinions,
        )
        assert result.primary_recommendation == "CONTAIN"
        assert result.agreement_level in (AgreementLevel.UNANIMOUS, AgreementLevel.STRONG_MAJORITY)

    def test_agent_registry_integration(self):
        """Test that agent registry works with the planner for agent assignment."""
        # Create a shared registry and planner
        shared_registry = AgentRegistry()
        shared_registry.register(
            agent_id="investigator-1",
            agent_type="investigator",
            name="Primary Investigator",
            capabilities=[AgentCapability(name="investigation", description="Investigates threats")],
        )
        shared_registry.register(
            agent_id="analyst-1",
            agent_type="analyst",
            name="Primary Analyst",
            capabilities=[
                AgentCapability(name="reasoning", description="Analyzes findings"),
                AgentCapability(name="campaign_analysis", description="Campaign correlation"),
            ],
        )
        shared_registry.register(
            agent_id="risk-1",
            agent_type="risk_agent",
            name="Risk Assessor",
            capabilities=[AgentCapability(name="risk_assessment", description="Assesses risk")],
        )
        shared_registry.register(
            agent_id="advisor-1",
            agent_type="executive_advisor",
            name="Executive Advisor",
            capabilities=[AgentCapability(name="executive_advising", description="Executive reports")],
        )

        planner_with_registry = PlannerAgent(agent_registry=shared_registry)

        plan = planner_with_registry.create_plan(
            objective="Investigate with custom agents",
            description="Integration test",
            source_type="test",
            source_id="test-registry",
            priority=5,
        )

        # Verify agents were assigned
        assigned = [s for s in plan.steps if s.assigned_agent_id]
        assert len(assigned) > 0
        stats = shared_registry.get_stats()
        assert stats["total_agents"] >= 3
