"""
Tests for Multi-Agent Planner.
"""

from __future__ import annotations

from src.services.enterprise_soc.multi_agent.planner import PlannerAgent


class TestPlannerAgent:
    def test_create_investigation_plan(self):
        planner = PlannerAgent()
        plan = planner.create_plan(
            objective="Investigate domain example.com for phishing indicators",
            source_type="alert",
            source_id="alert-123",
        )
        assert plan.objective is not None
        assert len(plan.steps) > 0
        assert any("investigation" in s.required_capability or "evidence" in s.objective.lower()
                   for s in plan.steps)

    def test_create_hunt_plan(self):
        planner = PlannerAgent()
        plan = planner.create_plan(
            objective="Hunt for active threats across infrastructure",
        )
        assert plan is not None
        assert len(plan.steps) > 0

    def test_create_response_plan(self):
        planner = PlannerAgent()
        plan = planner.create_plan(
            objective="Respond to and contain the active threat",
        )
        assert plan is not None
        assert len(plan.steps) > 0

    def test_plan_cost_estimation(self):
        planner = PlannerAgent()
        plan = planner.create_plan(objective="Investigate a security incident")
        assert plan.total_estimated_cost > 0
        assert plan.total_estimated_duration_ms > 0

    def test_get_stats(self):
        planner = PlannerAgent()
        planner.create_plan(objective="Investigate test case")
        stats = planner.get_stats()
        assert "total_plans" in stats
        assert "active_plans" in stats
