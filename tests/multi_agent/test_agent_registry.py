"""
Tests for Multi-Agent Registry.
"""

from __future__ import annotations

from src.services.enterprise_soc.multi_agent.agent_registry import AgentRegistry, AgentCapability


class TestAgentRegistry:
    def test_register_agent(self):
        registry = AgentRegistry()
        agent = registry.register(
            agent_id="test-agent-1",
            agent_type="investigator",
            name="Test Investigator",
            capabilities=[AgentCapability(name="investigation", description="Can investigate")],
        )
        assert agent.agent_id == "test-agent-1"
        assert agent.agent_type == "investigator"
        assert agent.enabled

    def test_find_best_agent(self):
        registry = AgentRegistry()
        registry.register("agent-1", "investigator", "Agent 1",
                          capabilities=[AgentCapability(name="investigation", description="")])
        registry.register("agent-2", "investigator", "Agent 2",
                          capabilities=[AgentCapability(name="investigation", description="")])
        best = registry.find_best_agent("investigation")
        assert best is not None
        assert best.agent_id in ("agent-1", "agent-2")

    def test_record_success(self):
        registry = AgentRegistry()
        registry.register("agent-1", "investigator", "Agent 1",
                          capabilities=[AgentCapability(name="investigation", description="")])
        registry.record_success("agent-1", 100.0, 0.5)
        agent = registry.get_agent("agent-1")
        assert agent.successful_tasks == 1
        assert agent.avg_latency_ms == 100.0

    def test_record_failure(self):
        registry = AgentRegistry()
        registry.register("agent-1", "investigator", "Agent 1",
                          capabilities=[AgentCapability(name="investigation", description="")])
        registry.record_failure("agent-1")
        registry.record_failure("agent-1")
        registry.record_failure("agent-1")
        agent = registry.get_agent("agent-1")
        assert agent.status == "error"

    def test_get_stats(self):
        registry = AgentRegistry()
        registry.register("a1", "type1", "Agent 1",
                          capabilities=[AgentCapability(name="cap1", description="")])
        registry.register("a2", "type2", "Agent 2",
                          capabilities=[AgentCapability(name="cap2", description="")])
        stats = registry.get_stats()
        assert stats["total_agents"] == 2
        assert stats["enabled_agents"] == 2
