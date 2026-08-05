"""
PhishGuard AI – Multi-Agent Integration
==========================================
Phase 17: Wire the multi-agent system into the existing orchestrator and SOC Brain.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

from src.services.enterprise_soc.multi_agent.agents import MultiAgentOrchestrator
from src.services.enterprise_soc.multi_agent.planner import PlannerAgent
from src.services.enterprise_soc.multi_agent.coordinator import AgentCoordinator
from src.services.enterprise_soc.multi_agent.consensus_engine import ConsensusEngine
from src.services.enterprise_soc.multi_agent.debate_engine import DebateEngine
from src.services.enterprise_soc.multi_agent.agent_registry import AgentRegistry, AgentCapability
from src.services.enterprise_soc.multi_agent.task_marketplace import TaskMarketplace

logger = logging.getLogger(__name__)

_multi_agent_instance: Optional[Dict[str, Any]] = None


def create_multi_agent_system(
    investigation_engine: Any = None,
    reasoning_engine: Any = None,
    campaign_engine: Any = None,
    threat_hunter: Any = None,
    knowledge_graph: Any = None,
    priority_engine: Any = None,
    confidence_calibrator: Any = None,
    response_engine: Any = None,
    reporting_engine: Any = None,
    ai_assistant: Any = None,
    governance: Any = None,
    soc_brain: Any = None,
) -> Dict[str, Any]:
    """Create and wire the complete multi-agent system."""
    global _multi_agent_instance

    # Create orchestrator
    orchestrator = MultiAgentOrchestrator(
        investigation_engine=investigation_engine,
        reasoning_engine=reasoning_engine,
        campaign_engine=campaign_engine,
        threat_hunter=threat_hunter,
        knowledge_graph=knowledge_graph,
        priority_engine=priority_engine,
        confidence_calibrator=confidence_calibrator,
        response_engine=response_engine,
        reporting_engine=reporting_engine,
        ai_assistant=ai_assistant,
        governance=governance,
    )

    # Create supporting modules
    planner = PlannerAgent()
    coordinator = AgentCoordinator()
    consensus = ConsensusEngine()
    debate = DebateEngine()
    marketplace = TaskMarketplace()
    registry = AgentRegistry()

    # Register all agents in the registry
    agents = orchestrator.get_all_agents()
    for agent_type, agent_obj in agents.items():
        reg_agent = registry.register(
            agent_id=agent_type,
            agent_type=agent_type,
            name=agent_obj.name if hasattr(agent_obj, 'name') else agent_type,
            description=f"Specialized {agent_type} agent",
            capabilities=[
                AgentCapability(name=agent_type, description=f"Provides {agent_type} capabilities"),
            ],
        )
        logger.debug("Registered agent: %s", agent_type)

    _multi_agent_instance = {
        "orchestrator": orchestrator,
        "planner": planner,
        "coordinator": coordinator,
        "consensus": consensus,
        "debate": debate,
        "marketplace": marketplace,
        "registry": registry,
    }

    logger.info("Multi-agent system initialized with %d agents", len(agents))
    return _multi_agent_instance


def get_multi_agent_system() -> Optional[Dict[str, Any]]:
    """Get the multi-agent system singleton."""
    return _multi_agent_instance
