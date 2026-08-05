"""
PhishGuard AI – Multi-Agent Registry
=======================================
Phase 17: Track available agents, capabilities, health, latency, cost, accuracy, load.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Set

logger = logging.getLogger(__name__)


@dataclass
class AgentCapability:
    """A capability that an agent provides."""
    name: str
    description: str
    input_type: str = "dict"
    output_type: str = "dict"
    estimated_cost: float = 1.0
    estimated_duration_ms: float = 1000.0
    required_permissions: List[str] = field(default_factory=list)


@dataclass
class AgentInstance:
    """A registered agent instance with runtime metadata."""
    agent_id: str
    agent_type: str
    name: str
    description: str
    version: str = "1.0.0"
    capabilities: List[AgentCapability] = field(default_factory=list)
    enabled: bool = True
    status: str = "idle"  # idle, busy, error, offline
    current_load: int = 0
    max_load: int = 5
    total_tasks: int = 0
    successful_tasks: int = 0
    failed_tasks: int = 0
    avg_latency_ms: float = 0.0
    avg_cost: float = 0.0
    accuracy: float = 1.0
    last_heartbeat: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    metadata: Dict[str, Any] = field(default_factory=dict)

    def success_rate(self) -> float:
        total = self.successful_tasks + self.failed_tasks
        return self.successful_tasks / total if total > 0 else 1.0


class AgentRegistry:
    """
    Agent Registry — tracks all available agents, their capabilities, and runtime health.

    Provides agent discovery, capability matching, and load-aware routing.
    """

    def __init__(self) -> None:
        self._agents: Dict[str, AgentInstance] = {}
        self._capability_index: Dict[str, Set[str]] = {}  # capability -> {agent_ids}
        self._type_index: Dict[str, Set[str]] = {}  # agent_type -> {agent_ids}
        logger.info("AgentRegistry initialized")

    def register(
        self,
        agent_id: str,
        agent_type: str,
        name: str,
        description: str = "",
        version: str = "1.0.0",
        capabilities: Optional[List[AgentCapability]] = None,
        max_load: int = 5,
    ) -> AgentInstance:
        """Register a new agent."""
        agent = AgentInstance(
            agent_id=agent_id,
            agent_type=agent_type,
            name=name,
            description=description,
            version=version,
            capabilities=capabilities or [],
            max_load=max_load,
        )
        self._agents[agent_id] = agent

        # Index by type
        if agent_type not in self._type_index:
            self._type_index[agent_type] = set()
        self._type_index[agent_type].add(agent_id)

        # Index by capability
        for cap in agent.capabilities:
            if cap.name not in self._capability_index:
                self._capability_index[cap.name] = set()
            self._capability_index[cap.name].add(agent_id)

        logger.info("Agent registered: %s (%s) type=%s", name, agent_id[:8], agent_type)
        return agent

    def unregister(self, agent_id: str) -> bool:
        """Remove an agent from the registry."""
        agent = self._agents.pop(agent_id, None)
        if not agent:
            return False

        # Remove from indexes
        type_set = self._type_index.get(agent.agent_type, set())
        type_set.discard(agent_id)

        for cap in agent.capabilities:
            cap_set = self._capability_index.get(cap.name, set())
            cap_set.discard(agent_id)

        return True

    def get_agent(self, agent_id: str) -> Optional[AgentInstance]:
        return self._agents.get(agent_id)

    def get_agents_by_type(self, agent_type: str) -> List[AgentInstance]:
        ids = self._type_index.get(agent_type, set())
        return [self._agents[a] for a in ids if a in self._agents]

    def get_agents_by_capability(self, capability: str) -> List[AgentInstance]:
        ids = self._capability_index.get(capability, set())
        return [self._agents[a] for a in ids if a in self._agents]

    def find_best_agent(self, capability: str) -> Optional[AgentInstance]:
        """Find the best available agent for a capability."""
        candidates = self.get_agents_by_capability(capability)
        available = [
            a for a in candidates
            if a.enabled and a.status != "error" and a.current_load < a.max_load
        ]
        if not available:
            return None

        # Sort by load (least loaded first), then accuracy (highest first)
        available.sort(key=lambda a: (a.current_load, -a.accuracy))
        return available[0]

    def record_success(self, agent_id: str, latency_ms: float, cost: float = 0.0) -> None:
        agent = self._agents.get(agent_id)
        if agent:
            agent.successful_tasks += 1
            agent.total_tasks += 1
            agent.current_load = max(0, agent.current_load - 1)
            agent.avg_latency_ms = (agent.avg_latency_ms * (agent.total_tasks - 1) + latency_ms) / agent.total_tasks
            agent.avg_cost = (agent.avg_cost * (agent.total_tasks - 1) + cost) / agent.total_tasks
            agent.accuracy = agent.success_rate()
            agent.last_heartbeat = datetime.now(timezone.utc).isoformat()

    def record_failure(self, agent_id: str) -> None:
        agent = self._agents.get(agent_id)
        if agent:
            agent.failed_tasks += 1
            agent.total_tasks += 1
            agent.current_load = max(0, agent.current_load - 1)
            agent.accuracy = agent.success_rate()
            if agent.failed_tasks >= 3:
                agent.status = "error"

    def increment_load(self, agent_id: str) -> bool:
        """Increment agent load and return False if at capacity."""
        agent = self._agents.get(agent_id)
        if not agent or agent.current_load >= agent.max_load:
            return False
        agent.current_load += 1
        agent.status = "busy"
        return True

    def set_status(self, agent_id: str, status: str) -> bool:
        agent = self._agents.get(agent_id)
        if not agent:
            return False
        agent.status = status
        return True

    def heartbeat(self, agent_id: str) -> bool:
        agent = self._agents.get(agent_id)
        if not agent:
            return False
        agent.last_heartbeat = datetime.now(timezone.utc).isoformat()
        if agent.status == "error" and agent.failed_tasks < 3:
            agent.status = "idle"
        return True

    def get_all_agents(self) -> List[AgentInstance]:
        return list(self._agents.values())

    def get_stats(self) -> Dict[str, Any]:
        agents = self._agents.values()
        return {
            "total_agents": len(agents),
            "enabled_agents": sum(1 for a in agents if a.enabled),
            "busy_agents": sum(1 for a in agents if a.status == "busy"),
            "error_agents": sum(1 for a in agents if a.status == "error"),
            "total_tasks_completed": sum(a.total_tasks for a in agents),
            "avg_accuracy": sum(a.accuracy for a in agents) / len(agents) if agents else 0.0,
            "by_type": {
                t: len(ids) for t, ids in self._type_index.items()
            },
        }
