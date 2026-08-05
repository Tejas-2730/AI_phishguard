"""
PhishGuard AI – Multi-Agent Events
======================================
Phase 17: EventBus integration for the multi-agent system.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.event_bus import EventBus, EventType, event_bus

logger = logging.getLogger(__name__)


class AgentEvents:
    """Agent Events — manages EventBus integration for the multi-agent system."""

    AGENT_TASK_CREATED = "agent.task_created"
    AGENT_TASK_COMPLETED = "agent.task_completed"
    AGENT_TASK_FAILED = "agent.task_failed"
    AGENT_CONSENSUS_REACHED = "agent.consensus_reached"
    AGENT_DEBATE_STARTED = "agent.debate_started"
    AGENT_DEBATE_RESOLVED = "agent.debate_resolved"
    AGENT_PLAN_CREATED = "agent.plan_created"
    AGENT_PLAN_COMPLETED = "agent.plan_completed"

    def __init__(self, event_bus_instance=None) -> None:
        self.event_bus = event_bus_instance or event_bus
        self._event_count = 0
        logger.info("AgentEvents initialized")

    def publish_task_created(self, task_id: str, capability: str, priority: str, plan_id: str = "") -> None:
        self._event_count += 1
        self.event_bus.publish(
            EventType.PLAYBOOK_STARTED, source="multi_agent",
            data={"task_id": task_id, "capability": capability, "priority": priority, "plan_id": plan_id},
        )

    def publish_consensus_reached(self, topic: str, recommendation: str, score: float) -> None:
        self.event_bus.publish(
            EventType.RESPONSE_PLAN_CREATED, source="multi_agent",
            data={"topic": topic, "recommendation": recommendation, "consensus_score": score},
        )
