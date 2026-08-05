"""
PhishGuard AI – Autonomous SOC Agent
=====================================
Phase 12.1: Foundation layer for the Autonomous AI SOC Analyst.

The agent:
  1. Listens for SOC events via EventBus
  2. Evaluates event importance using rule-based triage
  3. Decides whether investigation is required
  4. Stores agent decisions in memory + database
  5. Prepares context for future investigation pipeline

No LLM integration yet. No automatic destructive actions.
"""

from src.services.enterprise_soc.agent.agent_orchestrator import AgentOrchestrator
from src.services.enterprise_soc.agent.agent_triager import AgentTriager
from src.services.enterprise_soc.agent.agent_memory import AgentMemory
from src.services.enterprise_soc.agent.agent_models import (
    AgentDecision,
    AgentState,
    AgentPriority,
    AgentAction,
    AgentStatus,
)
from src.services.enterprise_soc.agent.agent_config import (
    AGENT_NAME,
    AGENT_VERSION,
    SUPPORTED_EVENT_TYPES,
)

__all__ = [
    "AgentOrchestrator",
    "AgentTriager",
    "AgentMemory",
    "AgentDecision",
    "AgentState",
    "AgentPriority",
    "AgentAction",
    "AgentStatus",
    "AGENT_NAME",
    "AGENT_VERSION",
    "SUPPORTED_EVENT_TYPES",
]
