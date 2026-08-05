"""
PhishGuard AI – Autonomous Multi-Agent Security Intelligence Platform
=========================================================================
Phase 17: The SOC Brain becomes the COMMANDER.
Every specialized AI agent becomes a worker.

Architecture:
  SOC Brain (Commander)
    │
    ├── Planner Agent
    │   └── Break objectives into tasks, estimate cost/priority, assign agents
    │
    ├── Task Marketplace
    │   └── Task Queue, Priority Queue, Dependency Graph, Leasing, Retry, DLQ
    │
    ├── Agent Coordinator
    │   └── Parallel/sequential execution, sync, timeout, cancellation, retries
    │
    ├── Agent Registry
    │   └── Track capabilities, health, latency, cost, accuracy, load
    │
    ├── Specialized Agents
    │   ├── InvestigatorAgent    → InvestigationEngine (Phase 12.2)
    │   ├── ReasoningAgent       → AIReasoningEngine (Phase 12.3)
    │   ├── CampaignAgent        → CampaignEngine (Phase 14)
    │   ├── ThreatHunterAgent    → ThreatHuntingOrchestrator (Phase 15)
    │   ├── KnowledgeGraphAgent  → CyberKnowledgeGraph (Phase 15)
    │   ├── RiskAgent            → Risk/Priority engines (Phase 16)
    │   ├── PredictionAgent      → Prediction engines (Phase 15)
    │   ├── SOARAgent            → AutonomousResponseEngine (Phase 12.4)
    │   ├── ExecutiveAdvisorAgent → Reporting/ExecutiveSummary
    │   └── GovernanceAgent      → Governance engine (Phase 16)
    │
    ├── Consensus Engine
    │   └── Primary recommendation, minority opinions, conflict analysis
    │
    └── Debate Engine
        └── Challenge findings, request evidence, suggest alternatives
"""

from src.services.enterprise_soc.multi_agent.coordinator import AgentCoordinator
from src.services.enterprise_soc.multi_agent.planner import PlannerAgent, Plan, PlanStep
from src.services.enterprise_soc.multi_agent.consensus_engine import ConsensusEngine, ConsensusResult, AgreementLevel
from src.services.enterprise_soc.multi_agent.debate_engine import DebateEngine, DebateRound, DebatePosition
from src.services.enterprise_soc.multi_agent.shared_memory import SharedMemory, SharedContext
from src.services.enterprise_soc.multi_agent.context_manager import ContextManager
from src.services.enterprise_soc.multi_agent.agent_registry import AgentRegistry, AgentCapability, AgentInstance
from src.services.enterprise_soc.multi_agent.agent_scheduler import AgentScheduler
from src.services.enterprise_soc.multi_agent.task_marketplace import TaskMarketplace, MarketplaceTask, TaskPriority
from src.services.enterprise_soc.multi_agent.agent_metrics import AgentMetrics
from src.services.enterprise_soc.multi_agent.agent_health import AgentHealth
from src.services.enterprise_soc.multi_agent.agent_events import AgentEvents
from src.services.enterprise_soc.multi_agent.agent_reports import AgentReports
from src.services.enterprise_soc.multi_agent.agents import (
    InvestigatorAgent,
    ReasoningAgent,
    CampaignAgent,
    ThreatHunterAgent,
    KnowledgeGraphAgent,
    RiskAgent,
    PredictionAgent,
    SOARAgent,
    ExecutiveAdvisorAgent,
    GovernanceAgent,
    MultiAgentOrchestrator,
)

__all__ = [
    "AgentCoordinator", "PlannerAgent", "Plan", "PlanStep",
    "ConsensusEngine", "ConsensusResult", "AgreementLevel",
    "DebateEngine", "DebateRound", "DebatePosition",
    "SharedMemory", "SharedContext", "ContextManager",
    "AgentRegistry", "AgentCapability", "AgentInstance",
    "AgentScheduler", "TaskMarketplace", "MarketplaceTask", "TaskPriority",
    "AgentMetrics", "AgentHealth", "AgentEvents", "AgentReports",
    "InvestigatorAgent", "ReasoningAgent", "CampaignAgent",
    "ThreatHunterAgent", "KnowledgeGraphAgent", "RiskAgent",
    "PredictionAgent", "SOARAgent", "ExecutiveAdvisorAgent",
    "GovernanceAgent", "MultiAgentOrchestrator",
]
