"""
PhishGuard AI – Autonomous SOC Brain
======================================
Phase 16: The central decision engine that coordinates every existing subsystem.

The SOC Brain is NOT another analysis engine.
It is the CENTRAL DECISION ENGINE that coordinates every existing subsystem.

Architecture:
  SOCBrain (coordinator)
    ├── DecisionEngine
    ├── PriorityEngine
    ├── TaskScheduler
    ├── ResourceOptimizer
    ├── PolicyEngine
    ├── PlaybookOptimizer
    ├── ConfidenceCalibrator
    ├── FeedbackEngine
    ├── ContinuousLearning
    ├── Explainability
    ├── Governance
    ├── BrainMetrics
    ├── BrainReports
    ├── BrainHealth
    └── BrainEvents (EventBus integration)

All modules reuse existing subsystems:
  - InvestigationEngine (Phase 12.2)
  - AIReasoningEngine (Phase 12.3)
  - AutonomousResponseEngine (Phase 12.4)
  - AIAnalystAgent (Phase 13)
  - CampaignEngine (Phase 14)
  - ThreatHuntingOrchestrator (Phase 15)
  - EventBus (Phase 11)
  - RBAC (Phase 11)
  - Connectors (Phase 12.5-12.7)
"""

from src.services.enterprise_soc.brain.brain_engine import SOCBrain, BrainConfig, BrainStatus
from src.services.enterprise_soc.brain.brain_models import (
    BrainDecision,
    BrainDecisionType,
    BrainTask,
    BrainTaskType,
    BrainMemory,
    BrainFeedback,
    BrainPolicy,
    BrainGovernanceRecord,
    BrainMetric,
    BrainDecisionOutcome,
    AlternativeOption,
    PriorityScores,
    ConfidenceBreakdown,
    ResourceUsage,
)
from src.services.enterprise_soc.brain.decision_engine import DecisionEngine
from src.services.enterprise_soc.brain.decision_memory import DecisionMemory
from src.services.enterprise_soc.brain.task_scheduler import TaskScheduler
from src.services.enterprise_soc.brain.priority_engine import PriorityEngine
from src.services.enterprise_soc.brain.resource_optimizer import ResourceOptimizer
from src.services.enterprise_soc.brain.goal_manager import GoalManager
from src.services.enterprise_soc.brain.policy_engine import PolicyEngine
from src.services.enterprise_soc.brain.playbook_optimizer import PlaybookOptimizer
from src.services.enterprise_soc.brain.confidence_calibration import ConfidenceCalibrator
from src.services.enterprise_soc.brain.feedback_engine import FeedbackEngine
from src.services.enterprise_soc.brain.continuous_learning import ContinuousLearning
from src.services.enterprise_soc.brain.explainability import Explainability
from src.services.enterprise_soc.brain.governance import Governance
from src.services.enterprise_soc.brain.brain_metrics import BrainMetrics
from src.services.enterprise_soc.brain.brain_reports import BrainReports
from src.services.enterprise_soc.brain.brain_health import BrainHealth
from src.services.enterprise_soc.brain.brain_events import BrainEvents
from src.services.enterprise_soc.brain.brain_api import BrainAPI

__all__ = [
    "SOCBrain", "BrainConfig", "BrainStatus",
    "BrainDecision", "BrainDecisionType", "BrainTask", "BrainTaskType",
    "BrainMemory", "BrainFeedback", "BrainPolicy", "BrainGovernanceRecord",
    "BrainMetric", "BrainDecisionOutcome", "AlternativeOption",
    "PriorityScores", "ConfidenceBreakdown", "ResourceUsage",
    "DecisionEngine", "DecisionMemory", "TaskScheduler", "PriorityEngine",
    "ResourceOptimizer", "GoalManager", "PolicyEngine", "PlaybookOptimizer",
    "ConfidenceCalibrator", "FeedbackEngine", "ContinuousLearning",
    "Explainability", "Governance", "BrainMetrics", "BrainReports",
    "BrainHealth", "BrainEvents", "BrainAPI",
]
