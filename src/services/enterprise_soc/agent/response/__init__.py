"""
PhishGuard AI – Autonomous Response & SOAR Module
====================================================
Phase 12.4: Converts AI reasoning into autonomous response actions
with approval workflows, execution, and rollback.

Provides:
  - AutonomousResponseEngine: Full pipeline orchestrator
  - ResponsePlanner: AI recommendation → executable actions
  - ActionValidator: Pre-flight permission/validity checks
  - ApprovalManager: Role-based approval workflow
  - PlaybookExecutor: Action execution via PlaybookEngine
  - RollbackManager: Reversal capability for executed actions
  - ResponseMemory: Persistent storage for all response data
"""

from src.services.enterprise_soc.agent.response.response_engine import (
    AutonomousResponseEngine,
)
from src.services.enterprise_soc.agent.response.response_planner import (
    ResponsePlanner,
)
from src.services.enterprise_soc.agent.response.action_validator import (
    ActionValidator,
    ValidationResult,
)
from src.services.enterprise_soc.agent.response.approval_manager import (
    ApprovalManager,
)
from src.services.enterprise_soc.agent.response.playbook_executor import (
    PlaybookExecutor,
)
from src.services.enterprise_soc.agent.response.rollback_manager import (
    RollbackManager,
)
from src.services.enterprise_soc.agent.response.response_memory import (
    ResponseMemory,
)
from src.services.enterprise_soc.agent.response.response_models import (
    ResponseAction,
    ResponseActionType,
    ResponseActionCategory,
    ResponsePlan,
    ApprovalRecord,
    ExecutionReport,
    ExecutionStep,
    ActionStatus,
    ApprovalDecision,
    RiskLevel,
    ResponsePriority,
    ROLLBACK_MAP,
    APPROVAL_ROLE_MAP,
)

__all__ = [
    "AutonomousResponseEngine",
    "ResponsePlanner",
    "ActionValidator",
    "ValidationResult",
    "ApprovalManager",
    "PlaybookExecutor",
    "RollbackManager",
    "ResponseMemory",
    "ResponseAction",
    "ResponseActionType",
    "ResponseActionCategory",
    "ResponsePlan",
    "ApprovalRecord",
    "ExecutionReport",
    "ExecutionStep",
    "ActionStatus",
    "ApprovalDecision",
    "RiskLevel",
    "ResponsePriority",
    "ROLLBACK_MAP",
    "APPROVAL_ROLE_MAP",
]
