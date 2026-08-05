"""
PhishGuard AI – SOAR Response Models
======================================
Phase 12.4: Data models for autonomous response & SOAR automation.

Defines the action types, approval levels, execution status,
and rollback definitions for the response pipeline.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class ResponseActionType(str, Enum):
    """Types of response actions that can be executed."""
    # IOC actions
    BLOCK_DOMAIN = "block_domain"
    BLOCK_IP = "block_ip"
    BLOCK_HASH = "block_hash"
    UNBLOCK_DOMAIN = "unblock_domain"
    UNBLOCK_IP = "unblock_ip"

    # Identity actions
    FORCE_PASSWORD_RESET = "force_password_reset"
    DISABLE_ACCOUNT = "disable_account"
    ENABLE_ACCOUNT = "enable_account"

    # Endpoint actions
    ISOLATE_HOST = "isolate_host"
    RELEASE_HOST = "release_host"
    KILL_PROCESS = "kill_process"

    # Email actions
    QUARANTINE_EMAIL = "quarantine_email"
    RELEASE_EMAIL = "release_email"

    # Network actions
    ADD_TO_BLACKLIST = "add_to_blacklist"
    REMOVE_FROM_BLACKLIST = "remove_from_blacklist"
    ADD_TO_WHITELIST = "add_to_whitelist"

    # Notification actions
    NOTIFY_ANALYST = "notify_analyst"
    NOTIFY_MANAGER = "notify_manager"
    NOTIFY_USER = "notify_user"

    # Investigation actions
    ESCALATE_INCIDENT = "escalate_incident"
    CREATE_CASE = "create_case"
    UPDATE_CASE = "update_case"

    # Documentation
    DOCUMENT_FINDINGS = "document_findings"
    UPDATE_INTELLIGENCE = "update_intelligence"


class ResponseActionCategory(str, Enum):
    """Category grouping for actions."""
    BLOCK = "block"
    REMEDIATE = "remediate"
    IDENTITY = "identity"
    ENDPOINT = "endpoint"
    EMAIL = "email"
    NETWORK = "network"
    NOTIFY = "notify"
    INVESTIGATE = "investigate"
    DOCUMENT = "document"


class ResponsePriority(str, Enum):
    """Execution priority for response actions."""
    IMMEDIATE = "immediate"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ActionStatus(str, Enum):
    """Lifecycle status of a response action."""
    PENDING = "pending"
    VALIDATED = "validated"
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXECUTING = "executing"
    COMPLETED = "completed"
    FAILED = "failed"
    ROLLED_BACK = "rolled_back"


class ApprovalDecision(str, Enum):
    """Possible approval decisions."""
    APPROVED = "approved"
    REJECTED = "rejected"
    PENDING = "pending"


class RiskLevel(str, Enum):
    """Risk level for approval routing."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# ── Rollback Definition ──────────────────────────────────────────

# Map every forward action to its rollback action
ROLLBACK_MAP: Dict[ResponseActionType, Optional[ResponseActionType]] = {
    ResponseActionType.BLOCK_DOMAIN: ResponseActionType.UNBLOCK_DOMAIN,
    ResponseActionType.BLOCK_IP: ResponseActionType.UNBLOCK_IP,
    ResponseActionType.BLOCK_HASH: None,  # Cannot unblock hashes
    ResponseActionType.UNBLOCK_DOMAIN: ResponseActionType.BLOCK_DOMAIN,
    ResponseActionType.UNBLOCK_IP: ResponseActionType.BLOCK_IP,
    ResponseActionType.FORCE_PASSWORD_RESET: None,  # Cannot undo password reset
    ResponseActionType.DISABLE_ACCOUNT: ResponseActionType.ENABLE_ACCOUNT,
    ResponseActionType.ENABLE_ACCOUNT: ResponseActionType.DISABLE_ACCOUNT,
    ResponseActionType.ISOLATE_HOST: ResponseActionType.RELEASE_HOST,
    ResponseActionType.RELEASE_HOST: ResponseActionType.ISOLATE_HOST,
    ResponseActionType.KILL_PROCESS: None,  # Cannot revive processes
    ResponseActionType.QUARANTINE_EMAIL: ResponseActionType.RELEASE_EMAIL,
    ResponseActionType.RELEASE_EMAIL: ResponseActionType.QUARANTINE_EMAIL,
    ResponseActionType.ADD_TO_BLACKLIST: ResponseActionType.REMOVE_FROM_BLACKLIST,
    ResponseActionType.REMOVE_FROM_BLACKLIST: ResponseActionType.ADD_TO_BLACKLIST,
    ResponseActionType.ADD_TO_WHITELIST: None,
    ResponseActionType.NOTIFY_ANALYST: None,  # Cannot un-notify
    ResponseActionType.NOTIFY_MANAGER: None,
    ResponseActionType.NOTIFY_USER: None,
    ResponseActionType.ESCALATE_INCIDENT: None,
    ResponseActionType.CREATE_CASE: None,  # Cannot un-create case
    ResponseActionType.UPDATE_CASE: None,
    ResponseActionType.DOCUMENT_FINDINGS: None,
    ResponseActionType.UPDATE_INTELLIGENCE: None,
}

# Map action types to categories
ACTION_CATEGORY_MAP: Dict[ResponseActionType, ResponseActionCategory] = {
    ResponseActionType.BLOCK_DOMAIN: ResponseActionCategory.BLOCK,
    ResponseActionType.BLOCK_IP: ResponseActionCategory.BLOCK,
    ResponseActionType.BLOCK_HASH: ResponseActionCategory.BLOCK,
    ResponseActionType.UNBLOCK_DOMAIN: ResponseActionCategory.BLOCK,
    ResponseActionType.UNBLOCK_IP: ResponseActionCategory.BLOCK,
    ResponseActionType.FORCE_PASSWORD_RESET: ResponseActionCategory.IDENTITY,
    ResponseActionType.DISABLE_ACCOUNT: ResponseActionCategory.IDENTITY,
    ResponseActionType.ENABLE_ACCOUNT: ResponseActionCategory.IDENTITY,
    ResponseActionType.ISOLATE_HOST: ResponseActionCategory.ENDPOINT,
    ResponseActionType.RELEASE_HOST: ResponseActionCategory.ENDPOINT,
    ResponseActionType.KILL_PROCESS: ResponseActionCategory.ENDPOINT,
    ResponseActionType.QUARANTINE_EMAIL: ResponseActionCategory.EMAIL,
    ResponseActionType.RELEASE_EMAIL: ResponseActionCategory.EMAIL,
    ResponseActionType.ADD_TO_BLACKLIST: ResponseActionCategory.NETWORK,
    ResponseActionType.REMOVE_FROM_BLACKLIST: ResponseActionCategory.NETWORK,
    ResponseActionType.ADD_TO_WHITELIST: ResponseActionCategory.NETWORK,
    ResponseActionType.NOTIFY_ANALYST: ResponseActionCategory.NOTIFY,
    ResponseActionType.NOTIFY_MANAGER: ResponseActionCategory.NOTIFY,
    ResponseActionType.NOTIFY_USER: ResponseActionCategory.NOTIFY,
    ResponseActionType.ESCALATE_INCIDENT: ResponseActionCategory.INVESTIGATE,
    ResponseActionType.CREATE_CASE: ResponseActionCategory.INVESTIGATE,
    ResponseActionType.UPDATE_CASE: ResponseActionCategory.INVESTIGATE,
    ResponseActionType.DOCUMENT_FINDINGS: ResponseActionCategory.DOCUMENT,
    ResponseActionType.UPDATE_INTELLIGENCE: ResponseActionCategory.DOCUMENT,
}

# Risk-based approval role requirements
APPROVAL_ROLE_MAP: Dict[RiskLevel, str] = {
    RiskLevel.LOW: "AUTO",             # Automatic — no approval needed
    RiskLevel.MEDIUM: "ANALYST",       # SOC analyst approval
    RiskLevel.HIGH: "SENIOR_ANALYST",  # Senior analyst approval
    RiskLevel.CRITICAL: "SOC_MANAGER", # SOC manager approval
}


# ── Data Classes ──────────────────────────────────────────────────

@dataclass
class ResponseAction:
    """A single, validated response action ready for execution."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    action_type: ResponseActionType = ResponseActionType.NOTIFY_ANALYST
    target: str = ""
    priority: ResponsePriority = ResponsePriority.MEDIUM
    category: ResponseActionCategory = ResponseActionCategory.NOTIFY
    reasoning: str = ""
    confidence: float = 0.0
    evidence_refs: List[str] = field(default_factory=list)
    status: ActionStatus = ActionStatus.PENDING
    risk_level: RiskLevel = RiskLevel.LOW
    requires_approval: bool = True
    rollback_action: Optional[ResponseActionType] = None
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "action_type": self.action_type.value,
            "target": self.target,
            "priority": self.priority.value,
            "category": self.category.value,
            "reasoning": self.reasoning,
            "confidence": round(self.confidence, 2),
            "evidence_refs": self.evidence_refs[:3],
            "status": self.status.value,
            "risk_level": self.risk_level.value,
            "requires_approval": self.requires_approval,
            "rollback_action": self.rollback_action.value if self.rollback_action else None,
            "created_at": self.created_at,
        }


@dataclass
class ResponsePlan:
    """A complete response plan containing multiple actions."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    reasoning_id: str = ""
    investigation_id: str = ""
    actions: List[ResponseAction] = field(default_factory=list)
    status: str = "planning"  # planning, pending_approval, executing, completed, partially_completed, failed
    risk_score: float = 0.0
    risk_level: RiskLevel = RiskLevel.LOW
    summary: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    completed_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "reasoning_id": self.reasoning_id,
            "investigation_id": self.investigation_id,
            "action_count": len(self.actions),
            "actions": [a.to_dict() for a in self.actions],
            "status": self.status,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level.value,
            "summary": self.summary,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "completed_at": self.completed_at,
        }

    @property
    def pending_approval_count(self) -> int:
        return sum(1 for a in self.actions if a.status == ActionStatus.PENDING_APPROVAL)

    @property
    def approved_count(self) -> int:
        return sum(1 for a in self.actions if a.status == ActionStatus.APPROVED)

    @property
    def completed_count(self) -> int:
        return sum(1 for a in self.actions if a.status == ActionStatus.COMPLETED)

    @property
    def rejected_count(self) -> int:
        return sum(1 for a in self.actions if a.status == ActionStatus.REJECTED)

    @property
    def failed_count(self) -> int:
        return sum(1 for a in self.actions if a.status == ActionStatus.FAILED)


@dataclass
class ApprovalRecord:
    """Record of an approval decision for an action."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    response_id: str = ""
    action_id: str = ""
    approver_role: str = ""
    decision: ApprovalDecision = ApprovalDecision.PENDING
    reason: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "response_id": self.response_id,
            "action_id": self.action_id,
            "approver_role": self.approver_role,
            "decision": self.decision.value,
            "reason": self.reason,
            "timestamp": self.timestamp,
        }


@dataclass
class ExecutionStep:
    """A single step in a response execution."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    action_id: str = ""
    step_type: str = ""
    status: str = "pending"  # pending, running, completed, failed, rolled_back
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "action_id": self.action_id,
            "step_type": self.step_type,
            "status": self.status,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "result": self.result,
            "error": self.error,
        }


@dataclass
class ExecutionReport:
    """Complete report of a response execution."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    response_id: str = ""
    status: str = "pending"  # pending, executing, completed, partially_completed, failed
    steps: List[ExecutionStep] = field(default_factory=list)
    total_steps: int = 0
    completed_steps: int = 0
    failed_steps: int = 0
    execution_time_ms: float = 0.0
    rollback_available: bool = False
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    completed_at: Optional[str] = None
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "response_id": self.response_id,
            "status": self.status,
            "steps": [s.to_dict() for s in self.steps],
            "total_steps": self.total_steps,
            "completed_steps": self.completed_steps,
            "failed_steps": self.failed_steps,
            "execution_time_ms": round(self.execution_time_ms, 1),
            "rollback_available": self.rollback_available,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "error_count": len(self.errors),
        }
