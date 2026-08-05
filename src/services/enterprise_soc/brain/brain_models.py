"""
PhishGuard AI – SOC Brain Data Models
=======================================
Phase 16: Data models for the Autonomous SOC Brain decision engine.

Every decision includes confidence, reasoning, supporting evidence,
expected outcome, and alternative options.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set


# ════════════════════════════════════════════════════════════════════════════
#  Decision Types
# ════════════════════════════════════════════════════════════════════════════


class BrainDecisionType(str, Enum):
    """All possible decisions the SOC Brain can make."""
    INVESTIGATE = "investigate"
    IGNORE = "ignore"
    CORRELATE = "correlate"
    ESCALATE = "escalate"
    HUNT = "hunt"
    CONTAIN = "contain"
    BLOCK = "block"
    NOTIFY = "notify"
    CLOSE = "close"
    MONITOR = "monitor"
    DEFER = "defer"


class BrainDecisionOutcome(str, Enum):
    """Outcome of a brain decision execution."""
    PENDING = "pending"
    SUCCESS = "success"
    FAILURE = "failure"
    PARTIAL = "partial"
    CANCELLED = "cancelled"
    ROLLED_BACK = "rolled_back"


class BrainPriority(str, Enum):
    """Priority levels for brain decisions."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class BrainTaskType(str, Enum):
    """Types of tasks the SOC Brain can schedule."""
    INVESTIGATION = "investigation"
    HUNT = "hunt"
    PLAYBOOK = "playbook"
    CONNECTOR = "connector"
    REPORT = "report"
    PREDICTION_REFRESH = "prediction_refresh"
    CAMPAIGN_UPDATE = "campaign_update"
    GRAPH_UPDATE = "graph_update"
    ANALYSIS = "analysis"
    NOTIFICATION = "notification"
    CLEANUP = "cleanup"


class BrainTaskStatus(str, Enum):
    """Status of a brain task."""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    DEFERRED = "deferred"


# ════════════════════════════════════════════════════════════════════════════
#  Core Data Models
# ════════════════════════════════════════════════════════════════════════════


@dataclass
class PriorityScores:
    """Multi-dimensional priority scores for a decision."""
    incident_priority: float = 0.0
    campaign_priority: float = 0.0
    business_priority: float = 0.0
    threat_priority: float = 0.0
    executive_priority: float = 0.0
    response_priority: float = 0.0
    global_priority: float = 0.0

    def to_dict(self) -> Dict[str, float]:
        return {
            "incident_priority": round(self.incident_priority, 3),
            "campaign_priority": round(self.campaign_priority, 3),
            "business_priority": round(self.business_priority, 3),
            "threat_priority": round(self.threat_priority, 3),
            "executive_priority": round(self.executive_priority, 3),
            "response_priority": round(self.response_priority, 3),
            "global_priority": round(self.global_priority, 3),
        }


@dataclass
class AlternativeOption:
    """An alternative decision option that was considered."""
    decision_type: BrainDecisionType = BrainDecisionType.MONITOR
    confidence: float = 0.0
    reasoning: str = ""
    expected_outcome: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision_type": self.decision_type.value,
            "confidence": round(self.confidence, 3),
            "reasoning": self.reasoning,
            "expected_outcome": self.expected_outcome,
        }


@dataclass
class ConfidenceBreakdown:
    """Breakdown of confidence from all subsystems."""
    detection_confidence: float = 0.0
    reasoning_confidence: float = 0.0
    analyst_confidence: float = 0.0
    campaign_confidence: float = 0.0
    prediction_confidence: float = 0.0
    threat_hunt_confidence: float = 0.0
    knowledge_graph_confidence: float = 0.0
    overall_confidence: float = 0.0

    def to_dict(self) -> Dict[str, float]:
        return {
            "detection_confidence": round(self.detection_confidence, 3),
            "reasoning_confidence": round(self.reasoning_confidence, 3),
            "analyst_confidence": round(self.analyst_confidence, 3),
            "campaign_confidence": round(self.campaign_confidence, 3),
            "prediction_confidence": round(self.prediction_confidence, 3),
            "threat_hunt_confidence": round(self.threat_hunt_confidence, 3),
            "knowledge_graph_confidence": round(self.knowledge_graph_confidence, 3),
            "overall_confidence": round(self.overall_confidence, 3),
        }


@dataclass
class ResourceUsage:
    """Resource usage tracking for a decision or task."""
    estimated_cost: float = 0.0
    actual_cost: float = 0.0
    estimated_duration_ms: float = 0.0
    actual_duration_ms: float = 0.0
    llm_calls: int = 0
    api_calls: int = 0
    db_queries: int = 0
    cache_hits: int = 0
    cache_misses: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "estimated_cost": round(self.estimated_cost, 4),
            "actual_cost": round(self.actual_cost, 4),
            "estimated_duration_ms": round(self.estimated_duration_ms, 1),
            "actual_duration_ms": round(self.actual_duration_ms, 1),
            "llm_calls": self.llm_calls,
            "api_calls": self.api_calls,
            "db_queries": self.db_queries,
            "cache_hits": self.cache_hits,
            "cache_misses": self.cache_misses,
        }


@dataclass
class BrainDecision:
    """
    A complete decision made by the SOC Brain.

    Every decision includes:
      - decision_type: What to do (investigate, ignore, correlate, etc.)
      - confidence: How confident the brain is
      - reasoning: Human-readable reasoning chain
      - supporting_evidence: Evidence that supports the decision
      - expected_outcome: What the brain expects to happen
      - alternative_options: Other options the brain considered
    """
    decision_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    decision_type: BrainDecisionType = BrainDecisionType.MONITOR
    status: str = "pending"
    priority: BrainPriority = BrainPriority.MEDIUM

    # Source
    source_type: str = ""  # alert, hunt, campaign, investigation, prediction, recommendation
    source_id: str = ""
    source_summary: str = ""

    # Decision details
    confidence: float = 0.0
    reasoning: str = ""
    supporting_evidence: List[Dict[str, Any]] = field(default_factory=list)
    expected_outcome: str = ""
    alternative_options: List[AlternativeOption] = field(default_factory=list)

    # Priority scores
    priority_scores: PriorityScores = field(default_factory=PriorityScores)

    # Confidence breakdown
    confidence_breakdown: ConfidenceBreakdown = field(default_factory=ConfidenceBreakdown)

    # Execution
    action_taken: str = ""
    executed_by: str = "system"
    executed_at: Optional[str] = None
    result: Dict[str, Any] = field(default_factory=dict)
    outcome: BrainDecisionOutcome = BrainDecisionOutcome.PENDING

    # Governance
    requires_approval: bool = False
    approved_by: str = ""
    approved_at: Optional[str] = None
    governance_id: str = ""

    # Resource tracking
    resource_usage: ResourceUsage = field(default_factory=ResourceUsage)

    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision_id": self.decision_id,
            "decision_type": self.decision_type.value,
            "status": self.status,
            "priority": self.priority.value,
            "source_type": self.source_type,
            "source_id": self.source_id,
            "source_summary": self.source_summary,
            "confidence": round(self.confidence, 3),
            "reasoning": self.reasoning,
            "supporting_evidence": self.supporting_evidence[:20],
            "expected_outcome": self.expected_outcome,
            "alternative_options": [a.to_dict() for a in self.alternative_options[:5]],
            "priority_scores": self.priority_scores.to_dict(),
            "confidence_breakdown": self.confidence_breakdown.to_dict(),
            "action_taken": self.action_taken,
            "executed_by": self.executed_by,
            "executed_at": self.executed_at,
            "result": self.result,
            "outcome": self.outcome.value,
            "requires_approval": self.requires_approval,
            "approved_by": self.approved_by,
            "governance_id": self.governance_id,
            "resource_usage": self.resource_usage.to_dict(),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    def to_summary(self) -> Dict[str, Any]:
        return {
            "decision_id": self.decision_id,
            "decision_type": self.decision_type.value,
            "status": self.status,
            "priority": self.priority.value,
            "source_type": self.source_type,
            "confidence": round(self.confidence, 3),
            "reasoning": self.reasoning[:200],
            "expected_outcome": self.expected_outcome[:200],
            "global_priority": round(self.priority_scores.global_priority, 3),
            "outcome": self.outcome.value,
            "created_at": self.created_at,
        }


@dataclass
class BrainTask:
    """A task scheduled by the SOC Brain."""
    task_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    task_type: BrainTaskType = BrainTaskType.ANALYSIS
    status: BrainTaskStatus = BrainTaskStatus.PENDING
    priority: BrainPriority = BrainPriority.MEDIUM

    title: str = ""
    description: str = ""

    # Scheduling
    scheduled_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    deadline_at: Optional[str] = None

    # Dependencies
    depends_on: List[str] = field(default_factory=list)
    decision_id: str = ""

    # Execution
    owner: str = "system"
    config: Dict[str, Any] = field(default_factory=dict)
    result: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    retry_count: int = 0
    max_retries: int = 3

    # Resource tracking
    resource_usage: ResourceUsage = field(default_factory=ResourceUsage)

    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "task_id": self.task_id,
            "task_type": self.task_type.value,
            "status": self.status.value,
            "priority": self.priority.value,
            "title": self.title,
            "description": self.description[:200],
            "scheduled_at": self.scheduled_at,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "deadline_at": self.deadline_at,
            "depends_on": self.depends_on,
            "decision_id": self.decision_id,
            "owner": self.owner,
            "retry_count": self.retry_count,
            "max_retries": self.max_retries,
            "error_count": len(self.errors),
            "resource_usage": self.resource_usage.to_dict(),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass
class BrainMemory:
    """A memory entry in the SOC Brain's persistent memory."""
    memory_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    memory_key: str = ""
    memory_type: str = "pattern"  # pattern, insight, correlation, lesson, metric
    data: Dict[str, Any] = field(default_factory=dict)
    tags: List[str] = field(default_factory=list)
    confidence: float = 0.0
    ttl_hours: Optional[int] = None
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    expires_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "memory_id": self.memory_id,
            "memory_key": self.memory_key,
            "memory_type": self.memory_type,
            "data": self.data,
            "tags": self.tags,
            "confidence": round(self.confidence, 3),
            "ttl_hours": self.ttl_hours,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
        }


@dataclass
class BrainFeedback:
    """Feedback on a brain decision for continuous learning."""
    feedback_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    decision_id: str = ""
    source: str = "analyst"  # analyst, system, soar, executive
    feedback_type: str = "correctness"  # correctness, timeliness, appropriateness, outcome
    rating: int = 0  # -2 to +2
    comment: str = ""
    created_by: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "feedback_id": self.feedback_id,
            "decision_id": self.decision_id,
            "source": self.source,
            "feedback_type": self.feedback_type,
            "rating": self.rating,
            "comment": self.comment[:200],
            "created_by": self.created_by,
            "created_at": self.created_at,
        }


@dataclass
class BrainPolicy:
    """A policy rule for the SOC Brain (Policy-as-Code)."""
    policy_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    policy_name: str = ""
    description: str = ""
    policy_type: str = "automation"  # automation, approval, risk, notification, escalation
    rules: List[Dict[str, Any]] = field(default_factory=list)
    enabled: bool = True
    priority: int = 100
    version: int = 1
    created_by: str = "system"
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "policy_id": self.policy_id,
            "policy_name": self.policy_name,
            "description": self.description,
            "policy_type": self.policy_type,
            "rules": self.rules,
            "enabled": self.enabled,
            "priority": self.priority,
            "version": self.version,
            "created_by": self.created_by,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass
class BrainGovernanceRecord:
    """Immutable governance record for every autonomous action."""
    record_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    decision_id: str = ""
    action_type: str = ""
    initiator: str = "system"
    initiator_type: str = "system"  # system, analyst, policy, automated
    reasoning: str = ""
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    confidence: float = 0.0
    outcome: str = "pending"  # pending, success, failure, partial, rolled_back
    outcome_details: Dict[str, Any] = field(default_factory=dict)
    rollback_available: bool = False
    rollback_performed: bool = False
    rollback_outcome: str = ""
    policy_id: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    integrity_hash: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "record_id": self.record_id,
            "decision_id": self.decision_id,
            "action_type": self.action_type,
            "initiator": self.initiator,
            "initiator_type": self.initiator_type,
            "reasoning": self.reasoning[:300],
            "evidence": self.evidence[:10],
            "confidence": round(self.confidence, 3),
            "outcome": self.outcome,
            "rollback_available": self.rollback_available,
            "rollback_performed": self.rollback_performed,
            "rollback_outcome": self.rollback_outcome,
            "policy_id": self.policy_id,
            "timestamp": self.timestamp,
            "integrity_hash": self.integrity_hash[:16],
        }


@dataclass
class BrainMetric:
    """A single metric data point for the SOC Brain."""
    metric_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    metric_name: str = ""
    metric_type: str = "gauge"  # gauge, counter, histogram, timing
    value: float = 0.0
    labels: Dict[str, str] = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "metric_id": self.metric_id,
            "metric_name": self.metric_name,
            "metric_type": self.metric_type,
            "value": self.value,
            "labels": self.labels,
            "timestamp": self.timestamp,
        }
