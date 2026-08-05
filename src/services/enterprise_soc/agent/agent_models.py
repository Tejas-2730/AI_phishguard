""""
PhishGuard AI – Autonomous SOC Agent Models
============================================
Phase 12.1: Data models for the Autonomous AI SOC Analyst.

Defines AgentDecision with evidence, reasoning, and confidence fields.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class AgentPriority(str, Enum):
    """Priority levels for agent decisions."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class AgentAction(str, Enum):
    """Actions the agent can recommend."""
    AUTO_INVESTIGATE = "auto_investigate"
    CREATE_INVESTIGATION = "create_investigation"
    MONITOR = "monitor"
    LOG_ONLY = "log_only"
    ESCALATE = "escalate"


class AgentStatus(str, Enum):
    """Status of the agent itself."""
    IDLE = "idle"
    EVALUATING = "evaluating"
    INVESTIGATING = "investigating"
    ERROR = "error"


@dataclass
class AgentDecision:
    """
    A decision made by the Autonomous SOC Agent.

    Every decision includes:
      - event_id: The SOC event that triggered the decision
      - event_type: Type of the SOC event
      - priority: Critical, High, Medium, or Low
      - risk_score: Numerical risk score (0-100)
      - confidence: How confident the agent is (0.0-1.0)
      - reasoning: Human-readable reasoning chain
      - recommended_action: What the agent recommends doing
      - evidence: Supporting evidence for the decision
    """
    decision_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    event_id: str = ""
    event_type: str = ""
    priority: AgentPriority = AgentPriority.LOW
    risk_score: float = 0.0
    confidence: float = 0.0
    reasoning: str = ""
    recommended_action: AgentAction = AgentAction.LOG_ONLY
    action_taken: str = ""
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    analyst_feedback: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision_id": self.decision_id,
            "event_id": self.event_id,
            "event_type": self.event_type,
            "priority": self.priority.value,
            "risk_score": round(self.risk_score, 2),
            "confidence": round(self.confidence, 3),
            "reasoning": self.reasoning,
            "recommended_action": self.recommended_action.value,
            "action_taken": self.action_taken,
            "evidence": self.evidence,
            "created_at": self.created_at,
            "analyst_feedback": self.analyst_feedback,
        }


@dataclass
class AgentState:
    """Current state of the Autonomous SOC Agent."""
    status: AgentStatus = AgentStatus.IDLE
    active_events: int = 0
    pending_investigations: int = 0
    last_activity: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    total_decisions: int = 0
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "agent_status": self.status.value,
            "active_events": self.active_events,
            "pending_investigations": self.pending_investigations,
            "last_activity": self.last_activity,
            "total_decisions": self.total_decisions,
            "errors": self.errors[-10:],
        }
