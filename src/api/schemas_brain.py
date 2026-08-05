"""
PhishGuard AI – SOC Brain API Schemas
========================================
Phase 16: Pydantic models for all SOC Brain request/response types.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class BrainDecideRequest(BaseModel):
    """Request to make a brain decision."""
    source_type: str = Field(..., description="What triggered this decision (alert, hunt, campaign, investigation, prediction, recommendation)")
    source_id: str = Field(..., description="ID of the source entity")
    source_summary: str = Field("", description="Summary of the source entity")
    context: Dict[str, Any] = Field(default_factory=dict, description="Full context for decision making")
    available_actions: Optional[List[str]] = None


class BrainDecideResponse(BaseModel):
    """Response from a brain decision."""
    decision_id: str
    decision_type: str
    status: str
    priority: str
    confidence: float
    reasoning: str
    expected_outcome: str
    requires_approval: bool
    global_priority: float
    alternative_options: List[Dict[str, Any]] = []
    priority_scores: Dict[str, float] = {}
    confidence_breakdown: Dict[str, float] = {}
    created_at: str


class BrainSimulateRequest(BaseModel):
    """Request to simulate a brain decision."""
    source_type: str
    source_id: str
    source_summary: str = ""
    context: Dict[str, Any] = Field(default_factory=dict)
    override_decision: Optional[str] = None


class BrainSimulateResponse(BaseModel):
    """Response from a brain simulation."""
    source_type: str
    source_id: str
    source_summary: str
    evaluated_decisions: List[Dict[str, Any]] = []
    recommended_decision: str = ""
    simulation_timestamp: str = ""


class BrainStatusResponse(BaseModel):
    """Brain status response."""
    name: str
    version: str
    status: str
    uptime_hours: float
    decisions_made: int
    decisions_executed: int
    automation_enabled: bool
    learning_enabled: bool
    health: Dict[str, Any] = {}
    mode: Dict[str, Any] = {}
    tasks: Dict[str, Any] = {}


class BrainTaskListResponse(BaseModel):
    """Paginated task list response."""
    total: int
    page: int
    page_size: int
    total_pages: int
    tasks: List[Dict[str, Any]] = []


class BrainMetricsResponse(BaseModel):
    """Brain metrics response."""
    counters: Dict[str, float] = {}
    gauges: Dict[str, float] = {}
    decision_stats: Dict[str, Any] = {}
    learning: Dict[str, Any] = {}
    feedback: Dict[str, Any] = {}
    governance: Dict[str, Any] = {}
    goals: Dict[str, Any] = {}
    resources: Dict[str, Any] = {}
    events: Dict[str, Any] = {}


class BrainExplainResponse(BaseModel):
    """Decision explanation response."""
    decision_id: str
    summary: str = ""
    decision_tree: List[Dict[str, Any]] = []
    confidence_chain: List[Dict[str, Any]] = []
    evidence_chain: List[Dict[str, Any]] = []
    recommendation_chain: List[Dict[str, Any]] = []
    alternative_actions: List[Dict[str, Any]] = []
    factors: Dict[str, Any] = {}
    timestamp: str = ""


class BrainPolicyCreateRequest(BaseModel):
    """Request to create a brain policy."""
    policy_name: str
    description: str = ""
    policy_type: str = "automation"
    rules: List[Dict[str, Any]] = Field(default_factory=list)
    enabled: bool = True
    priority: int = 100


class BrainPolicyResponse(BaseModel):
    """Policy response."""
    policy_id: str
    policy_name: str
    description: str
    policy_type: str
    rules: List[Dict[str, Any]] = []
    enabled: bool
    priority: int
    version: int
    created_by: str
    created_at: str
    updated_at: str


class BrainFeedbackRequest(BaseModel):
    """Request to submit feedback on a decision."""
    decision_id: str
    source: str = "analyst"
    feedback_type: str = "correctness"
    rating: int = Field(..., ge=-2, le=2)
    comment: str = ""
    created_by: str = ""


class BrainFeedbackResponse(BaseModel):
    """Feedback response."""
    feedback_id: str
    decision_id: str
    source: str
    feedback_type: str
    rating: int
    comment: str
    created_by: str
    created_at: str


class BrainModeRequest(BaseModel):
    """Request to change brain mode."""
    enabled: bool = True


class BrainDecisionGraphResponse(BaseModel):
    """Decision relationship graph response."""
    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []
    node_count: int = 0
    edge_count: int = 0
