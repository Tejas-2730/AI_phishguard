"""
PhishGuard AI – Multi-Agent API Schemas
==========================================
Phase 17: Pydantic models for multi-agent request/response types.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class AgentExecuteRequest(BaseModel):
    objective: str
    description: str = ""
    source_type: str = ""
    source_id: str = ""
    priority: int = 50
    context: Dict[str, Any] = Field(default_factory=dict)


class AgentExecuteResponse(BaseModel):
    plan_id: str
    objective: str
    steps: int = 0
    status: str = "created"
    estimated_cost: float = 0.0
    estimated_duration_ms: float = 0.0


class AgentDebateRequest(BaseModel):
    topic: str
    agent_id: str
    agent_type: str
    position: str = "pro"
    statement: str = ""
    confidence: float = 0.5


class AgentDebateResponse(BaseModel):
    round_id: str
    topic: str
    resolved: bool = False
    resolution: str = ""
    resolution_confidence: float = 0.0


class AgentConsensusRequest(BaseModel):
    topic: str
    opinions: List[Dict[str, Any]]


class AgentConsensusResponse(BaseModel):
    result_id: str
    primary_recommendation: str = ""
    consensus_score: float = 0.0
    agreement_level: str = ""
    confidence: float = 0.0
    participating_agents: List[str] = []
    minority_opinions: List[Dict[str, Any]] = []
    conflict_analysis: str = ""


class AgentListResponse(BaseModel):
    agents: List[Dict[str, Any]] = []
    total: int = 0


class AgentStatusResponse(BaseModel):
    agents: Dict[str, Any] = {}
    agents_list: List[Dict[str, Any]] = []


class AgentTasksResponse(BaseModel):
    total: int = 0
    pending: int = 0
    running: int = 0
    completed: int = 0
    failed: int = 0
    dead_letter: int = 0
    tasks: List[Dict[str, Any]] = []


class AgentMetricsResponse(BaseModel):
    counters: Dict[str, float] = {}
    gauges: Dict[str, float] = {}


class AgentHealthResponse(BaseModel):
    agents: List[Dict[str, Any]] = []
    summary: Dict[str, int] = {}
    alerts: List[Dict[str, Any]] = []
