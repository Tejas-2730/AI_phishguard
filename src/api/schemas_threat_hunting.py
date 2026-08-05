"""
PhishGuard AI – Threat Hunting API Schemas
=============================================
Phase 15: Pydantic models for AI Autonomous Threat Hunting API.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


# ── Knowledge Graph ──────────────────────────────────────────────────────────

class AddEntityRequest(BaseModel):
    entity_type: str = Field(..., description="Type of entity (e.g. 'domain', 'ipv4', 'user')")
    name: str = Field(..., description="Entity name")
    label: str = Field("", description="Display label")
    properties: Dict[str, Any] = Field(default_factory=dict)
    tags: List[str] = Field(default_factory=list)
    source: str = Field("api", description="Source of the entity")
    confidence: float = Field(1.0, ge=0.0, le=1.0)
    risk_score: float = Field(0.0, ge=0.0, le=10.0)


class KnowledgeGraphVisualizationResponse(BaseModel):
    nodes: List[Dict[str, Any]] = Field(default_factory=list)
    edges: List[Dict[str, Any]] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class KnowledgeGraphStatsResponse(BaseModel):
    total_nodes: int = 0
    total_relationships: int = 0
    node_types: Dict[str, int] = Field(default_factory=dict)
    relation_types: Dict[str, int] = Field(default_factory=dict)
    high_risk_nodes: int = 0
    resolved_entities: int = 0
    top_observed: List[Dict[str, Any]] = Field(default_factory=list)


# ── Threat Hunting ──────────────────────────────────────────────────────────

class HuntPlanResponse(BaseModel):
    id: str = ""
    name: str = ""
    description: str = ""
    rationale: str = ""
    priority: str = "medium"
    recommendation_count: int = 0
    mitre_tactics: List[str] = Field(default_factory=list)
    threat_actors: List[str] = Field(default_factory=list)
    campaigns: List[str] = Field(default_factory=list)
    scheduled: bool = False
    interval_minutes: Optional[int] = None
    created_at: str = ""
    status: str = "draft"


class HuntResultResponse(BaseModel):
    id: str = ""
    hunt_id: str = ""
    status: str = ""
    iocs_found: int = 0
    evidence_found: int = 0
    execution_time_ms: float = 0.0
    findings_count: int = 0
    error: Optional[str] = None


class ScheduleHuntResponse(BaseModel):
    id: str = ""
    name: str = ""
    plan_id: str = ""
    interval_minutes: int = 240
    enabled: bool = True
    last_run: Optional[str] = None
    next_run: Optional[str] = None
    run_count: int = 0


# ── Predictions ──────────────────────────────────────────────────────────────

class PredictionResponse(BaseModel):
    predictions: List[Dict[str, Any]] = Field(default_factory=list)
    count: int = 0
    generated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


# ── Reports ──────────────────────────────────────────────────────────────────

class ExecutiveSummaryResponse(BaseModel):
    report_type: str = "executive_summary"
    generated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    knowledge_graph: Dict[str, Any] = Field(default_factory=dict)
    hunts: Dict[str, Any] = Field(default_factory=dict)
    threat_memory: Dict[str, Any] = Field(default_factory=dict)
    effectiveness: Optional[Dict[str, Any]] = None


class ThreatGraphReportResponse(BaseModel):
    report_type: str = "threat_graph"
    generated_at: str = ""
    summary: Dict[str, Any] = Field(default_factory=dict)
    entities: Dict[str, Any] = Field(default_factory=dict)
    memory: Dict[str, Any] = Field(default_factory=dict)
