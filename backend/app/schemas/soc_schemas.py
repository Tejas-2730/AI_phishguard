"""
PhishGuard – SOC & AI Schemas (Phase 2)
==========================================
Pydantic v2 models for:
  - SOC Command Center dashboard
  - Alert management (list / detail / update)
  - Knowledge graph (nodes + edges)
  - Threat category analytics
  - Geographic distribution
  - Activity feed (real-time threat feed)
  - Risk breakdown for a single analysis
  - AI Security Analyst + AI Website Advisor
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field


# ── SOC Dashboard ────────────────────────────────────────────────────────────

class ActivityItem(BaseModel):
    time: str
    event: str
    type: str = "info"          # alert | scan | intel | case | system
    severity: str = "info"      # critical | high | medium | low | info
    domain: str = ""


class SystemHealth(BaseModel):
    database: str = "healthy"
    ml_service: str = "healthy"
    threat_intelligence: str = "healthy"


class SOCDashboardResponse(BaseModel):
    active_cases: int = 0
    open_alerts: int = 0
    total_iocs: int = 0
    campaigns: int = 0
    risk_distribution: dict[str, int] = Field(default_factory=lambda: {
        "critical": 0, "high": 0, "medium": 0, "low": 0,
    })
    recent_activity: list[ActivityItem] = Field(default_factory=list)
    system_health: SystemHealth = Field(default_factory=SystemHealth)
    scans_today: int = 0
    total_scans: int = 0
    high_risk_domains: int = 0


# ── Alerts ───────────────────────────────────────────────────────────────────

class AlertResponse(BaseModel):
    id: uuid.UUID
    title: str
    description: str = ""
    severity: str
    priority: str
    status: str
    confidence: float
    analysis_id: Optional[uuid.UUID] = None
    domain: str = ""
    source: str = "phishguard_ml"
    recommended_action: str = ""
    resolved_by: str = ""
    resolution_notes: str = ""
    resolved_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime
    age_hours: float = 0.0


class AlertListResponse(BaseModel):
    items: list[AlertResponse] = Field(default_factory=list)
    total: int = 0
    page: int = 1
    page_size: int = 20
    total_pages: int = 1


class AlertCountsResponse(BaseModel):
    """Aggregate alert counts by status / priority / source."""
    total: int = 0
    by_status: dict[str, int] = Field(default_factory=dict)
    by_priority: dict[str, int] = Field(default_factory=dict)
    by_source: dict[str, int] = Field(default_factory=dict)
    unresolved: int = 0


class AlertUpdateRequest(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    severity: Optional[Literal["critical", "high", "medium", "low"]] = None
    priority: Optional[Literal["critical", "high", "medium", "low"]] = None
    status: Optional[Literal["new", "acknowledged", "resolved", "dismissed"]] = None
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    recommended_action: Optional[str] = None
    resolved_by: Optional[str] = None
    resolution_notes: Optional[str] = None


# ── Knowledge Graph ──────────────────────────────────────────────────────────

class GraphNode(BaseModel):
    id: str
    label: str
    type: str                 # domain | ip | hash | email | threat_actor | malware | campaign | certificate
    properties: dict[str, Any] = Field(default_factory=dict)
    risk_score: Optional[int] = None
    severity: Optional[str] = None


class GraphEdge(BaseModel):
    source: str
    target: str
    relation: str             # resolves_to | attributed_to | hosts | uses | part_of | observed
    properties: dict[str, Any] = Field(default_factory=dict)


class KnowledgeGraphResponse(BaseModel):
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)
    node_count: int = 0
    edge_count: int = 0


# ── Threat Categories ────────────────────────────────────────────────────────

class ThreatCategoriesResponse(BaseModel):
    phishing: int = 0
    malware: int = 0
    fraud: int = 0
    spam: int = 0
    total: int = 0


# ── Geography ────────────────────────────────────────────────────────────────

class GeographyPoint(BaseModel):
    country: str
    count: int
    percentage: float = 0.0


# ── Activity Feed ────────────────────────────────────────────────────────────

class ActivityFeedItem(BaseModel):
    id: str
    time: str
    event: str
    type: str = "info"
    severity: str = "info"
    domain: str = ""


# ── Risk Breakdown ───────────────────────────────────────────────────────────

class RiskFactor(BaseModel):
    name: str
    impact: float = 0.0
    category: str = "feature"


class RiskBreakdownResponse(BaseModel):
    score: int
    level: str = "LOW"
    factors: list[RiskFactor] = Field(default_factory=list)
    ml_contribution: Optional[int] = None
    ti_contribution: Optional[int] = None
    heuristic_contribution: Optional[int] = None


# ── AI Security Analyst ──────────────────────────────────────────────────────

class SecurityAssistantRequest(BaseModel):
    message: str
    analysis_id: Optional[str] = None


class SecurityAssistantResponse(BaseModel):
    answer: str = ""
    risk_summary: str = ""
    recommendations: list[str] = Field(default_factory=list)


# ── AI Website Advisor ───────────────────────────────────────────────────────

class WebsiteAdvisorRequest(BaseModel):
    message: str
    analysis_id: Optional[str] = None


class WebsiteAdvisorResponse(BaseModel):
    message: str = ""
    confidence: float = 0.0
    recommendation: str = ""
