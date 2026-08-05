"""
PhishGuard AI – Historical Intelligence API Schemas
=====================================================
Pydantic schemas for the historical intelligence endpoints.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


# ── Request Schemas ────────────────────────────────────────────────

class HistoricalSearchRequest(BaseModel):
    query: str = Field(..., description="Search query (natural language or structured)")
    domain: Optional[str] = Field(None, description="Filter by domain")
    verdict: Optional[str] = Field(None, description="Filter by verdict")
    start_date: Optional[datetime] = Field(None, description="Start of time range")
    end_date: Optional[datetime] = Field(None, description="End of time range")
    min_trust: Optional[float] = Field(None, ge=0, le=100)
    max_trust: Optional[float] = Field(None, ge=0, le=100)
    limit: int = Field(50, ge=1, le=500)


class HistoricalCompareRequest(BaseModel):
    scan_a_id: str = Field(..., description="ID of the first scan")
    scan_b_id: str = Field(..., description="ID of the second scan")


# ── Response Schemas ───────────────────────────────────────────────

class ScanRecordResponse(BaseModel):
    id: str
    domain: str
    url: str
    scan_timestamp: str
    trust_score: float
    confidence: float
    final_verdict: str
    risk_score: float
    collector_results: Dict[str, Any] = Field(default_factory=dict)
    evidence_graph: Dict[str, Any] = Field(default_factory=dict)
    contradictions: List[Dict[str, Any]] = Field(default_factory=list)
    risk_factors: List[Dict[str, Any]] = Field(default_factory=list)
    positive_signals: List[Dict[str, Any]] = Field(default_factory=list)
    negative_signals: List[Dict[str, Any]] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)
    processing_time_ms: float = 0.0


class TrustHistoryPointResponse(BaseModel):
    timestamp: str
    trust_score: float
    confidence: float
    risk_score: float
    verdict: str


class TrustHistoryChartResponse(BaseModel):
    labels: List[str] = Field(default_factory=list)
    datasets: Dict[str, List[float]] = Field(default_factory=dict)
    verdicts: List[str] = Field(default_factory=list)


class EvidenceHistoryPointResponse(BaseModel):
    timestamp: str
    evidence_count: int
    positive_count: int
    negative_count: int
    contradiction_count: int
    collector_count: int


class TimelineEntryResponse(BaseModel):
    id: str
    timestamp: str
    event_type: str
    title: str
    description: str
    severity: str
    data: Dict[str, Any] = Field(default_factory=dict)


class ChangeEventResponse(BaseModel):
    id: str
    change_type: str
    severity: str
    domain: str
    previous_scan_id: str
    current_scan_id: str
    previous_value: Any = None
    current_value: Any = None
    description: str
    recommendation: str
    timestamp: str


class KnowledgeGraphResponse(BaseModel):
    nodes: List[Dict[str, Any]] = Field(default_factory=list)
    edges: List[Dict[str, Any]] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class CampaignResponse(BaseModel):
    id: str
    label: str
    confidence: float
    domains: List[str] = Field(default_factory=list)
    shared_infrastructure: Dict[str, List[str]] = Field(default_factory=dict)
    indicators: List[str] = Field(default_factory=list)
    domain_count: int
    created_at: str


class InfrastructureClusterResponse(BaseModel):
    id: str
    label: str
    domains: List[str] = Field(default_factory=list)
    shared_entities: Dict[str, List[str]] = Field(default_factory=dict)
    domain_count: int
    confidence: float


class ReputationSnapshotResponse(BaseModel):
    domain: str
    timestamp: str
    trust: Dict[str, Any] = Field(default_factory=dict)
    confidence: Dict[str, Any] = Field(default_factory=dict)
    risk: Dict[str, Any] = Field(default_factory=dict)
    evidence_quality: str = "stable"
    reputation_velocity: float = 0.0
    trust_stability: float = 1.0
    historical_reputation_score: float = 50.0
    sample_size: int = 0
    explanations: List[str] = Field(default_factory=list)


class TemporalExplanationResponse(BaseModel):
    id: str
    title: str
    description: str
    reasoning: str
    impact: str
    impact_score: float
    confidence: float
    recommendation: str
    timestamp: str


class TrustChangeExplanationResponse(BaseModel):
    domain: str
    reasons: List[str] = Field(default_factory=list)
    primary_driver: str = ""
    secondary_factors: List[str] = Field(default_factory=list)
    recommendations: List[str] = Field(default_factory=list)
    confidence: float = 0.5
    comparison: Optional[Dict[str, Any]] = None
    timestamp: str


class DomainSummaryResponse(BaseModel):
    domain: str
    total_scans: int
    first_scan: str
    last_scan: str
    current_trust: float
    current_risk: float
    current_verdict: str
    current_confidence: float
    trust_range: Dict[str, float] = Field(default_factory=dict)
    risk_range: Dict[str, float] = Field(default_factory=dict)


class ForecastResponse(BaseModel):
    domain: str
    trust: Dict[str, Any] = Field(default_factory=dict)
    risk: Dict[str, Any] = Field(default_factory=dict)
    confidence: Dict[str, Any] = Field(default_factory=dict)
    reputation: Dict[str, Any] = Field(default_factory=dict)
    generated_at: str = ""


class ProbabilityEstimateResponse(BaseModel):
    event: str
    probability: float
    time_horizon_days: int = 30
    confidence: float = 0.5
    basis: str = ""
    explanation: str = ""


class HistoricalReportResponse(BaseModel):
    domain: str
    report_type: str
    generated_at: str
    total_scans: int = 0
    scan_period: Dict[str, str] = Field(default_factory=dict)
    verdict_summary: Dict[str, int] = Field(default_factory=dict)
    trust_summary: Dict[str, float] = Field(default_factory=dict)
    risk_summary: Dict[str, float] = Field(default_factory=dict)
    change_summary: Dict[str, int] = Field(default_factory=dict)
    sections: List[Dict[str, Any]] = Field(default_factory=list)


class InfrastructureHistoryResponse(BaseModel):
    domain: str
    total_scans: int
    infrastructure_changes: List[Dict[str, Any]] = Field(default_factory=list)
    change_count: int = 0


class SearchResultResponse(BaseModel):
    id: str
    domain: str
    url: str
    scan_timestamp: str
    trust_score: float
    confidence: float
    final_verdict: str
    risk_score: float
    relevance_score: float
    matched_filters: List[str] = Field(default_factory=list)


class HistoricalStatsResponse(BaseModel):
    total_scans: int = 0
    unique_domains: int = 0
    domains_with_history: int = 0
    total_entities: int = 0
    total_relations: int = 0
    total_campaigns: int = 0
    last_scan_timestamp: Optional[str] = None
    cache_stats: Dict[str, int] = Field(default_factory=dict)
