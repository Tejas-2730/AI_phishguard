"""
PhishGuard AI – Global Threat Intelligence API Schemas
========================================================
Pydantic schemas for the Phase 9 threat intelligence endpoints.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


# ── Request Schemas ────────────────────────────────────────────────

class InvestigationQueryRequest(BaseModel):
    query_type: str = Field("threat_actors", description="Type of investigation")
    target: str = Field("", description="Target entity to investigate")
    filters: Dict[str, Any] = Field(default_factory=dict, description="Query filters")
    page: int = Field(1, ge=1, description="Page number")
    page_size: int = Field(20, ge=1, le=100, description="Items per page")
    include_graph: bool = Field(False, description="Include graph visualization data")
    graph_depth: int = Field(2, ge=1, le=5, description="Graph traversal depth")


class AttributionRequest(BaseModel):
    domain: str = Field(..., description="Domain to attribute")
    collector_results: Dict[str, Any] = Field(default_factory=dict)


class TTPMappingRequest(BaseModel):
    collector_results: Dict[str, Any] = Field(default_factory=dict)
    verdict: str = Field("unknown", description="Scan verdict")


# ── Response Schemas ───────────────────────────────────────────────

class GlobalEntityResponse(BaseModel):
    id: str
    entity_type: str
    name: str
    label: str
    confidence: float
    source: str = ""
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    times_observed: int = 1
    risk_score: float = 0.0
    tags: List[str] = Field(default_factory=list)


class GlobalRelationResponse(BaseModel):
    id: str
    source: str
    target: str
    relation_type: str
    weight: float
    confidence: float
    source_label: str = ""
    supporting_evidence_count: int = 0


class ThreatActorResponse(BaseModel):
    id: str
    name: str
    aliases: List[str] = Field(default_factory=list)
    confidence: float
    motivation: str = ""
    risk_rating: str = "medium"
    observed_domains: List[str] = Field(default_factory=list)
    observed_ips: List[str] = Field(default_factory=list)
    first_observed: str = ""
    last_observed: str = ""
    evidence_count: int = 0


class FingerprintResponse(BaseModel):
    id: str
    domain: str
    fingerprint_hash: str
    confidence: float
    stability: float
    uniqueness: float
    frequency: int
    reuse_count: int
    components: Dict[str, Any] = Field(default_factory=dict)


class AttributionResponse(BaseModel):
    target: str
    likely_threat_actor: str
    confidence: float
    uncertainty: str
    supporting_evidence: List[str] = Field(default_factory=list)
    alternative_hypotheses: List[Dict[str, Any]] = Field(default_factory=list)


class TTPMappingResponse(BaseModel):
    technique_id: str
    technique_name: str
    tactic: str
    confidence: float
    mapping_type: str = "observed"
    kill_chain_phase: Optional[str] = None
    evidence: List[str] = Field(default_factory=list)


class KillChainResponse(BaseModel):
    phase: str
    phase_display: str
    technique_count: int
    techniques: List[str] = Field(default_factory=list)
    is_completed: bool = False


class IntelligenceRecommendationResponse(BaseModel):
    id: str
    action: str
    priority: str
    confidence: float
    reason: str
    supporting_evidence: List[str] = Field(default_factory=list)
    timestamp: str


class CorrelationResponse(BaseModel):
    source_domain: str
    match_count: int
    matches: List[Dict[str, Any]] = Field(default_factory=list)
    new_insights: List[str] = Field(default_factory=list)
    campaign_signals: List[str] = Field(default_factory=list)


class AttackLifecycleResponse(BaseModel):
    domain: str
    current_stage: str
    events: List[Dict[str, Any]] = Field(default_factory=list)
    duration_days: float = 0.0
    stage_count: int = 0
    is_active: bool = True


class ClusterResponse(BaseModel):
    id: str
    cluster_type: str
    confidence: float
    size: int
    risk_score: float
    members: List[Dict[str, Any]] = Field(default_factory=list)
    shared_indicators: Dict[str, List[str]] = Field(default_factory=dict)


class ThreatGraphResponse(BaseModel):
    nodes: List[Dict[str, Any]] = Field(default_factory=list)
    edges: List[Dict[str, Any]] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class ThreatIntelIngestResponse(BaseModel):
    domain: str
    ingested_at: str
    fingerprint: Dict[str, Any] = Field(default_factory=dict)
    threat_actor: Optional[Dict[str, Any]] = None
    attack_lifecycle: Dict[str, Any] = Field(default_factory=dict)
    ttps: List[Dict[str, Any]] = Field(default_factory=list)
    correlation: Dict[str, Any] = Field(default_factory=dict)
    attribution: Dict[str, Any] = Field(default_factory=dict)
    recommendations: List[Dict[str, Any]] = Field(default_factory=list)


class ThreatIntelStatsResponse(BaseModel):
    entities: int = 0
    relations: int = 0
    entity_type_counts: Dict[str, int] = Field(default_factory=dict)
    threat_actors: int = 0
    fingerprints: int = 0
    clusters: int = 0
    audit_entries: int = 0


class InvestigationResultResponse(BaseModel):
    query_type: str
    target: str
    found: bool = False
    result_count: int = 0
    results: List[Dict[str, Any]] = Field(default_factory=list)
    total_pages: int = 1
    current_page: int = 1
    graph: Optional[Dict[str, Any]] = None


class IntegrityCheckResponse(BaseModel):
    is_valid: bool = True
    issues: List[str] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)
    orphan_entities: int = 0
    dangling_relations: int = 0
    duplicate_entities: int = 0


class SecurityReportResponse(BaseModel):
    integrity: Dict[str, Any] = Field(default_factory=dict)
    audit: Dict[str, Any] = Field(default_factory=dict)
    security_settings: Dict[str, Any] = Field(default_factory=dict)


class ThreatIntelReportResponse(BaseModel):
    title: str
    report_type: str
    generated_at: str
    summary: str = ""
    key_findings: List[str] = Field(default_factory=list)
    sections: Dict[str, Any] = Field(default_factory=dict)
    recommendations: List[str] = Field(default_factory=list)
    indicators: Dict[str, List[str]] = Field(default_factory=dict)
    confidence: str = "medium"


class ExecutiveReportResponse(BaseModel):
    title: str
    report_type: str
    generated_at: str
    threat_landscape: str = ""
    critical_findings: List[str] = Field(default_factory=list)
    risk_summary: Dict[str, Any] = Field(default_factory=dict)
    recommendations: List[str] = Field(default_factory=list)
    metrics: Dict[str, int] = Field(default_factory=dict)


class SOCReportResponse(BaseModel):
    title: str
    report_type: str
    generated_at: str
    priority: str = "low"
    description: str = ""
    iocs: Dict[str, List[str]] = Field(default_factory=dict)
    ttps: List[str] = Field(default_factory=list)
    kill_chain: Dict[str, Any] = Field(default_factory=dict)
    recommended_actions: List[str] = Field(default_factory=list)
    references: List[str] = Field(default_factory=list)


class PerformanceStatsResponse(BaseModel):
    total_correlations: int = 0
    avg_correlation_time_ms: float = 0.0
    cache_stats: Dict[str, int] = Field(default_factory=dict)
    index_size: int = 0


class AuditEntryResponse(BaseModel):
    id: str
    action: str
    entity_type: str
    entity_name: str
    details: Dict[str, Any] = Field(default_factory=dict)
    source: str = ""
    timestamp: str = ""
