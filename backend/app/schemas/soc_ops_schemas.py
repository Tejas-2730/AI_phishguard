"""
PhishGuard – SOC Operations Schemas (Phase 2)
==============================================
Pydantic v2 request/response models for the enterprise SOC suite. Field
names intentionally match the frontend contract (frontend/src/types/soc.ts
and services/socService.ts) so existing pages work without rewiring.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field


# ── IOCs ─────────────────────────────────────────────────────────────────────

class IOCAddRequest(BaseModel):
    ioc_type: Literal["ip", "domain", "url", "hash", "email", "file"]
    value: str = Field(min_length=1, max_length=2048)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    severity: Literal["critical", "high", "medium", "low", "info"] = "medium"
    source: str = ""
    tags: list[str] = Field(default_factory=list)
    description: str = ""


class IOCResponse(BaseModel):
    id: uuid.UUID
    ioc_type: str
    value: str
    normalized_value: str
    confidence: float
    severity: str
    source: str
    first_seen: datetime
    last_seen: datetime
    times_observed: int
    related_campaigns: list[str] = Field(default_factory=list)
    related_threat_actors: list[str] = Field(default_factory=list)
    evidence_count: int = 0
    tags: list[str] = Field(default_factory=list)
    description: str = ""
    freshness_hours: float = 0.0


class IOCStatsResponse(BaseModel):
    total_count: int = 0
    type_counts: dict[str, int] = Field(default_factory=dict)
    severity_counts: dict[str, int] = Field(default_factory=dict)
    recent_24h: int = 0


class IOCListResponse(BaseModel):
    items: list[IOCResponse] = Field(default_factory=list)
    total: int = 0
    page: int = 1
    page_size: int = 20
    total_pages: int = 1


class CorrelationRequest(BaseModel):
    domain: str = Field(min_length=1)
    collector_results: dict[str, Any] = Field(default_factory=dict)


class CorrelationResult(BaseModel):
    domain: str
    match_count: int = 0
    max_severity: str = "info"
    correlation_score: float = 0.0
    shared_infrastructure: list[str] = Field(default_factory=list)
    related_campaigns: list[str] = Field(default_factory=list)
    related_threat_actors: list[str] = Field(default_factory=list)
    new_insights: list[str] = Field(default_factory=list)


# ── Cases ────────────────────────────────────────────────────────────────────

class CaseCreateRequest(BaseModel):
    title: str = Field(min_length=1, max_length=255)
    description: str = ""
    priority: Literal["critical", "high", "medium", "low"] = "medium"
    owner: str = ""
    analysts: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)


class CaseUpdateRequest(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    priority: Optional[Literal["critical", "high", "medium", "low"]] = None
    status: Optional[Literal["open", "in_progress", "review", "closed", "cancelled"]] = None
    owner: Optional[str] = None
    analysts: Optional[list[str]] = None
    tags: Optional[list[str]] = None
    domains: Optional[list[str]] = None
    resolution: Optional[str] = None


class CaseStatusRequest(BaseModel):
    new_status: Literal["open", "in_progress", "review", "closed", "cancelled"]
    reason: str = ""


class CaseAssignRequest(BaseModel):
    owner: str = ""
    analysts: list[str] = Field(default_factory=list)


class CaseNoteCreateRequest(BaseModel):
    content: str = Field(min_length=1)
    author: str = ""
    is_private: bool = False


class CaseNoteResponse(BaseModel):
    id: uuid.UUID
    case_id: uuid.UUID
    content: str
    author: str
    is_private: bool
    created_at: datetime


class CaseTaskCreateRequest(BaseModel):
    title: str = Field(min_length=1, max_length=255)
    description: str = ""
    assigned_to: str = ""
    priority: Literal["critical", "high", "medium", "low"] = "medium"
    due_at: Optional[datetime] = None


class CaseTaskResponse(BaseModel):
    id: uuid.UUID
    case_id: uuid.UUID
    title: str
    description: str = ""
    assigned_to: str = ""
    status: str = "pending"
    priority: str = "medium"
    created_at: datetime
    completed_at: Optional[datetime] = None


class CaseEvidenceCreateRequest(BaseModel):
    evidence_type: str = Field(default="note", max_length=64)
    value: str = ""
    description: str = ""
    source: str = ""
    tags: list[str] = Field(default_factory=list)


class CaseEvidenceResponse(BaseModel):
    id: uuid.UUID
    case_id: uuid.UUID
    evidence_type: str
    value: str
    description: str
    source: str
    collected_at: datetime
    integrity_hash: str
    tags: list[str] = Field(default_factory=list)


class CaseHistoryResponse(BaseModel):
    id: uuid.UUID
    case_id: uuid.UUID
    action: str
    actor: str
    timestamp: datetime
    details: str
    previous_state: Optional[str] = None
    new_state: Optional[str] = None


class CaseResponse(BaseModel):
    id: uuid.UUID
    title: str
    description: str = ""
    priority: str
    status: str
    owner: str = ""
    analysts: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    ioc_count: int = 0
    threat_actors: list[str] = Field(default_factory=list)
    campaigns: list[str] = Field(default_factory=list)
    note_count: int = 0
    evidence_count: int = 0
    created_at: datetime
    updated_at: datetime
    closed_at: Optional[datetime] = None
    resolution: str = ""


class CaseDetailResponse(CaseResponse):
    notes: list[CaseNoteResponse] = Field(default_factory=list)
    tasks: list[CaseTaskResponse] = Field(default_factory=list)
    evidence: list[CaseEvidenceResponse] = Field(default_factory=list)
    history: list[CaseHistoryResponse] = Field(default_factory=list)


class CaseListResponse(BaseModel):
    items: list[CaseResponse] = Field(default_factory=list)
    total: int = 0
    page: int = 1
    page_size: int = 20
    total_pages: int = 1


class CaseStatsResponse(BaseModel):
    total: int = 0
    by_status: dict[str, int] = Field(default_factory=dict)
    by_priority: dict[str, int] = Field(default_factory=dict)
    total_tasks: int = 0
    open_tasks: int = 0
    total_evidence: int = 0
    total_iocs: int = 0


# ── Timeline ─────────────────────────────────────────────────────────────────

class TimelineEventCreate(BaseModel):
    event_type: Literal["scan", "alert", "intel", "case", "workflow", "system"] = "scan"
    title: str = Field(min_length=1, max_length=255)
    description: str = ""
    severity: Literal["critical", "high", "medium", "low", "info"] = "info"
    source: str = "phishguard"
    domain: str = ""
    entity_type: str = ""
    entity_name: str = ""
    metadata_: dict[str, Any] = Field(default_factory=dict)


class TimelineEventResponse(BaseModel):
    id: uuid.UUID
    timestamp: datetime
    event_type: str
    title: str
    description: str = ""
    severity: str
    source: str
    domain: str
    entity_type: str
    entity_name: str


class TimelineListResponse(BaseModel):
    items: list[TimelineEventResponse] = Field(default_factory=list)
    total: int = 0
    page: int = 1
    page_size: int = 20


# ── Playbooks ────────────────────────────────────────────────────────────────

class PlaybookResponse(BaseModel):
    id: uuid.UUID
    name: str
    description: str = ""
    trigger: str
    step_count: int = 0
    tags: list[str] = Field(default_factory=list)
    enabled: bool = True
    version: int = 1


class PlaybookExecuteRequest(BaseModel):
    playbook_id: uuid.UUID
    trigger: str = "manual"
    target_domain: str = ""
    alert_id: Optional[uuid.UUID] = None
    case_id: Optional[uuid.UUID] = None
    triggered_by: str = "analyst"


class PlaybookExecutionResponse(BaseModel):
    id: uuid.UUID
    playbook_id: uuid.UUID
    trigger: str
    status: str
    target_domain: str = ""
    progress: str = ""
    error_count: int = 0
    started_at: datetime
    completed_at: Optional[datetime] = None
    duration_seconds: Optional[float] = None


# ── Hunt ─────────────────────────────────────────────────────────────────────

class HuntQuery(BaseModel):
    raw_query: str = ""
    query_type: str = "domain"      # domain | ip | hash | url | all
    filters: dict[str, Any] = Field(default_factory=dict)
    boolean_expression: str = ""
    time_filter_hours: Optional[float] = None
    page: int = 1
    page_size: int = 20


class HuntParseRequest(BaseModel):
    text: str = Field(min_length=1)


class HuntSaveRequest(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    description: str = ""
    query: HuntQuery
    created_by: str = ""
    tags: list[str] = Field(default_factory=list)


class HuntResult(BaseModel):
    query_id: str
    found: int = 0
    results: list[Any] = Field(default_factory=list)
    total_pages: int = 1
    graph: Optional[Any] = None
    execution_time_ms: float = 0.0
    notes: str = ""


# ── Analytics ────────────────────────────────────────────────────────────────

class AnalyticsResponse(BaseModel):
    period_hours: int = 168
    total_scans: int = 0
    phishing_percentage: float = 0.0
    risk_trend: list[dict[str, Any]] = Field(default_factory=list)
    threat_type_distribution: dict[str, int] = Field(default_factory=dict)
    top_domains: list[dict[str, Any]] = Field(default_factory=list)
    kill_chain: list[dict[str, Any]] = Field(default_factory=list)
    mitre_attacks: list[dict[str, Any]] = Field(default_factory=list)
    executive_metrics: dict[str, Any] = Field(default_factory=dict)
    alert_trend: list[dict[str, Any]] = Field(default_factory=list)


# ── Investigation ────────────────────────────────────────────────────────────

class InvestigationCreateRequest(BaseModel):
    domain: str = Field(min_length=1)
    analysis_id: Optional[uuid.UUID] = None
    case_id: Optional[uuid.UUID] = None


class InvestigationResponse(BaseModel):
    id: uuid.UUID
    domain: str
    analysis_id: Optional[uuid.UUID] = None
    case_id: Optional[uuid.UUID] = None
    status: str
    risk_score: float
    summary: str = ""
    root_cause: str = "unknown"
    confidence: float = 0.0
    findings: list[dict[str, Any]] = Field(default_factory=list)
    mitre_ttps: list[dict[str, Any]] = Field(default_factory=list)
    kill_chain: list[str] = Field(default_factory=list)
    created_at: datetime


# ── Evidence (generic collection) ────────────────────────────────────────────

class EvidenceCollectRequest(BaseModel):
    analysis_id: Optional[uuid.UUID] = None
    domain: str = Field(min_length=1)
    evidence_types: list[str] = Field(default_factory=list)


class EvidenceCollectResponse(BaseModel):
    domain: str
    collected: list[dict[str, Any]] = Field(default_factory=list)
    total: int = 0


# ── Workflows ────────────────────────────────────────────────────────────────

class WorkflowCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    description: str = ""
    steps: list[dict[str, Any]] = Field(default_factory=list)
    created_by: str = ""


class WorkflowResponse(BaseModel):
    id: uuid.UUID
    name: str
    description: str = ""
    steps: list[dict[str, Any]] = Field(default_factory=list)
    enabled: bool = True
    created_by: str = ""
    created_at: datetime


class WorkflowRunRequest(BaseModel):
    workflow_id: uuid.UUID
    case_id: Optional[uuid.UUID] = None
    started_by: str = "analyst"


class WorkflowExecutionResponse(BaseModel):
    id: uuid.UUID
    workflow_id: uuid.UUID
    case_id: Optional[uuid.UUID] = None
    status: str
    current_step: int
    steps_completed: int
    results: dict[str, Any] = Field(default_factory=dict)
    started_at: datetime
    completed_at: Optional[datetime] = None


# ── Stats / Security / Audit / Assistant ─────────────────────────────────────

class SOCStatsResponse(BaseModel):
    iocs: int = 0
    ioc_types: dict[str, int] = Field(default_factory=dict)
    ioc_severities: dict[str, int] = Field(default_factory=dict)
    cases: dict[str, Any] = Field(default_factory=dict)
    alerts: dict[str, Any] = Field(default_factory=dict)
    alert_groups: int = 0
    playbooks: int = 0
    timeline_events: int = 0
    audit_entries: int = 0
    assistant_history: int = 0


class SecurityReportResponse(BaseModel):
    audit_log_integrity: bool = True
    audit_log_count: int = 0
    tamper_alerts: list[str] = Field(default_factory=list)
    total_tamper_alerts: int = 0
    action_counts: dict[str, int] = Field(default_factory=dict)


class AuditEntryResponse(BaseModel):
    id: uuid.UUID
    timestamp: datetime
    actor: str
    action: str
    target_type: str = ""
    target_id: str = ""
    details: str = ""
    integrity_hash: str = ""


class AuditListResponse(BaseModel):
    items: list[AuditEntryResponse] = Field(default_factory=list)
    total: int = 0
    page: int = 1
    page_size: int = 50


class ScanProcessRequest(BaseModel):
    domain: str = Field(min_length=1)
    collector_results: dict[str, Any] = Field(default_factory=dict)
    verdict: str = "unknown"
    risk_score: float = 0.0


class ScanProcessResponse(BaseModel):
    domain: str
    timeline_event_id: Optional[uuid.UUID] = None
    iocs_added: int = 0
    alert_created: bool = False
    message: str = ""


class AssistantRequest(BaseModel):
    query_type: str = "status"
    domain: Optional[str] = None
    collector_results: dict[str, Any] = Field(default_factory=dict)
    ioc_matches: list[Any] = Field(default_factory=list)
    threat_actor_info: dict[str, Any] = Field(default_factory=dict)
    campaign_info: list[str] = Field(default_factory=list)


class AssistantResponse(BaseModel):
    response_type: str
    content: str
    structured_data: Optional[dict[str, Any]] = None
    confidence: float = 0.0
    evidence_cited: list[str] = Field(default_factory=list)
    generated_at: str = ""


class GraphExploreRequest(BaseModel):
    graph_type: str = "knowledge"
    center_entity_id: Optional[str] = None
    center_entity_type: Optional[str] = None
    depth: int = 2
    max_nodes: int = 100
    layout: str = "force"
    filters: dict[str, Any] = Field(default_factory=dict)
    include_evidence: bool = False


class GraphExploreResponse(BaseModel):
    query_type: str
    nodes: list[Any] = Field(default_factory=list)
    edges: list[Any] = Field(default_factory=list)
    node_count: int = 0
    edge_count: int = 0
    execution_time_ms: float = 0.0
    layout: str = "force"
    center_node: Optional[str] = None
