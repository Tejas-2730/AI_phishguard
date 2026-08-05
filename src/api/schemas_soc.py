"""
PhishGuard AI – Enterprise SOC API Schemas
============================================
Pydantic models for all Phase 10 request/response types.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


# ═════════════════════════════════════════════════════════════════
#  IOC Schemas
# ═════════════════════════════════════════════════════════════════


class IOCResponse(BaseModel):
    id: str
    ioc_type: str
    value: str
    normalized_value: str
    confidence: float
    severity: str
    source: str
    first_seen: str
    last_seen: str
    times_observed: int
    related_campaigns: List[str] = []
    related_threat_actors: List[str] = []
    evidence_count: int = 0
    tags: List[str] = []
    description: str = ""
    freshness_hours: float = 0.0


class IOCAddRequest(BaseModel):
    ioc_type: str
    value: str
    confidence: float = 0.5
    severity: Optional[str] = None
    source: str = "api"
    tags: Optional[List[str]] = None
    description: str = ""


class IOCStatsResponse(BaseModel):
    total_count: int
    type_counts: Dict[str, int]
    severity_counts: Dict[str, int]
    recent_24h: int


class IOCCorrelationResponse(BaseModel):
    domain: str
    match_count: int
    max_severity: str
    correlation_score: float
    shared_infrastructure: List[str] = []
    related_campaigns: List[str] = []
    related_threat_actors: List[str] = []
    new_insights: List[str] = []


# ═════════════════════════════════════════════════════════════════
#  Threat Hunting Schemas
# ═════════════════════════════════════════════════════════════════


class HuntingQueryRequest(BaseModel):
    raw_query: str = ""
    query_type: str = "domain"
    filters: Dict[str, Any] = Field(default_factory=dict)
    boolean_expression: str = ""
    time_filter_hours: Optional[float] = None
    max_results: int = 100
    include_graph: bool = False
    graph_depth: int = 2
    page: int = 1
    page_size: int = 50


class HuntingResultResponse(BaseModel):
    query_id: str = ""
    found: int = 0
    results: List[Dict[str, Any]] = []
    total_pages: int = 1
    graph: Optional[Dict[str, Any]] = None
    execution_time_ms: float = 0.0
    notes: str = ""


class SavedHuntResponse(BaseModel):
    id: str
    name: str
    description: str
    tags: List[str] = []
    created_by: str = ""
    created_at: str
    last_run: Optional[str] = None
    run_count: int = 0
    scheduled_interval_minutes: Optional[int] = None


class SaveHuntRequest(BaseModel):
    name: str
    description: str = ""
    query: HuntingQueryRequest
    tags: Optional[List[str]] = None
    created_by: str = ""


# ═════════════════════════════════════════════════════════════════
#  Case Management Schemas
# ═════════════════════════════════════════════════════════════════


class CaseCreateRequest(BaseModel):
    title: str
    description: str = ""
    priority: str = "medium"
    owner: str = ""
    analysts: Optional[List[str]] = None
    tags: Optional[List[str]] = None
    domains: Optional[List[str]] = None


class CaseUpdateRequest(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    priority: Optional[str] = None
    status: Optional[str] = None


class CaseResponse(BaseModel):
    id: str
    title: str
    description: str = ""
    priority: str
    status: str
    owner: str = ""
    analysts: List[str] = []
    tags: List[str] = []
    domains: List[str] = []
    ioc_count: int = 0
    threat_actors: List[str] = []
    campaigns: List[str] = []
    note_count: int = 0
    evidence_count: int = 0
    created_at: str
    updated_at: str
    closed_at: Optional[str] = None
    resolution: str = ""


class CaseStatsResponse(BaseModel):
    total: int
    by_status: Dict[str, int]
    by_priority: Dict[str, int]
    total_tasks: int = 0
    open_tasks: int = 0
    total_evidence: int = 0
    total_iocs: int = 0


class CaseNoteRequest(BaseModel):
    content: str
    author: str = ""
    is_private: bool = False


class CaseTaskRequest(BaseModel):
    title: str
    description: str = ""
    assigned_to: str = ""
    priority: str = "medium"


class CaseLinkRequest(BaseModel):
    target_id: str
    target_type: str  # ioc, threat_actor, campaign, domain


# ═════════════════════════════════════════════════════════════════
#  Alert Schemas
# ═════════════════════════════════════════════════════════════════


class AlertResponse(BaseModel):
    id: str
    title: str
    description: str = ""
    priority: str
    severity: str
    source: str
    confidence: float
    domain: str = ""
    ioc_count: int = 0
    campaign_count: int = 0
    actor_count: int = 0
    evidence_count: int = 0
    recommended_action: str = ""
    status: str
    created_at: str
    acknowledged_at: Optional[str] = None
    resolved_at: Optional[str] = None
    tags: List[str] = []
    age_hours: float = 0.0


class AlertCountsResponse(BaseModel):
    total: int
    by_status: Dict[str, int]
    by_priority: Dict[str, int]
    by_source: Dict[str, int]
    unresolved: int


class AcknowledgeAlertRequest(BaseModel):
    analyst: str


# ═════════════════════════════════════════════════════════════════
#  Dashboard Schema
# ═════════════════════════════════════════════════════════════════


class DashboardResponse(BaseModel):
    generated_at: str
    period_hours: int
    active_cases: int
    open_alerts: int
    total_campaigns: int
    total_threat_actors: int
    total_infrastructure: int
    high_risk_domains: int
    total_iocs: int
    risk_distribution: Dict[str, int]
    severity_distribution: Dict[str, int]
    recent_alerts: int
    recent_cases: int
    scans_today: int


# ═════════════════════════════════════════════════════════════════
#  Timeline Schemas
# ═════════════════════════════════════════════════════════════════


class TimelineEventResponse(BaseModel):
    id: str
    timestamp: str
    event_type: str
    title: str
    description: str = ""
    severity: str
    source: str = ""
    domain: str = ""
    entity_type: str = ""
    entity_name: str = ""


# ═════════════════════════════════════════════════════════════════
#  Playbook Schemas
# ═════════════════════════════════════════════════════════════════


class PlaybookExecutionRequest(BaseModel):
    playbook_id: str
    trigger: str = "manual"
    target_domain: str = ""
    alert_id: Optional[str] = None
    case_id: Optional[str] = None
    triggered_by: str = "api"


class PlaybookExecutionResponse(BaseModel):
    id: str
    playbook_id: str
    trigger: str
    status: str
    target_domain: str = ""
    progress: str = "0/0"
    error_count: int = 0
    started_at: str
    completed_at: Optional[str] = None
    duration_seconds: Optional[float] = None


# ═════════════════════════════════════════════════════════════════
#  Graph Explorer Schemas
# ═════════════════════════════════════════════════════════════════


class GraphExplorerRequest(BaseModel):
    graph_type: str = "threat_actors"
    center_entity_id: Optional[str] = None
    center_entity_type: Optional[str] = None
    depth: int = 2
    max_nodes: int = 200
    layout: str = "force_directed"
    filters: Dict[str, Any] = Field(default_factory=dict)
    include_evidence: bool = False


class GraphExplorerResponse(BaseModel):
    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []
    node_count: int = 0
    edge_count: int = 0
    execution_time_ms: float = 0.0
    layout: str = "force_directed"
    center_node: Optional[str] = None


# ═════════════════════════════════════════════════════════════════
#  AI Assistant Schemas
# ═════════════════════════════════════════════════════════════════


class AssistantRequest(BaseModel):
    query_type: str  # summarize, suggest_hunts, anomalies, executive_summary
    domain: str = ""
    collector_results: Dict[str, Any] = Field(default_factory=dict)
    ioc_matches: Optional[List[Dict[str, Any]]] = None
    threat_actor_info: Optional[Dict[str, Any]] = None
    campaign_info: Optional[List[str]] = None


class AssistantResponseSchema(BaseModel):
    response_type: str
    content: str
    structured_data: Optional[Dict[str, Any]] = None
    confidence: float
    evidence_cited: List[str] = []
    generated_at: str


# ═════════════════════════════════════════════════════════════════
#  Reporting Schemas
# ═════════════════════════════════════════════════════════════════


class ReportResponse(BaseModel):
    report_type: str
    generated_at: str
    data: Dict[str, Any]


# ═════════════════════════════════════════════════════════════════
#  Security Schemas
# ═════════════════════════════════════════════════════════════════


class AuditEntryResponse(BaseModel):
    id: str
    timestamp: str
    actor: str
    action: str
    target_type: str
    target_id: str
    details: str = ""
    integrity_hash: str = ""


class SecurityReportResponse(BaseModel):
    audit_log_integrity: bool
    audit_log_count: int
    tamper_alerts: List[str] = []
    total_tamper_alerts: int = 0
    action_counts: Dict[str, int]


# ═════════════════════════════════════════════════════════════════
#  Stats Schema
# ═════════════════════════════════════════════════════════════════


class SOCStatsResponse(BaseModel):
    iocs: int
    ioc_types: Dict[str, int]
    ioc_severities: Dict[str, int]
    cases: Dict[str, Any]
    alerts: Dict[str, Any]
    alert_groups: int
    playbooks: int
    timeline_events: int
    audit_entries: int
    assistant_history: int


# ═════════════════════════════════════════════════════════════════
#  Scan Processing Schema
# ═════════════════════════════════════════════════════════════════


class ScanProcessRequest(BaseModel):
    domain: str
    collector_results: Dict[str, Any] = Field(default_factory=dict)
    verdict: str = "unknown"
    risk_score: float = 0.0


class ScanProcessResponse(BaseModel):
    domain: str
    processed_at: str
    iocs_extracted: int = 0
    ioc_correlation: Dict[str, Any] = Field(default_factory=dict)
    alert_generated: Optional[str] = None
    risk_alert_generated: Optional[str] = None
    alert_correlation: Optional[Dict[str, Any]] = None


# ═════════════════════════════════════════════════════════════════
#  Autonomous SOC Agent Schemas
# ═════════════════════════════════════════════════════════════════


class AgentStatusResponse(BaseModel):
    agent_name: str = ""
    agent_version: str = ""
    started_at: str = ""
    uptime_hours: float = 0.0
    agent_status: str = "idle"
    active_events: int = 0
    pending_investigations: int = 0
    last_activity: str = ""
    total_decisions: int = 0
    errors: List[str] = []


class AgentDecisionResponse(BaseModel):
    decision_id: str
    event_id: str = ""
    event_type: str = ""
    priority: str = "low"
    risk_score: float = 0.0
    confidence: float = 0.0
    reasoning: str = ""
    recommended_action: str = "log_only"
    action_taken: str = ""
    evidence: List[Dict[str, Any]] = []
    created_at: str = ""
    analyst_feedback: Optional[str] = None


class AgentDecisionListResponse(BaseModel):
    total: int = 0
    page: int = 1
    page_size: int = 50
    total_pages: int = 1
    decisions: List[Dict[str, Any]] = []


class AgentFeedbackRequest(BaseModel):
    feedback: str
    analyst: str = ""


class AgentTriggerResponse(BaseModel):
    triggered: bool = True
    decision_id: str = ""
    event_id: str = ""
    priority: str = ""
    action: str = ""
    reasoning: str = ""


# ═════════════════════════════════════════════════════════════════
#  Investigation Pipeline Schemas
# ═════════════════════════════════════════════════════════════════


class InvestigationSummaryResponse(BaseModel):
    investigation_id: str
    decision_id: str = ""
    event_id: str = ""
    status: str = "pending"
    risk_score: float = 0.0
    summary: str = ""
    root_cause: str = ""
    confidence: float = 0.0
    created_at: str = ""
    case_id: Optional[str] = None


class InvestigationListResponse(BaseModel):
    total: int = 0
    page: int = 1
    page_size: int = 50
    total_pages: int = 1
    investigations: List[Dict[str, Any]] = []


class InvestigationDetailResponse(BaseModel):
    investigation_id: str
    decision_id: str = ""
    event_id: str = ""
    risk_level: str = "info"
    risk_score: float = 0.0
    confidence: float = 0.0
    summary: str = ""
    summary_short: str = ""
    status: str = "pending"
    evidence_count: int = 0
    evidence: List[Dict[str, Any]] = []
    related_entities: List[Dict[str, Any]] = []
    attack_path_nodes: int = 0
    attack_path: List[Dict[str, Any]] = []
    root_cause: Optional[Dict[str, Any]] = None
    recommended_actions: List[str] = []
    case_id: Optional[str] = None
    created_at: str = ""
    completed_at: Optional[str] = None
    execution_time_ms: float = 0.0
    investigation_depth: int = 0


class AttackPathGraphResponse(BaseModel):
    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []
    node_count: int = 0
    edge_count: int = 0
    layout: str = "hierarchical"


class InvestigationTriggerResponse(BaseModel):
    investigation_id: str
    status: str = "in_progress"
    risk_score: float = 0.0
    summary_short: str = ""
    root_cause: str = ""
    case_id: Optional[str] = None


# ═════════════════════════════════════════════════════════════════
#  AI Reasoning Engine Schemas
# ═════════════════════════════════════════════════════════════════


class SecurityReasoningResponse(BaseModel):
    reasoning_id: str
    investigation_id: str = ""
    threat_analysis: Optional[Dict[str, Any]] = None
    attack_classification: Optional[Dict[str, Any]] = None
    explanation: Optional[Dict[str, Any]] = None
    recommendations: List[Dict[str, Any]] = []
    confidence: float = 0.0
    llm_used: bool = False
    llm_provider: str = "fallback"
    reasoning: str = ""
    evidence_summary: List[str] = []
    created_at: str = ""
    execution_time_ms: float = 0.0


class RecommendationListResponse(BaseModel):
    recommendations: List[Dict[str, Any]] = []
    total: int = 0


class SimilarAttackResponse(BaseModel):
    similar_attacks: List[Dict[str, Any]] = []
    total: int = 0


# ═════════════════════════════════════════════════════════════════
#  SOAR Response Schemas — Phase 12.4
# ═════════════════════════════════════════════════════════════════


class ResponseActionSchema(BaseModel):
    id: str
    action_type: str
    target: str
    priority: str
    category: str
    reasoning: str = ""
    confidence: float
    status: str
    risk_level: str
    requires_approval: bool
    rollback_action: Optional[str] = None
    created_at: str


class ResponsePlanResponse(BaseModel):
    response_id: str
    reasoning_id: str
    investigation_id: str = ""
    status: str
    risk_score: float
    risk_level: str
    action_count: int
    actions: List[Dict[str, Any]] = []
    validation: List[Dict[str, Any]] = []
    execution: Optional[Dict[str, Any]] = None
    rollback_available: bool = False
    approval_summary: Dict[str, Any] = Field(default_factory=dict)
    execution_time_ms: float


class ResponseDetailResponse(BaseModel):
    plan: Dict[str, Any]
    execution: Optional[Dict[str, Any]] = None
    approvals: List[Dict[str, Any]] = []
    rollback_summary: Dict[str, Any] = Field(default_factory=dict)


class ResponseListResponse(BaseModel):
    total: int = 0
    page: int = 1
    page_size: int = 50
    total_pages: int = 1
    responses: List[Dict[str, Any]] = []


class ApproveRequest(BaseModel):
    approver_role: str
    action_ids: Optional[List[str]] = None
    reason: str = ""


class RollbackRequest(BaseModel):
    action_ids: Optional[List[str]] = None


class ResponseTriggerRequest(BaseModel):
    reasoning_id: str


# ═════════════════════════════════════════════════════════════════
#  Security Connector Schemas — Phase 12.5
# ═════════════════════════════════════════════════════════════════


class SecurityConnectorStatusResponse(BaseModel):
    name: str
    type: str
    provider: str
    status: str
    authenticated: bool
    enabled: bool
    actions: List[str] = []


class SecurityConnectorDetailResponse(BaseModel):
    connector_name: str
    connector_type: str
    provider: str
    status: str
    authenticated: bool
    enabled: bool
    supported_actions: List[str] = []
    total_executions: int = 0
    error_count: int = 0
    config: Dict[str, Any] = Field(default_factory=dict)


class SecurityConnectorsSummaryResponse(BaseModel):
    total_connectors: int
    active: int
    inactive: int
    by_type: Dict[str, int] = Field(default_factory=dict)
    initialized: bool = False


class SecurityConnectorActionRequest(BaseModel):
    connector_name: str
    action: str
    target: str
    parameters: Dict[str, Any] = Field(default_factory=dict)


class SecurityConnectorActionResponse(BaseModel):
    success: bool
    action: str
    target: str
    status_code: int = 0
    message: str = ""
    data: Dict[str, Any] = Field(default_factory=dict)
    error: Optional[str] = None
    duration_ms: float = 0.0


class SecurityConnectorConfigRequest(BaseModel):
    api_key: Optional[str] = None
    api_token: Optional[str] = None
    client_id: Optional[str] = None
    client_secret: Optional[str] = None
    host: Optional[str] = None
    zone_id: Optional[str] = None
    tenant_id: Optional[str] = None
    email: Optional[str] = None
    account_id: Optional[str] = None
    base_url: Optional[str] = None
    extra: Dict[str, str] = Field(default_factory=dict)


class SecurityConnectorHealthResponse(BaseModel):
    healthy: bool
    connector_name: str
    latency_ms: float = 0.0
    message: str = ""
    error: Optional[str] = None
    status: str = "inactive"

