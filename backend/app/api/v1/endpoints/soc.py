"""
PhishGuard – SOC Endpoints (Phase 2)
=======================================
GET    /soc/dashboard          – SOC Command Center metrics
GET    /soc/alerts             – alert list (severity / status / search / pagination)
GET    /soc/alerts/{id}        – single alert
PATCH  /soc/alerts/{id}        – update alert (status / severity / priority / …)
GET    /soc/graph              – knowledge graph nodes + edges
GET    /soc/threat-categories  – phishing / malware / fraud / spam counts
GET    /soc/geography          – country distribution
GET    /soc/activity-feed      – real-time threat feed
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import AsyncSessionDep
from app.schemas.soc_schemas import (
    AlertCountsResponse,
    AlertListResponse,
    AlertResponse,
    AlertUpdateRequest,
    KnowledgeGraphResponse,
    SOCDashboardResponse,
    ThreatCategoriesResponse,
)
from app.services.soc_service import SOCService

router = APIRouter()
_service = SOCService()


@router.get(
    "/dashboard",
    response_model=SOCDashboardResponse,
    summary="SOC Command Center dashboard",
    description="Headline SOC metrics computed from the database, ML predictions, and threat intelligence.",
)
async def get_soc_dashboard(
    db: AsyncSessionDep,
    period_hours: int = Query(24, ge=1, le=720, description="Lookback window in hours"),
) -> SOCDashboardResponse:
    return await _service.get_dashboard(db, period_hours=period_hours)


@router.get(
    "/alerts",
    response_model=AlertListResponse,
    summary="List SOC alerts",
    description="Filter by severity, status, and free-text search with pagination.",
)
async def list_alerts(
    db: AsyncSessionDep,
    severity: str | None = Query(None, description="critical|high|medium|low"),
    status: str | None = Query(None, description="new|acknowledged|resolved|dismissed"),
    search: str | None = Query(None, description="Search title / description / domain"),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
) -> AlertListResponse:
    return await _service.list_alerts(
        db,
        severity=severity,
        status=status,
        search=search,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/alerts/counts",
    response_model=AlertCountsResponse,
    summary="Get alert counts by status / priority / source",
    description="Aggregate counts consumed by the Alerts page summary cards.",
)
async def get_alert_counts(
    db: AsyncSessionDep,
) -> AlertCountsResponse:
    return await _service.get_alert_counts(db)


@router.get(
    "/alerts/{alert_id}",
    response_model=AlertResponse,
    summary="Get a single SOC alert",
    responses={404: {"description": "Alert not found"}},
)
async def get_alert(
    alert_id: uuid.UUID,
    db: AsyncSessionDep,
) -> AlertResponse:
    alert = await _service.get_alert(db, alert_id)
    if not alert:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    return alert


@router.patch(
    "/alerts/{alert_id}",
    response_model=AlertResponse,
    summary="Update a SOC alert",
    description="Update title/description/severity/priority/status or resolve the alert.",
    responses={404: {"description": "Alert not found"}},
)
async def update_alert(
    alert_id: uuid.UUID,
    body: AlertUpdateRequest,
    db: AsyncSessionDep,
) -> AlertResponse:
    fields = body.model_dump(exclude_unset=True)
    if not fields:
        raise HTTPException(status_code=422, detail="No fields to update")
    alert = await _service.update_alert(db, alert_id, fields)
    if not alert:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    return alert


@router.get(
    "/graph",
    response_model=KnowledgeGraphResponse,
    summary="Threat knowledge graph",
    description="Nodes (domain, IP, malware, certificate, threat actor) and edges built from real analysis records.",
)
async def get_knowledge_graph(
    db: AsyncSessionDep,
    limit: int = Query(60, ge=1, le=300, description="Max domains to include"),
) -> KnowledgeGraphResponse:
    return await _service.get_knowledge_graph(db, limit_domains=limit)


@router.get(
    "/threat-categories",
    response_model=ThreatCategoriesResponse,
    summary="Threat category analytics",
    description="Phishing / malware / fraud / spam counts derived from threat intel and ML verdicts.",
)
async def get_threat_categories(
    db: AsyncSessionDep,
) -> ThreatCategoriesResponse:
    return await _service.get_threat_categories(db)


@router.get(
    "/geography",
    response_model=list[dict],
    summary="Geographic distribution",
    description="Country-level counts from IP intelligence, WHOIS, and cached website intel.",
)
async def get_geography(
    db: AsyncSessionDep,
    limit: int = Query(10, ge=1, le=50),
) -> list[dict]:
    return await _service.get_geography(db, limit=limit)


@router.get(
    "/activity-feed",
    response_model=list[dict],
    summary="Real-time threat feed",
    description="Recent security events: scans, alerts, and threat-intel matches.",
)
async def get_activity_feed(
    db: AsyncSessionDep,
    limit: int = Query(20, ge=1, le=100),
) -> list[dict]:
    return await _service.get_activity_feed(db, limit=limit)


# ═══════════════════════════════════════════════════════════════════════════
# Phase 2 – Enterprise SOC suite
# (IOCs, cases, hunting, timeline, playbooks, analytics, investigations,
#  evidence, workflows, stats, graph explorer, security, audit, assistant)
# ═══════════════════════════════════════════════════════════════════════════

import uuid as _uuid
from typing import Annotated, Optional

from fastapi import Depends, Response
from pydantic import BaseModel as _PydanticBaseModel

from app.core.dependencies import OptionalUserDep
from app.schemas.soc_ops_schemas import (
    AnalyticsResponse,
    AssistantRequest,
    AssistantResponse,
    AuditListResponse,
    CaseAssignRequest,
    CaseCreateRequest,
    CaseDetailResponse,
    CaseEvidenceCreateRequest,
    CaseEvidenceResponse,
    CaseListResponse,
    CaseNoteCreateRequest,
    CaseNoteResponse,
    CaseResponse,
    CaseStatsResponse,
    CaseStatusRequest,
    CaseTaskCreateRequest,
    CaseTaskResponse,
    CaseUpdateRequest,
    CorrelationRequest,
    CorrelationResult,
    EvidenceCollectRequest,
    EvidenceCollectResponse,
    GraphExploreRequest,
    GraphExploreResponse,
    HuntQuery,
    HuntResult,
    HuntSaveRequest,
    IOCAddRequest,
    IOCListResponse,
    IOCResponse,
    IOCStatsResponse,
    InvestigationCreateRequest,
    InvestigationResponse,
    PlaybookExecuteRequest,
    PlaybookExecutionResponse,
    PlaybookResponse,
    ScanProcessRequest,
    ScanProcessResponse,
    SecurityReportResponse,
    SOCStatsResponse,
    TimelineEventCreate,
    TimelineEventResponse,
    TimelineListResponse,
    WorkflowCreateRequest,
    WorkflowExecutionResponse,
    WorkflowResponse,
    WorkflowRunRequest,
)
from app.services.soc_case_service import CaseService
from app.services.soc_intel_service import SOCIntelService
from app.services.soc_ops_service import AuditService, IOCService, TimelineService
from app.services.soc_playbook_service import PlaybookService

_ioc_service = IOCService()
_case_service = CaseService()
_timeline_service = TimelineService()
_playbook_service = PlaybookService()
_intel_service = SOCIntelService()
_audit_service = AuditService()


def _actor(current_user: object | None) -> str:
    """Resolve an audit actor name from the authenticated user (if any)."""
    if current_user is not None:
        email = getattr(current_user, "email", "")
        if email:
            return email
    return "analyst"


# ── IOCs ──────────────────────────────────────────────────────────────────────

@router.get("/iocs", response_model=IOCListResponse, summary="Search IOC database")
async def list_iocs(
    db: AsyncSessionDep,
    query: str | None = Query(None, description="Free-text search"),
    ioc_type: str | None = Query(None),
    severity: str | None = Query(None),
    min_confidence: float | None = Query(None, ge=0.0, le=1.0),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
) -> IOCListResponse:
    return await _ioc_service.search_iocs(
        db, query=query, ioc_type=ioc_type, severity=severity,
        min_confidence=min_confidence, page=page, page_size=page_size,
    )


@router.post("/iocs", response_model=IOCResponse, status_code=201, summary="Add an IOC")
async def add_ioc(body: IOCAddRequest, db: AsyncSessionDep, current_user: OptionalUserDep) -> IOCResponse:
    ioc = await _ioc_service.add_ioc(db, body, source=body.source or "manual")
    await _audit_service.record(db, _actor(current_user), "ioc.create", "ioc", str(ioc.id), body.value)
    return ioc


@router.get("/iocs/stats", response_model=IOCStatsResponse, summary="IOC statistics")
async def get_ioc_stats(db: AsyncSessionDep) -> IOCStatsResponse:
    return await _ioc_service.stats(db)


@router.post("/iocs/correlate", response_model=CorrelationResult, summary="Correlate a domain against the IOC database")
async def correlate_iocs(body: CorrelationRequest, db: AsyncSessionDep) -> CorrelationResult:
    return await _ioc_service.correlate(db, body.domain, body.collector_results)


@router.get("/iocs/{ioc_id}", response_model=IOCResponse, summary="Get a single IOC")
async def get_ioc(ioc_id: _uuid.UUID, db: AsyncSessionDep) -> IOCResponse:
    ioc = await _ioc_service.get_ioc(db, ioc_id)
    if not ioc:
        raise HTTPException(status_code=404, detail="IOC not found")
    return ioc


@router.delete("/iocs/{ioc_id}", status_code=204, summary="Delete an IOC")
async def delete_ioc(ioc_id: _uuid.UUID, db: AsyncSessionDep, current_user: OptionalUserDep) -> Response:
    if not await _ioc_service.delete_ioc(db, ioc_id):
        raise HTTPException(status_code=404, detail="IOC not found")
    await _audit_service.record(db, _actor(current_user), "ioc.delete", "ioc", str(ioc_id), "")
    return Response(status_code=204)


# ── Cases ─────────────────────────────────────────────────────────────────────

@router.get("/cases", response_model=CaseListResponse, summary="Search incident cases")
async def list_cases(
    db: AsyncSessionDep,
    status: str | None = Query(None),
    priority: str | None = Query(None),
    owner: str | None = Query(None),
    domain: str | None = Query(None),
    search: str | None = Query(None),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
) -> CaseListResponse:
    return await _case_service.search_cases(
        db, status=status, priority=priority, owner=owner,
        domain=domain, search=search, page=page, page_size=page_size,
    )


@router.post("/cases", response_model=CaseResponse, status_code=201, summary="Create an incident case")
async def create_case(body: CaseCreateRequest, db: AsyncSessionDep, current_user: OptionalUserDep) -> CaseResponse:
    return await _case_service.create_case(db, body, actor=_actor(current_user))


@router.get("/cases/stats", response_model=CaseStatsResponse, summary="Case statistics")
async def get_case_stats(db: AsyncSessionDep) -> CaseStatsResponse:
    return await _case_service.stats(db)


@router.get("/cases/{case_id}", response_model=CaseDetailResponse, summary="Get case detail")
async def get_case(case_id: _uuid.UUID, db: AsyncSessionDep) -> CaseDetailResponse:
    case = await _case_service.get_case(db, case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return case


@router.put("/cases/{case_id}", response_model=CaseResponse, summary="Update a case")
async def update_case(
    case_id: _uuid.UUID, body: CaseUpdateRequest, db: AsyncSessionDep,
    current_user: OptionalUserDep,
) -> CaseResponse:
    case = await _case_service.update_case(db, case_id, body, actor=_actor(current_user))
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return case


@router.delete("/cases/{case_id}", status_code=204, summary="Delete a case")
async def delete_case(case_id: _uuid.UUID, db: AsyncSessionDep, current_user: OptionalUserDep) -> Response:
    if not await _case_service.delete_case(db, case_id, actor=_actor(current_user)):
        raise HTTPException(status_code=404, detail="Case not found")
    return Response(status_code=204)


@router.post("/cases/{case_id}/status", response_model=CaseResponse, summary="Change case status")
async def change_case_status(
    case_id: _uuid.UUID, body: CaseStatusRequest, db: AsyncSessionDep,
    current_user: OptionalUserDep,
) -> CaseResponse:
    case = await _case_service.change_status(db, case_id, body, actor=_actor(current_user))
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return case


@router.post("/cases/{case_id}/assign", response_model=CaseResponse, summary="Assign case to an owner/analysts")
async def assign_case(
    case_id: _uuid.UUID, body: CaseAssignRequest, db: AsyncSessionDep,
    current_user: OptionalUserDep,
) -> CaseResponse:
    case = await _case_service.assign_case(db, case_id, body, actor=_actor(current_user))
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return case


@router.post("/cases/{case_id}/notes", response_model=CaseNoteResponse, status_code=201, summary="Add a case note")
async def add_case_note(
    case_id: _uuid.UUID, body: CaseNoteCreateRequest, db: AsyncSessionDep,
    current_user: OptionalUserDep,
) -> CaseNoteResponse:
    note = await _case_service.add_note(db, case_id, body, actor=_actor(current_user))
    if not note:
        raise HTTPException(status_code=404, detail="Case not found")
    return note


@router.post("/cases/{case_id}/tasks", response_model=CaseTaskResponse, status_code=201, summary="Add a case task")
async def add_case_task(
    case_id: _uuid.UUID, body: CaseTaskCreateRequest, db: AsyncSessionDep,
    current_user: OptionalUserDep,
) -> CaseTaskResponse:
    task = await _case_service.add_task(db, case_id, body, actor=_actor(current_user))
    if not task:
        raise HTTPException(status_code=404, detail="Case not found")
    return task


@router.post("/cases/{case_id}/tasks/{task_id}/complete", response_model=CaseTaskResponse, summary="Complete a case task")
async def complete_case_task(
    case_id: _uuid.UUID, task_id: _uuid.UUID, db: AsyncSessionDep,
    current_user: OptionalUserDep,
) -> CaseTaskResponse:
    task = await _case_service.complete_task(db, case_id, task_id, actor=_actor(current_user))
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    return task


@router.post("/cases/{case_id}/evidence", response_model=CaseEvidenceResponse, status_code=201, summary="Add case evidence")
async def add_case_evidence(
    case_id: _uuid.UUID, body: CaseEvidenceCreateRequest, db: AsyncSessionDep,
    current_user: OptionalUserDep,
) -> CaseEvidenceResponse:
    item = await _case_service.add_evidence(db, case_id, body, actor=_actor(current_user))
    if not item:
        raise HTTPException(status_code=404, detail="Case not found")
    return item


# ── Timeline ──────────────────────────────────────────────────────────────────

@router.get("/timeline", response_model=TimelineListResponse, summary="Security event timeline")
async def list_timeline(
    db: AsyncSessionDep,
    event_type: str | None = Query(None),
    hours_back: int | None = Query(None, ge=1, le=24 * 365),
    min_severity: str | None = Query(None),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
) -> TimelineListResponse:
    return await _timeline_service.list_events(
        db, event_type=event_type, hours_back=hours_back,
        min_severity=min_severity, page=page, page_size=page_size,
    )


@router.get("/timeline/{domain}", response_model=TimelineListResponse, summary="Timeline for one domain")
async def get_domain_timeline(
    domain: str, db: AsyncSessionDep,
    hours_back: int | None = Query(168, ge=1, le=24 * 365),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
) -> TimelineListResponse:
    return await _timeline_service.list_events(
        db, domain=domain, hours_back=hours_back, page=page, page_size=page_size,
    )


@router.post("/timeline", response_model=TimelineEventResponse, status_code=201, summary="Record a timeline event")
async def create_timeline_event(body: TimelineEventCreate, db: AsyncSessionDep) -> TimelineEventResponse:
    event = await _timeline_service.add_event(db, body)
    return TimelineEventResponse(
        id=event.id, timestamp=event.timestamp, event_type=event.event_type,
        title=event.title, description=event.description, severity=event.severity,
        source=event.source, domain=event.domain,
        entity_type=event.entity_type, entity_name=event.entity_name,
    )


# ── Playbooks ────────────────────────────────────────────────────────────────

@router.get("/playbooks", response_model=list[PlaybookResponse], summary="List playbooks")
async def list_playbooks(db: AsyncSessionDep, trigger: str | None = Query(None)) -> list[PlaybookResponse]:
    return await _playbook_service.list_playbooks(db, trigger=trigger)


@router.post("/playbooks/execute", response_model=PlaybookExecutionResponse, summary="Execute a playbook")
async def execute_playbook(
    body: PlaybookExecuteRequest, db: AsyncSessionDep, current_user: OptionalUserDep,
) -> PlaybookExecutionResponse:
    try:
        return await _playbook_service.execute_playbook(db, body, actor=_actor(current_user))
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


# ── Threat hunting ───────────────────────────────────────────────────────────

@router.post("/hunt", response_model=HuntResult, summary="Execute a threat-hunting query")
async def execute_hunt(body: HuntQuery, db: AsyncSessionDep) -> HuntResult:
    return await _intel_service.execute_hunt(db, body)


@router.post("/hunt/parse", response_model=HuntQuery, summary="Parse natural-language hunt query")
async def parse_hunt(body: dict, db: AsyncSessionDep) -> HuntQuery:
    return await _intel_service.parse_hunt(db, body.get("text", ""))


@router.post("/hunt/save", response_model=dict, summary="Save a hunt query")
async def save_hunt(body: HuntSaveRequest, db: AsyncSessionDep, current_user: OptionalUserDep) -> dict:
    return await _intel_service.save_hunt(
        db, body.name, body.description, body.query,
        created_by=_actor(current_user), tags=body.tags,
    )


# ── Analytics ────────────────────────────────────────────────────────────────

@router.get("/analytics", response_model=AnalyticsResponse, summary="SOC analytics (trends, kill chain, MITRE, executive metrics)")
async def get_analytics(
    db: AsyncSessionDep,
    period_hours: int = Query(168, ge=1, le=24 * 365),
) -> AnalyticsResponse:
    return await _intel_service.analytics(db, period_hours=period_hours)


# ── Investigations ───────────────────────────────────────────────────────────

@router.post("/investigation", response_model=InvestigationResponse, status_code=201, summary="Open an investigation for a domain")
async def create_investigation(
    body: InvestigationCreateRequest, db: AsyncSessionDep, current_user: OptionalUserDep,
) -> InvestigationResponse:
    return await _intel_service.create_investigation(db, body, actor=_actor(current_user))


# ── Evidence ─────────────────────────────────────────────────────────────────

@router.post("/evidence", response_model=EvidenceCollectResponse, summary="Collect evidence for a domain")
async def collect_evidence(body: EvidenceCollectRequest, db: AsyncSessionDep) -> EvidenceCollectResponse:
    return await _intel_service.collect_evidence(
        db, body.domain, evidence_types=body.evidence_types, analysis_id=body.analysis_id,
    )


# ── Workflows ────────────────────────────────────────────────────────────────

@router.get("/workflows", response_model=list[WorkflowResponse], summary="List case workflows")
async def list_workflows(db: AsyncSessionDep) -> list[WorkflowResponse]:
    return await _playbook_service.list_workflows(db)


@router.post("/workflows", response_model=WorkflowResponse, status_code=201, summary="Create a workflow")
async def create_workflow(
    body: WorkflowCreateRequest, db: AsyncSessionDep, current_user: OptionalUserDep,
) -> WorkflowResponse:
    return await _playbook_service.create_workflow(db, body, actor=_actor(current_user))


@router.post("/workflows/run", response_model=WorkflowExecutionResponse, summary="Run a workflow")
async def run_workflow(
    body: WorkflowRunRequest, db: AsyncSessionDep, current_user: OptionalUserDep,
) -> WorkflowExecutionResponse:
    try:
        return await _playbook_service.run_workflow(db, body, actor=_actor(current_user))
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


# ── Stats / Security / Audit ─────────────────────────────────────────────────

@router.get("/stats", response_model=SOCStatsResponse, summary="Global SOC statistics")
async def get_soc_stats(db: AsyncSessionDep) -> SOCStatsResponse:
    return await _intel_service.stats(db)


@router.get("/security", response_model=SecurityReportResponse, summary="Audit log security report")
async def get_security_report(db: AsyncSessionDep) -> SecurityReportResponse:
    return await _intel_service.security_report(db)


@router.get("/audit", response_model=AuditListResponse, summary="List audit log entries")
async def list_audit(
    db: AsyncSessionDep,
    limit: int = Query(50, ge=1, le=200),
    page: int = Query(1, ge=1),
    action: str | None = Query(None),
    actor: str | None = Query(None),
) -> AuditListResponse:
    return await _audit_service.list_entries(db, limit=limit, page=page, action=action, actor=actor)


# ── Scan ingestion / Assistant / Graph explorer ─────────────────────────────

@router.post("/scan/process", response_model=ScanProcessResponse, summary="Ingest a completed scan into the SOC")
async def process_scan(
    body: ScanProcessRequest, db: AsyncSessionDep, current_user: OptionalUserDep,
) -> ScanProcessResponse:
    return await _intel_service.process_scan(db, body, actor=_actor(current_user))


@router.post("/assistant/ask", response_model=AssistantResponse, summary="Ask the SOC assistant")
async def ask_assistant(body: AssistantRequest, db: AsyncSessionDep) -> AssistantResponse:
    return await _intel_service.ask_assistant(db, body)


@router.post("/graph/explore", response_model=GraphExploreResponse, summary="Explore the threat knowledge graph")
async def explore_graph(body: GraphExploreRequest, db: AsyncSessionDep) -> GraphExploreResponse:
    return await _intel_service.explore_graph(db, body)
