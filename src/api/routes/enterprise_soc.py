"""
PhishGuard AI – Enterprise SOC API Routes
===========================================
FastAPI routes exposing all Phase 10 Enterprise SOC functionality.

Endpoints:
  POST   /api/soc/scan/process
  GET    /api/soc/stats

  # IOC Management
  POST   /api/soc/iocs
  GET    /api/soc/iocs
  GET    /api/soc/iocs/{ioc_id}
  DELETE /api/soc/iocs/{ioc_id}
  GET    /api/soc/iocs/stats
  POST   /api/soc/iocs/correlate

  # Threat Hunting
  POST   /api/soc/hunt
  POST   /api/soc/hunt/parse
  POST   /api/soc/hunt/save
  GET    /api/soc/hunt/saved

  # Case Management
  POST   /api/soc/cases
  GET    /api/soc/cases
  GET    /api/soc/cases/{case_id}
  PUT    /api/soc/cases/{case_id}
  DELETE /api/soc/cases/{case_id}
  POST   /api/soc/cases/{case_id}/status
  POST   /api/soc/cases/{case_id}/assign
  POST   /api/soc/cases/{case_id}/notes
  POST   /api/soc/cases/{case_id}/tasks
  POST   /api/soc/cases/{case_id}/tasks/{task_id}/complete
  POST   /api/soc/cases/{case_id}/evidence
  POST   /api/soc/cases/{case_id}/link
  GET    /api/soc/cases/stats

  # Alert Management
  GET    /api/soc/alerts
  GET    /api/soc/alerts/{alert_id}
  POST   /api/soc/alerts/{alert_id}/acknowledge
  POST   /api/soc/alerts/{alert_id}/resolve
  GET    /api/soc/alerts/counts

  # Dashboard & Reports
  GET    /api/soc/dashboard
  GET    /api/soc/reports/{report_type}

  # Timeline
  GET    /api/soc/timeline
  GET    /api/soc/timeline/{domain}

  # Playbooks
  GET    /api/soc/playbooks
  POST   /api/soc/playbooks/execute

  # Graph Explorer
  POST   /api/soc/graph/explore

  # AI Assistant
  POST   /api/soc/assistant/ask

  # Security
  GET    /api/soc/security
  GET    /api/soc/audit

  # Performance & Maintenance
  GET    /api/soc/performance
  POST   /api/soc/maintenance
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Path, Query

from src.api.dependencies_soc import get_soc_service
from src.api.schemas_soc import (
    IOCResponse, IOCAddRequest, IOCStatsResponse, IOCCorrelationResponse,
    HuntingQueryRequest, HuntingResultResponse, SaveHuntRequest, SavedHuntResponse,
    CaseCreateRequest, CaseUpdateRequest, CaseResponse, CaseStatsResponse,
    CaseNoteRequest, CaseTaskRequest, CaseLinkRequest,
    AlertResponse, AlertCountsResponse, AcknowledgeAlertRequest,
    DashboardResponse, ScanProcessRequest, ScanProcessResponse,
    TimelineEventResponse, GraphExplorerRequest, GraphExplorerResponse,
    PlaybookExecutionRequest, PlaybookExecutionResponse,
    AssistantRequest, AssistantResponseSchema,
    ReportResponse, AuditEntryResponse, SecurityReportResponse,
    SOCStatsResponse,
    AgentStatusResponse, AgentDecisionResponse, AgentDecisionListResponse,
    AgentFeedbackRequest, AgentTriggerResponse,
    InvestigationSummaryResponse, InvestigationListResponse,
    InvestigationDetailResponse, AttackPathGraphResponse,
    InvestigationTriggerResponse,
    SecurityReasoningResponse, RecommendationListResponse,
    ResponsePlanResponse, ResponseDetailResponse, ResponseListResponse,
    ResponseActionSchema, ApproveRequest, RollbackRequest,
    SecurityConnectorStatusResponse,
    SecurityConnectorDetailResponse,
    SecurityConnectorsSummaryResponse,
    SecurityConnectorActionRequest,
    SecurityConnectorActionResponse,
    SecurityConnectorConfigRequest,
    SecurityConnectorHealthResponse,
)
from src.services.enterprise_soc import EnterpriseSOCService
from src.services.enterprise_soc.threat_hunting import HuntingQuery, SavedHunt
from src.services.enterprise_soc.case_management import CaseStatus, CasePriority
from src.services.enterprise_soc.ioc_repository import IOCType, IOCSeverity
from src.services.enterprise_soc.intelligence_timeline import TimelineQuery
from src.services.enterprise_soc.graph_explorer import ExplorerQuery, GraphLayout
from src.services.enterprise_soc.playbook_engine import PlaybookTrigger

router = APIRouter(prefix="/api/soc", tags=["Enterprise SOC"])


# ═════════════════════════════════════════════════════════════════
#  CORE OPERATIONS
# ═════════════════════════════════════════════════════════════════


@router.post("/scan/process", response_model=ScanProcessResponse)
def process_scan(
    request: ScanProcessRequest,
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Process a scan through the complete SOC intelligence pipeline."""
    return soc.process_scan(
        domain=request.domain,
        collector_results=request.collector_results,
        verdict=request.verdict,
        risk_score=request.risk_score,
    )


@router.get("/stats", response_model=SOCStatsResponse)
def get_soc_stats(
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get Enterprise SOC system statistics."""
    return soc.get_stats()


# ═════════════════════════════════════════════════════════════════
#  IOC MANAGEMENT
# ═════════════════════════════════════════════════════════════════


@router.post("/iocs", response_model=IOCResponse)
def add_ioc(
    request: IOCAddRequest,
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Add a new IOC to the repository."""
    try:
        ioc_type = IOCType(request.ioc_type)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Invalid IOC type: {request.ioc_type}")

    severity = None
    if request.severity:
        try:
            severity = IOCSeverity(request.severity)
        except ValueError:
            raise HTTPException(status_code=400, detail=f"Invalid severity: {request.severity}")

    ioc = soc.add_ioc(
        ioc_type=ioc_type,
        value=request.value,
        confidence=request.confidence,
        severity=severity,
        source=request.source,
        tags=request.tags,
        description=request.description,
    )
    return ioc.to_dict()


@router.get("/iocs", response_model=List[IOCResponse])
def search_iocs(
    query: str = Query("", description="Search query"),
    ioc_type: Optional[str] = Query(None, description="Filter by IOC type"),
    severity: Optional[str] = Query(None, description="Filter by severity"),
    min_confidence: float = Query(0.0, ge=0, le=1),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> List[Dict[str, Any]]:
    """Search IOCs with filters and pagination."""
    ioc_type_enum = IOCType(ioc_type) if ioc_type else None
    severity_enum = IOCSeverity(severity) if severity else None

    iocs = soc.search_iocs(
        query=query,
        ioc_type=ioc_type_enum,
        severity=severity_enum,
        min_confidence=min_confidence,
        page=page,
        page_size=page_size,
    )
    return [i.to_dict() for i in iocs]


@router.get("/iocs/{ioc_id}", response_model=IOCResponse)
def get_ioc(
    ioc_id: str = Path(..., description="IOC ID"),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get a specific IOC by ID."""
    ioc = soc.ioc_repo.get_ioc(ioc_id)
    if not ioc:
        raise HTTPException(status_code=404, detail="IOC not found")
    return ioc.to_dict()


@router.delete("/iocs/{ioc_id}")
def delete_ioc(
    ioc_id: str = Path(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Delete an IOC from the repository."""
    deleted = soc.ioc_repo.delete_ioc(ioc_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="IOC not found")
    return {"deleted": True, "ioc_id": ioc_id}


@router.get("/iocs/stats", response_model=IOCStatsResponse)
def get_ioc_stats(
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get IOC repository statistics."""
    return soc.get_ioc_stats()


@router.post("/iocs/correlate", response_model=IOCCorrelationResponse)
def correlate_iocs(
    domain: str = Body(...),
    collector_results: Dict[str, Any] = Body(default_factory=dict),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Correlate a scan against all stored IOCs."""
    result = soc.ioc_correlation.correlate_scan(domain, collector_results)
    return result.to_dict()


# ═════════════════════════════════════════════════════════════════
#  THREAT HUNTING
# ═════════════════════════════════════════════════════════════════


@router.post("/hunt", response_model=HuntingResultResponse)
def execute_hunt(
    request: HuntingQueryRequest,
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Execute a threat hunting query."""
    query = HuntingQuery(
        raw_query=request.raw_query,
        query_type=request.query_type,
        filters=request.filters,
        boolean_expression=request.boolean_expression,
        time_filter_hours=request.time_filter_hours,
        max_results=request.max_results,
        include_graph=request.include_graph,
        graph_depth=request.graph_depth,
        page=request.page,
        page_size=request.page_size,
    )
    result = soc.execute_hunt(query)
    return result.to_dict()


@router.post("/hunt/parse")
def parse_hunt_query(
    text: str = Body(..., embed=True),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Parse a natural language threat hunting query."""
    query = soc.parse_hunt_query(text)
    return query.to_dict()


@router.post("/hunt/save", response_model=SavedHuntResponse)
def save_hunt(
    request: SaveHuntRequest,
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Save a threat hunting query for reuse."""
    hunt_query = HuntingQuery(
        raw_query=request.query.raw_query,
        query_type=request.query.query_type,
        filters=request.query.filters,
        boolean_expression=request.query.boolean_expression,
        time_filter_hours=request.query.time_filter_hours,
        page=request.query.page,
        page_size=request.query.page_size,
    )
    hunt = soc.hunting_engine.save_hunt(
        name=request.name,
        description=request.description,
        query=hunt_query,
        analyst=request.created_by,
        tags=request.tags,
    )
    return hunt.to_dict()


@router.get("/hunt/saved", response_model=List[SavedHuntResponse])
def list_saved_hunts(
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> List[Dict[str, Any]]:
    """List all saved threat hunting queries."""
    return [h.to_dict() for h in soc.list_saved_hunts()]


# ═════════════════════════════════════════════════════════════════
#  CASE MANAGEMENT
# ═════════════════════════════════════════════════════════════════


@router.post("/cases", response_model=CaseResponse)
def create_case(
    request: CaseCreateRequest,
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Create a new investigation case."""
    try:
        priority = CasePriority(request.priority)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Invalid priority: {request.priority}")

    case = soc.create_case(
        title=request.title,
        description=request.description,
        priority=priority,
        owner=request.owner,
        analysts=request.analysts,
        tags=request.tags,
        domains=request.domains,
    )
    return case.to_dict()


@router.get("/cases", response_model=List[CaseResponse])
def list_cases(
    status: Optional[str] = Query(None),
    priority: Optional[str] = Query(None),
    owner: Optional[str] = Query(None),
    domain: Optional[str] = Query(None),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> List[Dict[str, Any]]:
    """List investigation cases with filters."""
    status_enum = CaseStatus(status) if status else None
    priority_enum = CasePriority(priority) if priority else None

    cases = soc.case_engine.list_cases(
        status=status_enum,
        priority=priority_enum,
        owner=owner,
        domain=domain,
        page=page,
        page_size=page_size,
    )
    return [c.to_dict() for c in cases]


@router.get("/cases/{case_id}", response_model=CaseResponse)
def get_case(
    case_id: str = Path(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get a specific investigation case."""
    case = soc.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return case.to_dict()


@router.put("/cases/{case_id}", response_model=CaseResponse)
def update_case(
    request: CaseUpdateRequest,
    case_id: str = Path(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Update an investigation case."""
    priority = CasePriority(request.priority) if request.priority else None
    status = CaseStatus(request.status) if request.status else None
    case = soc.case_engine.update_case(
        case_id, title=request.title, description=request.description,
        priority=priority,
    )
    if status:
        case = soc.case_engine.change_status(case_id, status)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return case.to_dict()


@router.delete("/cases/{case_id}")
def delete_case(
    case_id: str = Path(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Delete an investigation case."""
    deleted = soc.case_engine.delete_case(case_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Case not found")
    return {"deleted": True, "case_id": case_id}


@router.post("/cases/{case_id}/status")
def change_case_status(
    new_status: str = Body(..., embed=True),
    reason: str = Body("", embed=True),
    case_id: str = Path(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Change case status (open, assigned, in_progress, escalated, resolved, closed, archived)."""
    try:
        status = CaseStatus(new_status)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Invalid status: {new_status}")
    case = soc.case_engine.change_status(case_id, status, reason=reason)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return case.to_dict()


@router.post("/cases/{case_id}/assign")
def assign_case(
    owner: str = Body(...),
    analysts: Optional[List[str]] = Body(None),
    case_id: str = Path(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Assign a case to an analyst."""
    case = soc.case_engine.assign_case(case_id, owner, analysts)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return case.to_dict()


@router.post("/cases/{case_id}/notes")
def add_case_note(
    request: CaseNoteRequest,
    case_id: str = Path(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Add a note to a case."""
    note = soc.case_engine.add_note(
        case_id, request.content, request.author, request.is_private,
    )
    if not note:
        raise HTTPException(status_code=404, detail="Case not found")
    return note.to_dict()


@router.post("/cases/{case_id}/tasks")
def add_case_task(
    request: CaseTaskRequest,
    case_id: str = Path(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Add a task to a case."""
    try:
        priority = CasePriority(request.priority)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Invalid priority: {request.priority}")
    task = soc.case_engine.add_task(
        case_id, request.title, request.description,
        request.assigned_to, priority,
    )
    if not task:
        raise HTTPException(status_code=404, detail="Case not found")
    return task.to_dict()


@router.post("/cases/{case_id}/tasks/{task_id}/complete")
def complete_case_task(
    case_id: str = Path(...),
    task_id: str = Path(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Mark a case task as completed."""
    completed = soc.case_engine.complete_task(case_id, task_id)
    if not completed:
        raise HTTPException(status_code=404, detail="Task or case not found")
    return {"completed": True, "task_id": task_id}


@router.post("/cases/{case_id}/evidence")
def add_case_evidence(
    evidence_type: str = Body(...),
    value: str = Body(...),
    description: str = Body(""),
    source: str = Body(""),
    case_id: str = Path(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Add evidence to a case."""
    ev = soc.case_engine.add_evidence(
        case_id, evidence_type, value, description, source,
    )
    if not ev:
        raise HTTPException(status_code=404, detail="Case not found")
    return ev.to_dict()


@router.post("/cases/{case_id}/link")
def link_to_case(
    request: CaseLinkRequest,
    case_id: str = Path(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Link an IOC, threat actor, or campaign to a case."""
    if request.target_type == "ioc":
        result = soc.case_engine.link_ioc(case_id, request.target_id)
    elif request.target_type == "threat_actor":
        result = soc.case_engine.link_threat_actor(case_id, request.target_id)
    elif request.target_type == "campaign":
        result = soc.case_engine.link_campaign(case_id, request.target_id)
    elif request.target_type == "domain":
        result = soc.case_engine.link_domain(case_id, request.target_id)
    else:
        raise HTTPException(status_code=400, detail=f"Invalid target type: {request.target_type}")

    if not result:
        raise HTTPException(status_code=404, detail="Case not found")
    return {"linked": True, "target_id": request.target_id, "target_type": request.target_type}


@router.get("/cases/stats", response_model=CaseStatsResponse)
def get_case_stats(
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get case management statistics."""
    return soc.get_case_stats()


# ═════════════════════════════════════════════════════════════════
#  ALERT MANAGEMENT
# ═════════════════════════════════════════════════════════════════


@router.get("/alerts", response_model=List[AlertResponse])
def list_alerts(
    status: Optional[str] = Query(None),
    priority: Optional[str] = Query(None),
    source: Optional[str] = Query(None),
    domain: Optional[str] = Query(None),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> List[Dict[str, Any]]:
    """List alerts with filters and pagination."""
    from src.services.enterprise_soc.alert_engine import AlertPriority, AlertSource

    priority_enum = AlertPriority(priority) if priority else None
    source_enum = AlertSource(source) if source else None

    alerts = soc.alert_engine.search_alerts(
        status=status,
        priority=priority_enum,
        source=source_enum,
        domain=domain,
        page=page,
        page_size=page_size,
    )
    return [a.to_dict() for a in alerts]


@router.get("/alerts/{alert_id}", response_model=AlertResponse)
def get_alert(
    alert_id: str = Path(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get a specific alert by ID."""
    alert = soc.alert_engine.get_alert(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert.to_dict()


@router.post("/alerts/{alert_id}/acknowledge")
def acknowledge_alert(
    request: AcknowledgeAlertRequest,
    alert_id: str = Path(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Acknowledge an alert."""
    alert = soc.acknowledge_alert(alert_id, request.analyst)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"acknowledged": True, "alert_id": alert_id, "by": request.analyst}


@router.post("/alerts/{alert_id}/resolve")
def resolve_alert(
    analyst: str = Body(...),
    notes: str = Body(""),
    alert_id: str = Path(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Resolve an alert."""
    alert = soc.resolve_alert(alert_id, analyst, notes)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"resolved": True, "alert_id": alert_id, "by": analyst}


@router.get("/alerts/counts", response_model=AlertCountsResponse)
def get_alert_counts(
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get alert counts by status, priority, and source."""
    return soc.get_alert_counts()


# ═════════════════════════════════════════════════════════════════
#  DASHBOARD & REPORTS
# ═════════════════════════════════════════════════════════════════


@router.get("/dashboard", response_model=DashboardResponse)
def get_dashboard(
    period_hours: int = Query(24, ge=1, le=168),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get SOC dashboard metrics."""
    dashboard = soc.get_dashboard(period_hours)
    return dashboard.to_dict()


@router.get("/reports/{report_type}", response_model=ReportResponse)
def generate_report(
    report_type: str = Path(..., description="Report type: daily, ioc, executive"),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Generate a SOC report by type."""
    report = soc.generate_report(report_type)
    return {
        "report_type": f"SOC {report_type.title()} Report",
        "generated_at": report.get("generated_at", ""),
        "data": report,
    }


# ═════════════════════════════════════════════════════════════════
#  TIMELINE
# ═════════════════════════════════════════════════════════════════


@router.get("/timeline", response_model=List[TimelineEventResponse])
def get_timeline(
    event_type: Optional[str] = Query(None),
    hours_back: int = Query(168, ge=1, le=8760),
    min_severity: str = Query("info"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> List[Dict[str, Any]]:
    """Get intelligence timeline events."""
    query = TimelineQuery(
        event_types=[event_type] if event_type else None,
        hours_back=hours_back,
        min_severity=min_severity,
        page=page,
        page_size=page_size,
    )
    return soc.get_timeline_events(query)


@router.get("/timeline/{domain}", response_model=List[TimelineEventResponse])
def get_domain_timeline(
    domain: str = Path(...),
    hours_back: int = Query(168, ge=1, le=8760),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> List[Dict[str, Any]]:
    """Get timeline events for a specific domain."""
    return soc.get_domain_timeline(domain, hours_back)


# ═════════════════════════════════════════════════════════════════
#  PLAYBOOKS
# ═════════════════════════════════════════════════════════════════


@router.get("/playbooks")
def list_playbooks(
    trigger: Optional[str] = Query(None),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> List[Dict[str, Any]]:
    """List available playbooks."""
    trigger_enum = PlaybookTrigger(trigger) if trigger else None
    playbooks = soc.list_playbooks(trigger=trigger_enum)
    return [p.to_dict() for p in playbooks]


@router.post("/playbooks/execute", response_model=PlaybookExecutionResponse)
def execute_playbook(
    request: PlaybookExecutionRequest,
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Execute a playbook."""
    try:
        trigger = PlaybookTrigger(request.trigger)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Invalid trigger: {request.trigger}")

    execution = soc.execute_playbook(
        playbook_id=request.playbook_id,
        trigger=trigger,
        target_domain=request.target_domain,
        alert_id=request.alert_id,
        case_id=request.case_id,
        triggered_by=request.triggered_by,
    )
    if not execution:
        raise HTTPException(status_code=404, detail="Playbook not found or disabled")
    return execution.to_dict()


# ═════════════════════════════════════════════════════════════════
#  GRAPH EXPLORER
# ═════════════════════════════════════════════════════════════════


@router.post("/graph/explore", response_model=GraphExplorerResponse)
def explore_graph(
    request: GraphExplorerRequest,
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Explore the threat intelligence graph."""
    layout = GraphLayout.FORCE_DIRECTED
    try:
        layout = GraphLayout(request.layout)
    except ValueError:
        pass

    query = ExplorerQuery(
        graph_type=request.graph_type,
        center_entity_id=request.center_entity_id,
        center_entity_type=request.center_entity_type,
        depth=request.depth,
        max_nodes=request.max_nodes,
        layout=layout,
        filters=request.filters,
        include_evidence=request.include_evidence,
    )
    result = soc.explore_graph(query)
    return result.to_dict()


# ═════════════════════════════════════════════════════════════════
#  AI SECURITY ASSISTANT
# ═════════════════════════════════════════════════════════════════


@router.post("/assistant/ask", response_model=AssistantResponseSchema)
def ask_assistant(
    request: AssistantRequest,
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Ask the AI Security Assistant a question."""
    ALL_QUERY_TYPES = {
        "summarize", "suggest_hunts", "anomalies", "executive_summary",
        "search_ioc", "search_alerts", "search_cases",
        "analyze_domain", "get_timeline", "generate_report",
    }
    if request.query_type not in ALL_QUERY_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid query type: {request.query_type}. Valid: {sorted(ALL_QUERY_TYPES)}",
        )

    response = soc.ask_assistant(
        query_type=request.query_type,
        domain=request.domain,
        collector_results=request.collector_results,
        ioc_matches=request.ioc_matches,
        threat_actor_info=request.threat_actor_info,
        campaign_info=request.campaign_info,
    )
    return response.to_dict()


# ═════════════════════════════════════════════════════════════════
#  SECURITY & AUDIT
# ═════════════════════════════════════════════════════════════════


@router.get("/security", response_model=SecurityReportResponse)
def get_security_report(
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get SOC security report with integrity status."""
    return soc.get_security_report()


@router.get("/audit", response_model=List[AuditEntryResponse])
def get_audit_log(
    limit: int = Query(100, ge=1, le=1000),
    action: Optional[str] = Query(None),
    actor: Optional[str] = Query(None),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> List[Dict[str, Any]]:
    """Get SOC audit trail entries."""
    entries = soc.get_audit_log(limit=limit, action=action, actor=actor)
    return [e.to_dict() for e in entries]


# ═════════════════════════════════════════════════════════════════
#  PERFORMANCE & MAINTENANCE
# ═════════════════════════════════════════════════════════════════


@router.get("/performance")
def get_performance(
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get SOC performance statistics."""
    return soc.get_performance().to_dict()


@router.post("/maintenance")
def run_maintenance(
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Run SOC maintenance tasks (cleanup, cache, etc.)."""
    return soc.run_maintenance()


# ═════════════════════════════════════════════════════════════════
#  AUTONOMOUS SOC AGENT
# ═════════════════════════════════════════════════════════════════


@router.get("/agent/status", response_model=AgentStatusResponse)
def get_agent_status(
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get Autonomous SOC Agent status."""
    return soc.agent.get_status()


@router.get("/agent/decisions", response_model=AgentDecisionListResponse)
def get_agent_decisions(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    event_type: Optional[str] = Query(None, description="Filter by event type"),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get Autonomous SOC Agent decision history."""
    return soc.agent.get_decisions(
        page=page, page_size=page_size, event_type=event_type,
    )


@router.get("/agent/decisions/recent", response_model=List[AgentDecisionResponse])
def get_recent_agent_decisions(
    limit: int = Query(20, ge=1, le=100),
    min_priority: Optional[str] = Query(None, description="Minimum priority: low, medium, high, critical"),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> List[Dict[str, Any]]:
    """Get recent agent decisions from memory cache."""
    return soc.agent.get_recent_decisions(
        limit=limit, min_priority=min_priority,
    )


@router.post("/agent/trigger/{event_id}", response_model=AgentTriggerResponse)
def trigger_agent_evaluation(
    event_id: str = Path(...),
    event_type: str = Body(..., embed=True),
    event_data: Dict[str, Any] = Body(default_factory=dict, embed=True),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Manually trigger agent evaluation for a specific event."""
    decision = soc.agent.trigger_evaluation(
        event_id=event_id,
        event_type=event_type,
        event_data=event_data,
    )
    return {
        "triggered": True,
        "decision_id": decision.decision_id,
        "event_id": event_id,
        "priority": decision.priority.value,
        "action": decision.recommended_action.value,
        "reasoning": decision.reasoning,
    }


@router.post("/agent/decisions/{decision_id}/feedback")
def provide_agent_feedback(
    decision_id: str = Path(...),
    request: AgentFeedbackRequest = Body(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Provide feedback on an agent decision."""
    success = soc.agent.provide_feedback(
        decision_id=decision_id,
        feedback=request.feedback,
        analyst=request.analyst,
    )
    if not success:
        raise HTTPException(status_code=404, detail="Decision not found")
    return {"success": True, "decision_id": decision_id}


# ═════════════════════════════════════════════════════════════════
#  INVESTIGATION PIPELINE
# ═════════════════════════════════════════════════════════════════


@router.get("/agent/investigations", response_model=InvestigationListResponse)
def list_investigations(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    status: Optional[str] = Query(None, description="Filter by status: pending, in_progress, completed, failed"),
    min_risk: Optional[float] = Query(None, ge=0, le=100, description="Minimum risk score filter"),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """List all investigations with pagination and optional filters."""
    if hasattr(soc, 'investigation_engine') and soc.investigation_engine:
        return soc.investigation_engine.get_investigations(
            page=page, page_size=page_size, status=status, min_risk=min_risk,
        )
    return {"total": 0, "page": page, "page_size": page_size, "total_pages": 1, "investigations": []}


@router.get("/agent/investigations/{investigation_id}", response_model=InvestigationDetailResponse)
def get_investigation(
    investigation_id: str = Path(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get detailed investigation report."""
    if not hasattr(soc, 'investigation_engine') or not soc.investigation_engine:
        raise HTTPException(status_code=404, detail="Investigation engine not available")
    report = soc.investigation_engine.get_investigation(investigation_id)
    if not report:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return report.to_dict()


@router.post("/agent/investigate/{event_id}", response_model=InvestigationTriggerResponse)
def trigger_investigation(
    event_id: str = Path(...),
    event_type: str = Body(..., embed=True),
    event_data: Dict[str, Any] = Body(default_factory=dict, embed=True),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Manually trigger a full investigation for an event."""
    if not hasattr(soc, 'investigation_engine') or not soc.investigation_engine:
        raise HTTPException(status_code=503, detail="Investigation engine not initialized")

    # First evaluate with the triager to get a decision
    decision = soc.agent.trigger_evaluation(
        event_id=event_id,
        event_type=event_type,
        event_data=event_data,
    )

    # Then run the full investigation pipeline
    report = soc.investigation_engine.investigate(
        decision=decision,
        event_data=event_data,
    )

    return {
        "investigation_id": report.investigation_id,
        "status": report.status.value,
        "risk_score": report.risk_score,
        "summary_short": report.summary_short,
        "root_cause": report.root_cause.root_cause.value if report.root_cause else "unknown",
        "case_id": report.case_id,
    }


@router.get("/agent/investigations/{investigation_id}/attack-path", response_model=AttackPathGraphResponse)
def get_investigation_attack_path(
    investigation_id: str = Path(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get attack path graph visualization for an investigation."""
    if not hasattr(soc, 'investigation_engine') or not soc.investigation_engine:
        raise HTTPException(status_code=404, detail="Investigation engine not available")
    return soc.investigation_engine.get_attack_path_graph(investigation_id)


# ═════════════════════════════════════════════════════════════════
#  AI REASONING ENGINE
# ═════════════════════════════════════════════════════════════════


@router.get("/agent/reasoning/{investigation_id}", response_model=SecurityReasoningResponse)
def get_ai_reasoning(
    investigation_id: str = Path(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get AI reasoning analysis for an investigation."""
    if not hasattr(soc, 'reasoning_engine') or not soc.reasoning_engine:
        raise HTTPException(status_code=503, detail="AI reasoning engine not initialized")

    # Check if reasoning already exists
    existing = soc.reasoning_engine.get_reasoning_by_investigation(investigation_id)
    if existing:
        return existing.to_dict()

    raise HTTPException(
        status_code=404,
        detail="No AI reasoning found for this investigation. Use POST /api/soc/agent/reasoning/analyze/{investigation_id} to generate it.",
    )


@router.post("/agent/reasoning/analyze/{investigation_id}", response_model=SecurityReasoningResponse)
def analyze_investigation(
    investigation_id: str = Path(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Manually trigger AI reasoning for an investigation."""
    if not hasattr(soc, 'reasoning_engine') or not soc.reasoning_engine:
        raise HTTPException(status_code=503, detail="AI reasoning engine not initialized")
    if not hasattr(soc, 'investigation_engine') or not soc.investigation_engine:
        raise HTTPException(status_code=503, detail="Investigation engine not initialized")

    report = soc.investigation_engine.get_investigation(investigation_id)
    if not report:
        raise HTTPException(status_code=404, detail="Investigation not found")

    reasoning_report = soc.reasoning_engine.reason(report)
    return reasoning_report.to_dict()


@router.get("/agent/recommendations/{reasoning_id}", response_model=RecommendationListResponse)
def get_recommendations(
    reasoning_id: str = Path(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get recommendations from an AI reasoning report."""
    if not hasattr(soc, 'reasoning_engine') or not soc.reasoning_engine:
        raise HTTPException(status_code=503, detail="AI reasoning engine not initialized")

    recommendations = soc.reasoning_engine.get_recommendations(reasoning_id)
    return {"recommendations": recommendations, "total": len(recommendations)}


# ═════════════════════════════════════════════════════════════════
#  SOAR AUTOMATED RESPONSE — Phase 12.4
# ═════════════════════════════════════════════════════════════════


@router.post("/agent/respond/{reasoning_id}", response_model=ResponsePlanResponse)
def generate_response_plan(
    reasoning_id: str = Path(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """
    Generate and execute a complete response plan from AI reasoning.

    Pipeline: Plan → Validate → Approve → Execute → Report
    """
    if not hasattr(soc, 'response_engine') or not soc.response_engine:
        raise HTTPException(status_code=503, detail="Response engine not initialized")
    if not hasattr(soc, 'reasoning_engine') or not soc.reasoning_engine:
        raise HTTPException(status_code=503, detail="AI reasoning engine not initialized")

    # Retrieve the reasoning report
    reasoning_report = soc.reasoning_engine.get_reasoning(reasoning_id)
    if not reasoning_report:
        raise HTTPException(status_code=404, detail=f"Reasoning report {reasoning_id} not found")

    # Run the full response pipeline
    result = soc.response_engine.respond(reasoning_report)
    return result


@router.get("/agent/responses", response_model=ResponseListResponse)
def list_response_plans(
    status: Optional[str] = Query(None, description="Filter by status"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """List all response plans."""
    if not hasattr(soc, 'response_engine') or not soc.response_engine:
        return {"total": 0, "page": page, "page_size": page_size, "total_pages": 1, "responses": []}

    plans = soc.response_engine.list_plans(status=status, limit=page_size)
    return {
        "total": len(plans),
        "page": page,
        "page_size": page_size,
        "total_pages": max(1, (len(plans) + page_size - 1) // page_size),
        "responses": plans,
    }


@router.get("/agent/responses/{response_id}", response_model=ResponseDetailResponse)
def get_response_plan(
    response_id: str = Path(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get detailed response plan with execution status."""
    if not hasattr(soc, 'response_engine') or not soc.response_engine:
        raise HTTPException(status_code=503, detail="Response engine not initialized")

    report = soc.response_engine.get_response_report(response_id)
    if not report:
        raise HTTPException(status_code=404, detail="Response plan not found")
    return report


@router.post("/agent/responses/{response_id}/approve")
def approve_response_actions(
    response_id: str = Path(...),
    request: ApproveRequest = Body(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Approve pending actions in a response plan."""
    if not hasattr(soc, 'response_engine') or not soc.response_engine:
        raise HTTPException(status_code=503, detail="Response engine not initialized")

    plan = soc.response_engine.memory.get_plan(response_id)
    if not plan:
        raise HTTPException(status_code=404, detail="Response plan not found")

    action_ids = request.action_ids or [a.id for a in plan.actions]
    records = []

    for action_id in action_ids:
        record = soc.response_engine.approve_action(
            plan_id=response_id,
            action_id=action_id,
            approver_role=request.approver_role,
            reason=request.reason,
        )
        if record:
            records.append(record.to_dict())

    return {
        "approved": len([r for r in records if r['decision'] == 'approved']),
        "rejected": len([r for r in records if r['decision'] == 'rejected']),
        "records": records,
        "plan_status": plan.status,
    }


@router.post("/agent/responses/{response_id}/rollback")
def rollback_response_plan(
    response_id: str = Path(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Rollback all (or specific) executed actions in a response plan."""
    if not hasattr(soc, 'response_engine') or not soc.response_engine:
        raise HTTPException(status_code=503, detail="Response engine not initialized")

    rollback_actions = soc.response_engine.rollback_plan(response_id)
    return {
        "rolled_back": len(rollback_actions),
        "rollback_actions": [a.to_dict() for a in rollback_actions],
        "message": f"Rolled back {len(rollback_actions)} actions",
    }


# ═════════════════════════════════════════════════════════════════
#  SECURITY CONNECTOR MANAGEMENT — Phase 12.5
# ═════════════════════════════════════════════════════════════════


@router.get("/security-connectors", response_model=List[SecurityConnectorStatusResponse])
def list_security_connectors(
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> List[Dict[str, Any]]:
    """List all registered security tool connectors."""
    return soc.security_connector_registry.list_connectors()


@router.get("/security-connectors/summary", response_model=SecurityConnectorsSummaryResponse)
def get_security_connectors_summary(
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get summary of all registered security connectors."""
    return soc.get_security_connectors_summary()


@router.get("/security-connectors/{name}", response_model=SecurityConnectorDetailResponse)
def get_security_connector_status(
    name: str = Path(..., description="Connector name (e.g., cloudflare, crowdstrike)"),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get detailed status for a specific security connector."""
    status = soc.get_security_connector_status(name)
    if not status:
        raise HTTPException(status_code=404, detail=f"Connector '{name}' not found")
    return status


@router.post("/security-connectors/{name}/enable")
def enable_security_connector(
    name: str = Path(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Enable a security connector."""
    success = soc.enable_security_connector(name)
    if not success:
        raise HTTPException(status_code=404, detail=f"Connector '{name}' not found")
    return {"enabled": True, "connector": name}


@router.post("/security-connectors/{name}/disable")
def disable_security_connector(
    name: str = Path(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Disable a security connector."""
    success = soc.disable_security_connector(name)
    if not success:
        raise HTTPException(status_code=404, detail=f"Connector '{name}' not found")
    return {"disabled": True, "connector": name}


@router.post("/security-connectors/{name}/credentials", status_code=201)
def configure_security_connector_credentials(
    name: str = Path(...),
    request: SecurityConnectorConfigRequest = Body(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Configure credentials for a security connector."""
    if not soc.security_connector_registry.is_registered(name):
        raise HTTPException(status_code=404, detail=f"Connector '{name}' not found")

    from src.services.enterprise_soc.security_connectors.credential_manager import (
        credential_manager,
    )
    credential_manager.initialize()

    # Collect credentials from request
    creds = {}
    for field in ["api_key", "api_token", "client_id", "client_secret",
                   "host", "zone_id", "tenant_id", "email", "account_id", "base_url"]:
        value = getattr(request, field, None)
        if value:
            creds[field] = value
    creds.update(request.extra)

    credential_manager.store_credentials(name, creds)
    return {"configured": True, "connector": name, "credential_fields": list(creds.keys())}


@router.post("/security-connectors/{name}/health", response_model=SecurityConnectorHealthResponse)
async def check_security_connector_health(
    name: str = Path(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Run a health check on a specific security connector."""
    result = await soc.security_connector_registry.health_check(name)
    return result.to_dict()


@router.post("/security-connectors/initialize-all")
def initialize_all_security_connectors(
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Initialize and attempt to authenticate all security connectors."""
    import asyncio
    results = asyncio.run(soc.initialize_security_connectors())
    return {
        "initialized": True,
        "results": {
            name: "authenticated" if ok else "failed"
            for name, ok in results.items()
        },
        "total": len(results),
        "authenticated": sum(1 for ok in results.values() if ok),
    }


@router.post("/security-connectors/execute", response_model=SecurityConnectorActionResponse)
async def execute_security_connector_action(
    request: SecurityConnectorActionRequest = Body(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Execute an action through a specific security connector."""
    from src.services.enterprise_soc.security_connectors.connector_models import (
        ConnectorAction,
    )
    try:
        action = ConnectorAction(request.action)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Invalid action: {request.action}")

    result = await soc.security_connector_registry.execute_action(
        connector_name=request.connector_name,
        action=action,
        target=request.target,
        parameters=request.parameters,
    )
    return result.to_dict()
