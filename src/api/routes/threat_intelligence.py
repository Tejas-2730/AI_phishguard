"""
PhishGuard AI – Global Threat Intelligence API Routes
=======================================================
FastAPI routes exposing all Phase 9 functionality.

Endpoints:
  POST   /api/threat/intel/ingest
  GET    /api/threat/intel/stats

  GET    /api/threat/intel/threat-actors
  GET    /api/threat/intel/threat-actors/{actor_id}
  POST   /api/threat/intel/investigation

  GET    /api/threat/intel/campaigns
  GET    /api/threat/intel/clusters
  GET    /api/threat/intel/fingerprints
  GET    /api/threat/intel/fingerprints/{domain}

  POST   /api/threat/intel/attribution
  POST   /api/threat/intel/ttps
  POST   /api/threat/intel/kill-chain

  GET    /api/threat/intel/recommendations/{domain}
  GET    /api/threat/intel/recommendations/high-priority

  GET    /api/threat/intel/graph
  GET    /api/threat/intel/graph/actor-network
  GET    /api/threat/intel/graph/clusters

  GET    /api/threat/intel/reports/threat-intel
  GET    /api/threat/intel/reports/executive
  GET    /api/threat/intel/reports/soc/{domain}
  GET    /api/threat/intel/reports/campaign
  GET    /api/threat/intel/reports/actors
  GET    /api/threat/intel/reports/infrastructure

  GET    /api/threat/intel/security/integrity
  GET    /api/threat/intel/security/audit
  GET    /api/threat/intel/security/report

  GET    /api/threat/intel/performance
  POST   /api/threat/intel/maintenance
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Path, Query

from src.api.dependencies_threat import get_global_threat_service
from src.api.schemas_threat import (
    InvestigationQueryRequest,
    AttributionRequest,
    TTPMappingRequest,
    ThreatIntelIngestResponse,
    ThreatIntelStatsResponse,
    ThreatActorResponse,
    InvestigationResultResponse,
    ClusterResponse,
    FingerprintResponse,
    AttributionResponse,
    TTPMappingResponse,
    KillChainResponse,
    IntelligenceRecommendationResponse,
    ThreatGraphResponse,
    IntegrityCheckResponse,
    SecurityReportResponse,
    ThreatIntelReportResponse,
    ExecutiveReportResponse,
    SOCReportResponse,
    PerformanceStatsResponse,
    AuditEntryResponse,
)
from src.services.global_threat_intelligence import GlobalThreatIntelligenceService
from src.services.global_threat_intelligence.investigation_api import InvestigationQuery

router = APIRouter(prefix="/api/threat/intel", tags=["Global Threat Intelligence"])


# ═════════════════════════════════════════════════════════════════
#  CORE OPERATIONS
# ═════════════════════════════════════════════════════════════════


@router.post("/ingest", response_model=ThreatIntelIngestResponse)
def ingest_scan(
    domain: str = Body(..., description="Domain to analyze"),
    collector_results: Dict[str, Any] = Body(default_factory=dict, description="Collector outputs"),
    verdict: str = Body("unknown", description="Scan verdict"),
    threat: GlobalThreatIntelligenceService = Depends(get_global_threat_service),
) -> Dict[str, Any]:
    """Ingest a scan into the Global Threat Intelligence Platform."""
    return threat.ingest_scan(domain, collector_results, verdict)


@router.get("/stats", response_model=ThreatIntelStatsResponse)
def get_threat_stats(
    threat: GlobalThreatIntelligenceService = Depends(get_global_threat_service),
) -> Dict[str, Any]:
    """Get Global Threat Intelligence system statistics."""
    return threat.get_stats()


# ═════════════════════════════════════════════════════════════════
#  THREAT ACTORS
# ═════════════════════════════════════════════════════════════════


@router.get("/threat-actors", response_model=List[ThreatActorResponse])
def list_threat_actors(
    search: Optional[str] = Query(None),
    risk_rating: Optional[str] = Query(None),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    threat: GlobalThreatIntelligenceService = Depends(get_global_threat_service),
) -> List[Dict[str, Any]]:
    """List all threat actors with optional filtering."""
    filters = {}
    if search:
        filters["search"] = search
    if risk_rating:
        filters["risk_rating"] = risk_rating

    query = InvestigationQuery(
        query_type="threat_actors",
        target="",
        filters=filters,
        page=page,
        page_size=page_size,
    )
    result = threat.query_threat_actors(query)
    return [r for r in result.results]


@router.get("/threat-actors/{actor_id}", response_model=ThreatActorResponse)
def get_threat_actor(
    actor_id: str = Path(..., description="Threat actor ID"),
    threat: GlobalThreatIntelligenceService = Depends(get_global_threat_service),
) -> Dict[str, Any]:
    """Get a specific threat actor by ID."""
    actor = threat.actor_engine.get_actor(actor_id)
    if not actor:
        raise HTTPException(status_code=404, detail="Threat actor not found")
    return actor.to_dict()


# ═════════════════════════════════════════════════════════════════
#  INVESTIGATION
# ═════════════════════════════════════════════════════════════════


@router.post("/investigation", response_model=InvestigationResultResponse)
def run_investigation(
    request: InvestigationQueryRequest,
    threat: GlobalThreatIntelligenceService = Depends(get_global_threat_service),
) -> Dict[str, Any]:
    """Run an investigation query across threat intelligence data."""
    query = InvestigationQuery(
        query_type=request.query_type,
        target=request.target,
        filters=request.filters,
        page=request.page,
        page_size=request.page_size,
        include_graph=request.include_graph,
        graph_depth=request.graph_depth,
    )

    dispatch = {
        "threat_actors": threat.query_threat_actors,
        "campaigns": threat.query_campaigns,
        "infrastructure": threat.query_infrastructure,
        "fingerprints": threat.query_fingerprints,
        "timeline": threat.query_timeline,
        "relationships": threat.query_relationships,
        "recommendations": threat.query_recommendations,
    }

    handler = dispatch.get(request.query_type)
    if not handler:
        raise HTTPException(status_code=400, detail=f"Unknown query type: {request.query_type}")

    result = handler(query)
    return {
        "query_type": request.query_type,
        "target": request.target,
        "found": result.found,
        "result_count": result.result_count,
        "results": result.results,
        "total_pages": result.total_pages,
        "current_page": result.current_page,
        "graph": result.graph,
    }


# ═════════════════════════════════════════════════════════════════
#  CAMPAIGNS & CLUSTERS
# ═════════════════════════════════════════════════════════════════


@router.get("/campaigns", response_model=List[ClusterResponse])
def list_campaigns(
    cluster_type: Optional[str] = Query(None),
    min_risk: Optional[float] = Query(None, ge=0, le=100),
    threat: GlobalThreatIntelligenceService = Depends(get_global_threat_service),
) -> List[Dict[str, Any]]:
    """List all detected campaign clusters."""
    filters = {}
    if cluster_type:
        filters["cluster_type"] = cluster_type
    if min_risk is not None:
        filters["min_risk"] = min_risk

    query = InvestigationQuery(query_type="campaigns", filters=filters, page_size=100)
    result = threat.query_campaigns(query)
    return result.results


@router.get("/clusters", response_model=List[ClusterResponse])
def list_clusters(
    threat: GlobalThreatIntelligenceService = Depends(get_global_threat_service),
) -> List[Dict[str, Any]]:
    """List all threat clusters."""
    clusters = threat.cluster_engine.get_all_clusters()
    return [c.to_dict() for c in clusters]


# ═════════════════════════════════════════════════════════════════
#  FINGERPRINTS
# ═════════════════════════════════════════════════════════════════


@router.get("/fingerprints", response_model=List[FingerprintResponse])
def list_fingerprints(
    threat: GlobalThreatIntelligenceService = Depends(get_global_threat_service),
) -> List[Dict[str, Any]]:
    """List all infrastructure fingerprints."""
    fps = threat.fingerprint_engine.get_all_fingerprints()
    return [fp.to_dict() for fp in fps]


@router.get("/fingerprints/{domain}", response_model=FingerprintResponse)
def get_fingerprint_for_domain(
    domain: str = Path(..., description="Domain to get fingerprint for"),
    threat: GlobalThreatIntelligenceService = Depends(get_global_threat_service),
) -> Dict[str, Any]:
    """Get infrastructure fingerprint for a domain."""
    fp = threat.fingerprint_engine.get_fingerprint_for_domain(domain)
    if not fp:
        raise HTTPException(status_code=404, detail="No fingerprint found for domain")
    return fp.to_dict()


# ═════════════════════════════════════════════════════════════════
#  ATTRIBUTION & TTP MAPPING
# ═════════════════════════════════════════════════════════════════


@router.post("/attribution", response_model=AttributionResponse)
def attribute_domain(
    request: AttributionRequest,
    threat: GlobalThreatIntelligenceService = Depends(get_global_threat_service),
) -> Dict[str, Any]:
    """Attribute a domain to likely threat actors."""
    result = threat.attribute_domain(request.domain, request.collector_results)
    return result.to_dict()


@router.post("/ttps", response_model=List[TTPMappingResponse])
def map_ttps(
    request: TTPMappingRequest,
    threat: GlobalThreatIntelligenceService = Depends(get_global_threat_service),
) -> List[Dict[str, Any]]:
    """Map scan results to MITRE ATT&CK techniques."""
    return threat.get_ttps(request.collector_results, request.verdict)


@router.post("/kill-chain", response_model=List[KillChainResponse])
def get_kill_chain(
    request: TTPMappingRequest,
    threat: GlobalThreatIntelligenceService = Depends(get_global_threat_service),
) -> List[Dict[str, Any]]:
    """Get kill chain analysis for scan results."""
    return threat.get_kill_chain(request.collector_results, request.verdict)


# ═════════════════════════════════════════════════════════════════
#  RECOMMENDATIONS
# ═════════════════════════════════════════════════════════════════


@router.get("/recommendations/{domain}", response_model=List[IntelligenceRecommendationResponse])
def get_recommendations(
    domain: str = Path(..., description="Domain to get recommendations for"),
    threat: GlobalThreatIntelligenceService = Depends(get_global_threat_service),
) -> List[Dict[str, Any]]:
    """Get intelligence recommendations for a domain."""
    return threat.get_recommendations(domain)


@router.get("/recommendations/high-priority", response_model=List[IntelligenceRecommendationResponse])
def get_high_priority_recommendations(
    threat: GlobalThreatIntelligenceService = Depends(get_global_threat_service),
) -> List[Dict[str, Any]]:
    """Get all high-priority intelligence recommendations."""
    return threat.get_high_priority_recommendations()


# ═════════════════════════════════════════════════════════════════
#  GRAPH VISUALIZATION
# ═════════════════════════════════════════════════════════════════


@router.get("/graph", response_model=ThreatGraphResponse)
def get_threat_graph(
    entity_id: Optional[str] = Query(None, description="Center entity ID"),
    depth: int = Query(2, ge=1, le=5),
    threat: GlobalThreatIntelligenceService = Depends(get_global_threat_service),
) -> Dict[str, Any]:
    """Get the global threat graph visualization (optionally centered on an entity)."""
    return threat.get_threat_graph(entity_id, depth)


@router.get("/graph/actor-network", response_model=ThreatGraphResponse)
def get_actor_network(
    threat: GlobalThreatIntelligenceService = Depends(get_global_threat_service),
) -> Dict[str, Any]:
    """Get threat actor network graph visualization."""
    return threat.get_actor_network()


@router.get("/graph/clusters", response_model=ThreatGraphResponse)
def get_cluster_graph(
    threat: GlobalThreatIntelligenceService = Depends(get_global_threat_service),
) -> Dict[str, Any]:
    """Get cluster explorer graph visualization."""
    return threat.get_cluster_explorer()


# ═════════════════════════════════════════════════════════════════
#  REPORTS
# ═════════════════════════════════════════════════════════════════


@router.get("/reports/threat-intel", response_model=ThreatIntelReportResponse)
def get_threat_intel_report(
    threat: GlobalThreatIntelligenceService = Depends(get_global_threat_service),
) -> Dict[str, Any]:
    """Generate comprehensive threat intelligence report."""
    return threat.generate_threat_intel_report()


@router.get("/reports/executive", response_model=ExecutiveReportResponse)
def get_executive_report(
    threat: GlobalThreatIntelligenceService = Depends(get_global_threat_service),
) -> Dict[str, Any]:
    """Generate executive-level threat summary."""
    return threat.generate_executive_report()


@router.get("/reports/soc/{domain}", response_model=SOCReportResponse)
def get_soc_report(
    domain: str = Path(..., description="Domain to investigate"),
    threat: GlobalThreatIntelligenceService = Depends(get_global_threat_service),
) -> Dict[str, Any]:
    """Generate SOC investigation report for a domain."""
    return threat.generate_soc_report(domain)


@router.get("/reports/campaign", response_model=ThreatIntelReportResponse)
def get_campaign_report(
    threat: GlobalThreatIntelligenceService = Depends(get_global_threat_service),
) -> Dict[str, Any]:
    """Generate campaign intelligence report."""
    return threat.generate_campaign_report()


@router.get("/reports/actors", response_model=ThreatIntelReportResponse)
def get_actors_report(
    threat: GlobalThreatIntelligenceService = Depends(get_global_threat_service),
) -> Dict[str, Any]:
    """Generate threat actor intelligence report."""
    return threat.generate_actor_report()


@router.get("/reports/infrastructure", response_model=ThreatIntelReportResponse)
def get_infrastructure_report(
    threat: GlobalThreatIntelligenceService = Depends(get_global_threat_service),
) -> Dict[str, Any]:
    """Generate infrastructure intelligence report."""
    return threat.generate_infrastructure_report()


# ═════════════════════════════════════════════════════════════════
#  SECURITY
# ═════════════════════════════════════════════════════════════════


@router.get("/security/integrity", response_model=IntegrityCheckResponse)
def check_integrity(
    threat: GlobalThreatIntelligenceService = Depends(get_global_threat_service),
) -> Dict[str, Any]:
    """Run graph integrity check."""
    return threat.check_integrity()


@router.get("/security/audit", response_model=List[AuditEntryResponse])
def get_audit_log(
    limit: int = Query(100, ge=1, le=1000),
    action: Optional[str] = Query(None),
    threat: GlobalThreatIntelligenceService = Depends(get_global_threat_service),
) -> List[Dict[str, Any]]:
    """Get audit log entries."""
    return threat.get_audit_log(limit, action)


@router.get("/security/report", response_model=SecurityReportResponse)
def get_security_report(
    threat: GlobalThreatIntelligenceService = Depends(get_global_threat_service),
) -> Dict[str, Any]:
    """Get security status report."""
    return threat.get_security_report()


# ═════════════════════════════════════════════════════════════════
#  PERFORMANCE
# ═════════════════════════════════════════════════════════════════


@router.get("/performance", response_model=PerformanceStatsResponse)
def get_performance(
    threat: GlobalThreatIntelligenceService = Depends(get_global_threat_service),
) -> Dict[str, Any]:
    """Get performance statistics."""
    return threat.get_performance_stats()


@router.post("/maintenance", response_model=Dict[str, Any])
def run_maintenance(
    threat: GlobalThreatIntelligenceService = Depends(get_global_threat_service),
) -> Dict[str, Any]:
    """Run background maintenance tasks."""
    return threat.run_maintenance()
