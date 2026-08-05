"""
PhishGuard AI – Campaign API Routes
=====================================
Phase 14: FastAPI endpoints for the AI Threat Campaign & Correlation Engine.

Endpoints:
  POST   /api/soc/campaign/build
  GET    /api/soc/campaign/{campaign_id}
  GET    /api/soc/campaign/list
  PUT    /api/soc/campaign/{campaign_id}
  DELETE /api/soc/campaign/{campaign_id}
  POST   /api/soc/campaign/merge
  GET    /api/soc/campaign/{campaign_id}/timeline
  GET    /api/soc/campaign/{campaign_id}/graph
  GET    /api/soc/campaign/{campaign_id}/report
  GET    /api/soc/campaign/{campaign_id}/infrastructure
  GET    /api/soc/campaign/{campaign_id}/victims
  GET    /api/soc/campaign/{campaign_id}/hunt
  GET    /api/soc/campaign/statistics
  GET    /api/soc/campaign/search
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Path, Query

from src.api.schemas_campaign import (
    CampaignBuildRequest,
    CampaignUpdateRequest,
    CampaignMergeRequest,
    CampaignResponse,
    CampaignListResponse,
    CampaignGraphResponse,
    CampaignTimelineResponse,
    CampaignInfrastructureResponse,
    CampaignVictimsResponse,
    CampaignHuntResponse,
    CampaignSearchResponse,
    CampaignReportResponse,
)
from src.api.dependencies_soc import get_soc_service
from src.services.enterprise_soc import EnterpriseSOCService

router = APIRouter(prefix="/api/soc/campaign", tags=["Campaign Intelligence"])


def get_campaign_engine(soc: EnterpriseSOCService = Depends(get_soc_service)):
    """Get the Campaign Engine from the SOC service."""
    if not hasattr(soc, 'campaign_engine') or soc.campaign_engine is None:
        raise HTTPException(status_code=503, detail="Campaign Engine not initialized")
    return soc.campaign_engine


@router.post("/build", response_model=CampaignResponse)
def build_campaign(
    request: CampaignBuildRequest,
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Build a campaign from a list of reports."""
    engine = get_campaign_engine(soc)

    # Collect reports from memory
    reports = []
    for rid in request.report_ids:
        # Try analyst agent memory first
        if hasattr(soc, 'ai_analyst') and soc.ai_analyst:
            report = soc.ai_analyst._get_report(rid)
            if report:
                reports.append(report)
                continue
        # Try investigation memory
        if hasattr(soc, 'investigation_engine') and soc.investigation_engine:
            inv = soc.investigation_engine.get_investigation(rid)
            if inv:
                reports.append(inv)

    if not reports:
        raise HTTPException(status_code=400, detail="No valid reports found for the given IDs")

    campaign = engine.build_campaign(
        reports=reports,
        name=request.name,
        description=request.description,
    )
    return campaign.to_dict()


@router.get("/{campaign_id}", response_model=CampaignResponse)
def get_campaign(
    campaign_id: str = Path(..., description="Campaign ID"),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get a campaign by ID."""
    engine = get_campaign_engine(soc)
    campaign = engine.get_campaign(campaign_id)
    if not campaign:
        raise HTTPException(status_code=404, detail=f"Campaign {campaign_id} not found")
    return campaign.to_dict()


@router.get("/list", response_model=CampaignListResponse)
def list_campaigns(
    status: Optional[str] = Query(None, description="Filter by status"),
    sort_by: str = Query("updated_at", description="Sort field"),
    limit: int = Query(50, description="Max results"),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """List all campaigns with optional filtering."""
    engine = get_campaign_engine(soc)
    campaigns = engine.list_campaigns(status=status, sort_by=sort_by, limit=limit)
    stats = engine.get_campaign_statistics()
    return {"campaigns": campaigns, "total": len(campaigns), "statistics": stats}


@router.put("/{campaign_id}", response_model=CampaignResponse)
def update_campaign(
    campaign_id: str = Path(..., description="Campaign ID"),
    request: CampaignUpdateRequest = Body(...),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Update a campaign."""
    engine = get_campaign_engine(soc)
    updates = request.model_dump(exclude_none=True)
    campaign = engine.update_campaign(campaign_id, updates)
    if not campaign:
        raise HTTPException(status_code=404, detail=f"Campaign {campaign_id} not found")
    return campaign.to_dict()


@router.delete("/{campaign_id}")
def delete_campaign(
    campaign_id: str = Path(..., description="Campaign ID"),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Delete a campaign."""
    engine = get_campaign_engine(soc)
    if not engine.delete_campaign(campaign_id):
        raise HTTPException(status_code=404, detail=f"Campaign {campaign_id} not found")
    return {"success": True, "message": f"Campaign {campaign_id} deleted"}


@router.post("/merge", response_model=CampaignResponse)
def merge_campaigns(
    request: CampaignMergeRequest,
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Merge multiple campaigns into one."""
    engine = get_campaign_engine(soc)
    campaign = engine.merge_campaigns(request.campaign_ids, name=request.name)
    if not campaign:
        raise HTTPException(status_code=400, detail="No valid campaigns to merge")
    return campaign.to_dict()


@router.get("/{campaign_id}/timeline", response_model=CampaignTimelineResponse)
def get_campaign_timeline(
    campaign_id: str = Path(..., description="Campaign ID"),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get campaign timeline events."""
    engine = get_campaign_engine(soc)
    events = engine.get_campaign_timeline(campaign_id)
    return {"events": events, "total_events": len(events)}


@router.get("/{campaign_id}/graph", response_model=CampaignGraphResponse)
def get_campaign_graph(
    campaign_id: str = Path(..., description="Campaign ID"),
    max_nodes: int = Query(100, description="Max graph nodes"),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get campaign graph visualization."""
    engine = get_campaign_engine(soc)
    graph = engine.get_campaign_graph(campaign_id, max_nodes=max_nodes)
    if not graph:
        raise HTTPException(status_code=404, detail=f"Campaign {campaign_id} not found")
    return graph


@router.get("/{campaign_id}/report", response_model=CampaignReportResponse)
def get_campaign_report(
    campaign_id: str = Path(..., description="Campaign ID"),
    report_type: str = Query("summary", description="Report type: summary, executive, threat_intel, actor, infrastructure, timeline"),
    format: str = Query("structured", description="Output format: structured, json, markdown"),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get a campaign report."""
    engine = get_campaign_engine(soc)
    result = engine.get_campaign_report(campaign_id, report_type=report_type, fmt=format)
    if isinstance(result, dict) and "error" in result:
        raise HTTPException(status_code=404, detail=result["error"])
    return {"report": result, "campaign_id": campaign_id}


@router.get("/{campaign_id}/infrastructure", response_model=CampaignInfrastructureResponse)
def get_campaign_infrastructure(
    campaign_id: str = Path(..., description="Campaign ID"),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get campaign infrastructure clusters."""
    engine = get_campaign_engine(soc)
    clusters = engine.get_campaign_infrastructure(campaign_id)
    return {"clusters": clusters, "total_clusters": len(clusters)}


@router.get("/{campaign_id}/victims", response_model=CampaignVictimsResponse)
def get_campaign_victims(
    campaign_id: str = Path(..., description="Campaign ID"),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get campaign victim overlap data."""
    engine = get_campaign_engine(soc)
    victims = engine.get_campaign_victims(campaign_id)
    return victims


@router.get("/{campaign_id}/hunt", response_model=CampaignHuntResponse)
def get_campaign_hunts(
    campaign_id: str = Path(..., description="Campaign ID"),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get campaign hunt suggestions."""
    engine = get_campaign_engine(soc)
    hunts = engine.get_campaign_hunts(campaign_id)
    return {"hunts": hunts, "total_hunts": len(hunts)}


@router.get("/statistics")
def get_campaign_statistics(
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get campaign engine statistics."""
    engine = get_campaign_engine(soc)
    return engine.get_campaign_statistics()


@router.get("/search", response_model=CampaignSearchResponse)
def search_campaigns(
    q: str = Query(..., description="Search query"),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Search campaigns by name, actor, or IOC."""
    engine = get_campaign_engine(soc)
    results = engine.search_campaigns(q)
    return {"results": results, "total": len(results)}
