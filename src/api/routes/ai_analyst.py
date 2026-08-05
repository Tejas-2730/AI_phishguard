"""
PhishGuard AI – AI Security Analyst API Routes
================================================
Phase 13: FastAPI endpoints for the AI Security Analyst Agent.

Endpoints:
  POST   /api/soc/analyst/analyze/{incident_id}
  GET    /api/soc/analyst/report/{investigation_id}
  GET    /api/soc/analyst/summary/{investigation_id}
  GET    /api/soc/analyst/attack-chain/{investigation_id}
  GET    /api/soc/analyst/narrative/{investigation_id}
  GET    /api/soc/analyst/business-impact/{investigation_id}
  GET    /api/soc/analyst/blast-radius/{investigation_id}
  POST   /api/soc/analyst/feedback
  GET    /api/soc/analyst/status
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Path, Query

from src.api.schemas_analyst import (
    AnalystAnalyzeRequest,
    AnalystReportResponse,
    AnalystSummaryResponse,
    AttackChainResponse,
    NarrativeResponse,
    BusinessImpactResponse,
    BlastRadiusResponse,
    AnalystFeedbackRequest,
    AnalystStatusResponse,
)
from src.api.dependencies_soc import get_soc_service
from src.services.enterprise_soc import EnterpriseSOCService

router = APIRouter(prefix="/api/soc/analyst", tags=["AI Security Analyst"])


def get_analyst_agent(soc: EnterpriseSOCService = Depends(get_soc_service)):
    """Get the AI Analyst Agent from the SOC service."""
    if not hasattr(soc, 'ai_analyst') or soc.ai_analyst is None:
        raise HTTPException(status_code=503, detail="AI Analyst not initialized")
    return soc.ai_analyst


@router.post("/analyze/{incident_id}", response_model=AnalystReportResponse)
def analyze_incident(
    incident_id: str = Path(..., description="Incident ID to analyze"),
    request: AnalystAnalyzeRequest = Body(default=None),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Run the full AI Analyst pipeline on an incident."""
    analyst = get_analyst_agent(soc)
    event_data = request.event_data if request else {}
    event_id = request.event_id if request else ""

    report = analyst.analyze_incident(
        event_data=event_data,
        incident_id=incident_id,
        event_id=event_id,
    )
    return report.to_dict()


@router.get("/report/{investigation_id}", response_model=AnalystReportResponse)
def get_analyst_report(
    investigation_id: str = Path(..., description="Investigation ID"),
    format: str = Query("structured", description="Report format: structured, json, markdown"),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Any:
    """Get a complete analyst report for an investigation."""
    analyst = get_analyst_agent(soc)
    from src.services.enterprise_soc.agent.ai_analyst.analyst_models import ReportFormat

    fmt_map = {
        "structured": ReportFormat.STRUCTURED,
        "json": ReportFormat.JSON,
        "markdown": ReportFormat.MARKDOWN,
    }
    result = analyst.generate_report(investigation_id, fmt=fmt_map.get(format, ReportFormat.STRUCTURED))
    if isinstance(result, dict) and "error" in result:
        raise HTTPException(status_code=404, detail=result["error"])
    return result


@router.get("/summary/{investigation_id}", response_model=AnalystSummaryResponse)
def get_analyst_summary(
    investigation_id: str = Path(..., description="Investigation ID"),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get an executive summary for an investigation."""
    analyst = get_analyst_agent(soc)
    summary = analyst.generate_summary(investigation_id)
    if isinstance(summary, dict) and "error" in summary:
        raise HTTPException(status_code=404, detail=summary["error"])
    return summary


@router.get("/attack-chain/{investigation_id}", response_model=AttackChainResponse)
def get_attack_chain(
    investigation_id: str = Path(..., description="Investigation ID"),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get the MITRE ATT&CK attack chain for an investigation."""
    analyst = get_analyst_agent(soc)
    chain = analyst.generate_attack_chain(investigation_id)
    if chain is None:
        raise HTTPException(status_code=404, detail="Attack chain not found for this investigation")
    return chain


@router.get("/narrative/{investigation_id}", response_model=NarrativeResponse)
def get_attack_narrative(
    investigation_id: str = Path(..., description="Investigation ID"),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get the chronological attack narrative for an investigation."""
    analyst = get_analyst_agent(soc)
    narrative = analyst.generate_attack_narrative(investigation_id)
    if narrative is None:
        raise HTTPException(status_code=404, detail="Narrative not found for this investigation")
    return narrative


@router.get("/business-impact/{investigation_id}", response_model=BusinessImpactResponse)
def get_business_impact(
    investigation_id: str = Path(..., description="Investigation ID"),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get the business impact assessment for an investigation."""
    analyst = get_analyst_agent(soc)
    impact = analyst.estimate_business_impact(investigation_id)
    if impact is None:
        raise HTTPException(status_code=404, detail="Business impact not found for this investigation")
    return impact


@router.get("/blast-radius/{investigation_id}", response_model=BlastRadiusResponse)
def get_blast_radius(
    investigation_id: str = Path(..., description="Investigation ID"),
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get the blast radius assessment for an investigation."""
    analyst = get_analyst_agent(soc)
    radius = analyst.estimate_blast_radius(investigation_id)
    if radius is None:
        raise HTTPException(status_code=404, detail="Blast radius not found for this investigation")
    return radius


@router.post("/feedback")
def provide_feedback(
    request: AnalystFeedbackRequest,
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Provide feedback on an AI Analyst analysis."""
    analyst = get_analyst_agent(soc)
    analyst.provide_feedback(
        investigation_id=request.investigation_id,
        analyst=request.analyst,
        rating=request.rating,
        comments=request.comments,
        hypothesis_confirmed=request.hypothesis_confirmed,
        action_taken=request.action_taken,
    )
    return {"success": True, "message": "Feedback recorded"}


@router.get("/status", response_model=AnalystStatusResponse)
def get_analyst_status(
    soc: EnterpriseSOCService = Depends(get_soc_service),
) -> Dict[str, Any]:
    """Get the current status of the AI Analyst."""
    analyst = get_analyst_agent(soc)
    return analyst.get_analyst_status()
