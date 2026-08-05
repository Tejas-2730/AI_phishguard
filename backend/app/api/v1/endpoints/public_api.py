import uuid
import logging
from typing import Any, Dict, List
from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.core.dependencies import APIKeyDep, AsyncSessionDep
from app.models.analysis import URLAnalysis
from app.schemas.api_schemas import AnalysisResponse, AnalyzeURLRequest, ErrorResponse
from app.services.analysis_service import AnalysisService

from sqlalchemy import select

logger = logging.getLogger(__name__)
router = APIRouter()
_analysis_service = AnalysisService()

@router.post(
    "/scan",
    summary="Submit a URL for analysis using an API key",
    description="Programmatic scan submission authenticated with the X-API-Key "
                "header (see /api/v1/api-keys). The analysis is linked to the "
                "API key owner's account.",
)
async def public_scan_submit(
    body: AnalyzeURLRequest,
    db: AsyncSessionDep,
    api_key: APIKeyDep,
) -> AnalysisResponse:
    """Run a full phishing analysis with API-key authentication."""
    response = await _analysis_service.analyze(
        url=body.url,
        db=db,
        user_id=api_key.user_id,
        include_threat_intel=body.include_threat_intel,
        include_content=body.include_content,
    )
    return response


@router.get(
    "/scan",
    summary="Get public scan status of a URL",
    responses={404: {"model": ErrorResponse}}
)
async def public_scan_status(
    db: AsyncSessionDep,
    url: str = Query(..., description="Target domain URL to check status for")
) -> Dict[str, Any]:
    """Retrieve scan status details (Pending, Completed, Failed) for a URL."""
    result = await db.execute(
        select(URLAnalysis).where(URLAnalysis.url.like(f"%{url}%")).order_by(URLAnalysis.submitted_at.desc())
    )
    analysis = result.scalars().first()
    if not analysis:
        raise HTTPException(status_code=404, detail=f"No scan record found for URL: {url}")
    return {
        "analysis_id": str(analysis.id),
        "url": analysis.url,
        "status": analysis.status,
        "final_verdict": analysis.final_verdict,
        "submitted_at": str(analysis.submitted_at),
        "completed_at": str(analysis.completed_at) if analysis.completed_at else None
    }

@router.get(
    "/trust",
    summary="Get public trust score metrics of a URL",
    responses={404: {"model": ErrorResponse}}
)
async def public_trust_score(
    db: AsyncSessionDep,
    url: str = Query(..., description="Target domain URL")
) -> Dict[str, Any]:
    """Get the overall trust score and sub-category breakdowns."""
    result = await db.execute(
        select(URLAnalysis).where(URLAnalysis.url.like(f"%{url}%")).order_by(URLAnalysis.submitted_at.desc())
    )
    analysis = result.scalars().first()
    if not analysis:
        raise HTTPException(status_code=404, detail="No scan history found.")
    
    response_data = await _analysis_service._build_response(analysis, db)
    return {
        "overall_trust": response_data.overall_trust,
        "verdict": response_data.final_verdict,
        "categories": response_data.trust_breakdown,
        "buying_recommendation": response_data.buying_recommendation,
        "transparency_score": response_data.transparency_score
    }

@router.get(
    "/history",
    summary="Get historical trust evolution ratings of a URL",
    responses={404: {"model": ErrorResponse}}
)
async def public_trust_history(
    db: AsyncSessionDep,
    url: str = Query(..., description="Target domain URL")
) -> Dict[str, Any]:
    """Retrieve historical trust trends and audit logs over past scans."""
    from app.models.trust import TrustHistory
    result = await db.execute(
        select(TrustHistory).where(TrustHistory.url.like(f"%{url}%")).order_by(TrustHistory.recorded_at.desc())
    )
    history_records = result.scalars().all()
    return {
        "url": url,
        "scans_count": len(history_records),
        "history": [
            {
                "recorded_at": str(h.recorded_at),
                "trust_score": h.trust_score
            } for h in history_records
        ]
    }

@router.get(
    "/community",
    summary="Get community reviews and scam warnings",
    responses={404: {"model": ErrorResponse}}
)
async def public_community_reviews(
    db: AsyncSessionDep,
    url: str = Query(..., description="Target domain URL")
) -> Dict[str, Any]:
    """Retrieve crowdsourced scam filings, warning votes, and ratings summary."""
    result = await db.execute(
        select(URLAnalysis).where(URLAnalysis.url.like(f"%{url}%")).order_by(URLAnalysis.submitted_at.desc())
    )
    analysis = result.scalars().first()
    if not analysis:
        raise HTTPException(status_code=404, detail="No domain registry profile identified.")
    
    from app.models.trust import CommunityReport
    reports_res = await db.execute(
        select(CommunityReport).where(CommunityReport.analysis_id == analysis.id)
    )
    reports = reports_res.scalars().all()
    
    response_data = await _analysis_service._build_response(analysis, db)
    return {
        "url": url,
        "reputation_score": response_data.community_score,
        "total_complaints": len(reports),
        "review_summary": response_data.review_summary,
        "reports": [
            {
                "id": str(r.id),
                "type": r.report_type,
                "description": r.description,
                "reported_at": str(r.reported_at),
                "votes": {
                    "helpful": r.helpful_votes,
                    "not_helpful": r.not_helpful_votes,
                    "resolved": r.resolved_votes,
                    "false_report": r.false_report_votes
                }
            } for r in reports
        ]
    }

@router.get(
    "/timeline",
    summary="Get timeline milestones log of a URL",
    responses={404: {"model": ErrorResponse}}
)
async def public_timeline_milestones(
    db: AsyncSessionDep,
    url: str = Query(..., description="Target domain URL")
) -> Dict[str, Any]:
    """Retrieve registration dates and scanning timeline changes."""
    result = await db.execute(
        select(URLAnalysis).where(URLAnalysis.url.like(f"%{url}%")).order_by(URLAnalysis.submitted_at.desc())
    )
    analysis = result.scalars().first()
    if not analysis:
        raise HTTPException(status_code=404, detail="Domain profile not found.")
    
    response_data = await _analysis_service._build_response(analysis, db)
    return {
        "url": url,
        "timeline": response_data.trust_timeline
    }

@router.get(
    "/report",
    summary="Retrieve full trust diagnostic report of a URL",
    responses={404: {"model": ErrorResponse}}
)
async def public_trust_report(
    db: AsyncSessionDep,
    url: str = Query(..., description="Target domain URL")
) -> AnalysisResponse:
    """Get the full serialized analysis and safety recommendations report."""
    result = await db.execute(
        select(URLAnalysis).where(URLAnalysis.url.like(f"%{url}%")).order_by(URLAnalysis.submitted_at.desc())
    )
    analysis = result.scalars().first()
    if not analysis:
        raise HTTPException(status_code=404, detail="Website not yet analyzed.")
    
    return await _analysis_service._build_response(analysis, db)
