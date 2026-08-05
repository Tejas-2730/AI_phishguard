"""
PhishGuard – URL Analysis Endpoints
=====================================
POST /api/v1/analysis/          – submit URL for analysis
GET  /api/v1/analysis/{id}      – retrieve analysis by ID
GET  /api/v1/analysis/{id}/features  – get raw feature vector
GET  /api/v1/analysis/{id}/threat-intel – get threat intel detail
DELETE /api/v1/analysis/{id}    – delete analysis (owner or admin)
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status, BackgroundTasks, Query

from app.core.dependencies import AsyncSessionDep, OptionalUserDep, UserDep
from app.models.analysis import URLAnalysis
from app.schemas.api_schemas import (
    AnalysisResponse,
    AnalyzeURLRequest,
    ErrorResponse,
    FeatureVectorResponse,
    ThreatIntelDetailResponse,
    AskQuestionRequest,
    AskQuestionResponse,
)
from app.schemas.soc_schemas import RiskBreakdownResponse
from app.services.analysis_service import AnalysisService, compute_shap_background_task
from app.services.soc_service import SOCService
from sqlalchemy import select

_soc_service = SOCService()

router = APIRouter()
_service = AnalysisService()


@router.post(
    "",
    response_model=AnalysisResponse,
    status_code=status.HTTP_200_OK,
    summary="Submit a URL for phishing analysis",
    description=(
        "Triggers the full analysis pipeline: feature extraction, "
        "ensemble ML inference (RF + XGBoost + DNN), SHAP explanation, "
        "and risk scoring. Returns the complete result synchronously."
    ),
    responses={
        400: {"model": ErrorResponse, "description": "Invalid URL"},
        422: {"model": ErrorResponse, "description": "Validation error"},
    },
)
@router.post(
    "/",
    response_model=AnalysisResponse,
    status_code=status.HTTP_200_OK,
    include_in_schema=False,
)
async def analyze_url(
    body: AnalyzeURLRequest,
    db: AsyncSessionDep,
    current_user: OptionalUserDep,
    background_tasks: BackgroundTasks,
) -> AnalysisResponse:
    """
    Submit a URL for full phishing analysis.

    Authentication is optional: anonymous requests are allowed but do not
    appear in the user's history. Authenticated requests are linked to the
    user account for history, reports, and audit logging.
    """
    user_id = current_user.id if current_user else None

    response = await _service.analyze(
        url=body.url,
        db=db,
        user_id=user_id,
        include_threat_intel=body.include_threat_intel,
        include_content=body.include_content,
    )

    if not response.is_cached and response.status == "completed":
        background_tasks.add_task(compute_shap_background_task, response.analysis_id)

    return response


@router.get(
    "/{analysis_id}",
    response_model=AnalysisResponse,
    summary="Get analysis result by ID",
    responses={404: {"model": ErrorResponse}},
)
async def get_analysis(
    analysis_id: uuid.UUID,
    db: AsyncSessionDep,
    current_user: OptionalUserDep,
)-> AnalysisResponse:
    """Retrieve a previously completed analysis by its UUID."""
    result = await db.execute(
        select(URLAnalysis).where(URLAnalysis.id == analysis_id)
    )
    analysis = result.scalar_one_or_none()

    if not analysis:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Analysis {analysis_id} not found",
        )

    # Authenticated users can only view their own analyses (unless admin)
    if current_user and analysis.user_id:
        if analysis.user_id != current_user.id and not current_user.has_role("admin"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied",
            )

    return await _service._build_response(analysis, db)


@router.get(
    "/{analysis_id}/risk-breakdown",
    response_model=RiskBreakdownResponse,
    summary="Get risk breakdown for an analysis",
    description="Risk score, level, and contributing factors from the existing risk engine.",
    responses={404: {"model": ErrorResponse}},
)
async def get_risk_breakdown(
    analysis_id: uuid.UUID,
    db: AsyncSessionDep,
) -> RiskBreakdownResponse:
    """Return the risk breakdown (score + level + factors) for one analysis."""
    result = await db.execute(
        select(URLAnalysis).where(URLAnalysis.id == analysis_id)
    )
    analysis = result.scalar_one_or_none()
    if not analysis:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Analysis {analysis_id} not found",
        )
    breakdown = await _soc_service.get_risk_breakdown(db, analysis_id)
    if breakdown is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Risk score not found for analysis {analysis_id}",
        )
    return breakdown


@router.get(
    "/{analysis_id}/features",
    response_model=FeatureVectorResponse,
    summary="Get raw feature vector for an analysis",
    responses={404: {"model": ErrorResponse}},
)
async def get_features(
    analysis_id: uuid.UUID,
    db: AsyncSessionDep,
    current_user: UserDep,
) -> FeatureVectorResponse:
    """Return the complete extracted feature vector (54 features)."""
    from app.models.analysis import URLFeatures
    result = await db.execute(
        select(URLFeatures).where(URLFeatures.analysis_id == analysis_id)
    )
    feat = result.scalar_one_or_none()
    if not feat:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Features not found for analysis {analysis_id}",
        )
    return FeatureVectorResponse.model_validate(feat.to_dict())


@router.get(
    "/{analysis_id}/threat-intel",
    response_model=ThreatIntelDetailResponse,
    summary="Get full threat intelligence detail",
    responses={404: {"model": ErrorResponse}},
)
async def get_threat_intel(
    analysis_id: uuid.UUID,
    db: AsyncSessionDep,
    current_user: UserDep,
) -> ThreatIntelDetailResponse:
    """Return the detailed threat intelligence report for an analysis."""
    from app.models.threat_intel import ThreatIntelligenceReport
    result = await db.execute(
        select(ThreatIntelligenceReport)
        .where(ThreatIntelligenceReport.analysis_id == analysis_id)
    )
    ti = result.scalar_one_or_none()
    if not ti:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Threat intel not found for analysis {analysis_id}",
        )

    # Build detail response
    vt_dict = gsb_dict = abuse_dict = whois_dict = ssl_dict = None

    await db.refresh(ti, ["virustotal", "safe_browsing", "abuseipdb", "whois", "ssl"])

    if ti.virustotal:
        vt = ti.virustotal
        vt_dict = {
            "malicious_count": vt.malicious_count,
            "suspicious_count": vt.suspicious_count,
            "harmless_count": vt.harmless_count,
            "total_engines": vt.total_engines,
            "reputation_score": vt.reputation_score,
        }
    if ti.safe_browsing:
        gsb = ti.safe_browsing
        gsb_dict = {"is_unsafe": gsb.is_unsafe, "threat_type": gsb.threat_type}
    if ti.abuseipdb:
        ab = ti.abuseipdb
        abuse_dict = {
            "confidence_score": ab.abuse_confidence_score,
            "total_reports": ab.total_reports,
            "country_code": ab.country_code,
            "isp": ab.isp,
            "is_tor": ab.is_tor,
        }
    if ti.whois:
        w = ti.whois
        whois_dict = {
            "registrar": w.registrar,
            "registration_date": str(w.registration_date),
            "expiry_date": str(w.expiry_date),
            "domain_age_days": w.domain_age_days,
        }
    if ti.ssl:
        s = ti.ssl
        ssl_dict = {
            "is_valid": s.is_valid,
            "issuer": s.issuer,
            "cert_age_days": s.cert_age_days,
            "is_self_signed": s.is_self_signed,
            "tls_version": s.tls_version,
        }

    # Get URL from parent analysis
    an_result = await db.execute(
        select(URLAnalysis).where(URLAnalysis.id == analysis_id)
    )
    an = an_result.scalar_one_or_none()

    return ThreatIntelDetailResponse(
        analysis_id=analysis_id,
        url=an.url if an else "",
        overall_verdict=ti.overall_verdict,
        sources_queried=ti.sources_queried,
        virustotal=vt_dict,
        safe_browsing=gsb_dict,
        abuseipdb=abuse_dict,
        whois=whois_dict,
        ssl=ssl_dict,
        created_at=ti.created_at,
    )


@router.delete(
    "/{analysis_id}",
    status_code=status.HTTP_200_OK,
    summary="Delete an analysis record",
)
async def delete_analysis(
    analysis_id: uuid.UUID,
    db: AsyncSessionDep,
    current_user: UserDep,
) -> None:
    """Delete an analysis (owner or admin only)."""
    result = await db.execute(
        select(URLAnalysis).where(URLAnalysis.id == analysis_id)
    )
    analysis = result.scalar_one_or_none()
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")

    if analysis.user_id != current_user.id and not current_user.has_role("admin"):
        raise HTTPException(status_code=403, detail="Access denied")

    await db.delete(analysis)
    await db.commit()


@router.post(
    "/{analysis_id}/ask",
    response_model=AskQuestionResponse,
    summary="Ask a question about this website analysis result",
)
async def ask_analysis_question(
    analysis_id: uuid.UUID,
    body: AskQuestionRequest,
    db: AsyncSessionDep,
    current_user: OptionalUserDep,
) -> AskQuestionResponse:
    """Ask contextual questions about the website trust indicators."""
    result = await db.execute(
        select(URLAnalysis).where(URLAnalysis.id == analysis_id)
    )
    analysis = result.scalar_one_or_none()

    if not analysis:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Analysis {analysis_id} not found",
        )

    # Core response data
    response_data = await _service._build_response(analysis, db)
    
    from src.services.question_answering.question_answering import AIQuestionAnsweringService
    qa_service = AIQuestionAnsweringService()
    
    answer_text = qa_service.answer_question(body.question, response_data.model_dump())
    
    return AskQuestionResponse(answer=answer_text)


@router.get(
    "/compare/sites",
    response_model=dict,
    summary="Compare two websites side-by-side",
)
async def compare_sites(
    url1: str = Query(..., description="First URL to compare"),
    url2: str = Query(..., description="Second URL to compare"),
    db: AsyncSessionDep = None,
) -> dict:
    """Returns side-by-side trust metrics comparison details for two URLs."""
    result1 = await db.execute(
        select(URLAnalysis).where(URLAnalysis.url.like(f"%{url1}%")).order_by(URLAnalysis.submitted_at.desc())
    )
    an1 = result1.scalars().first()
    
    result2 = await db.execute(
        select(URLAnalysis).where(URLAnalysis.url.like(f"%{url2}%")).order_by(URLAnalysis.submitted_at.desc())
    )
    an2 = result2.scalars().first()

    site1_data = None
    if an1:
        site1_res = await _service._build_response(an1, db)
        site1_data = site1_res.model_dump()
        
    site2_data = None
    if an2:
        site2_res = await _service._build_response(an2, db)
        site2_data = site2_res.model_dump()

    return {
        "site1": site1_data or {"url": url1, "status": "not_scanned"},
        "site2": site2_data or {"url": url2, "status": "not_scanned"}
    }
