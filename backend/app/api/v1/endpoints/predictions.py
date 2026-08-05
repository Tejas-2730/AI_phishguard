"""
PhishGuard – Prediction History Endpoints
==========================================
GET /api/v1/predictions/           – paginated history with filters
GET /api/v1/predictions/stats      – aggregate prediction statistics
GET /api/v1/predictions/{id}       – single prediction detail
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import and_, func, select

from app.core.dependencies import AsyncSessionDep, PaginationDep, UserDep
from app.models.analysis import URLAnalysis
from app.models.ml_models import RiskScore
from app.schemas.api_schemas import (
    AnalysisSummaryResponse,
    AnalysisResponse,
    ErrorResponse,
    PaginatedResponse,
)

router = APIRouter()


@router.get(
    "",
    response_model=PaginatedResponse,
    summary="Get paginated URL analysis history",
    description="Returns the authenticated user's analysis history with optional filtering.",
)
@router.get(
    "/",
    response_model=PaginatedResponse,
    include_in_schema=False,
)
async def get_history(
    db: AsyncSessionDep,
    current_user: UserDep,
    pagination: PaginationDep = None,
    verdict: Optional[str] = Query(None, description="Filter by verdict: phishing|legitimate|suspicious"),
    min_risk_score: Optional[int] = Query(None, ge=0, le=100),
    max_risk_score: Optional[int] = Query(None, ge=0, le=100),
    date_from: Optional[datetime] = Query(None),
    date_to: Optional[datetime] = Query(None),
) -> PaginatedResponse:
    """
    Returns paginated analysis history for the authenticated user.
    Admins see all users' history.
    """
    if pagination is None:
        from app.core.dependencies import PaginationParams
        pagination = PaginationParams()

    # Build base query
    query = select(URLAnalysis).where(URLAnalysis.status == "completed")

    if not current_user.has_role("admin"):
        query = query.where(URLAnalysis.user_id == current_user.id)

    # Apply filters
    if verdict:
        query = query.where(URLAnalysis.final_verdict == verdict)
    if date_from:
        query = query.where(URLAnalysis.submitted_at >= date_from)
    if date_to:
        query = query.where(URLAnalysis.submitted_at <= date_to)

    # Risk score filter requires join to risk_scores
    if min_risk_score is not None or max_risk_score is not None:
        query = query.join(RiskScore, RiskScore.analysis_id == URLAnalysis.id, isouter=True)
        if min_risk_score is not None:
            query = query.where(RiskScore.score >= min_risk_score)
        if max_risk_score is not None:
            query = query.where(RiskScore.score <= max_risk_score)

    # Count total
    count_query = select(func.count()).select_from(query.subquery())
    total_result = await db.execute(count_query)
    total = total_result.scalar_one()

    # Apply pagination
    query = (
        query
        .order_by(URLAnalysis.submitted_at.desc())
        .offset(pagination.offset)
        .limit(pagination.limit)
    )

    result = await db.execute(query)
    analyses = result.scalars().all()

    # Load risk scores for each analysis
    items = []
    for an in analyses:
        rs_result = await db.execute(
            select(RiskScore).where(RiskScore.analysis_id == an.id)
        )
        rs = rs_result.scalar_one_or_none()
        items.append(AnalysisSummaryResponse(
            analysis_id=an.id,
            url=an.url,
            final_verdict=an.final_verdict,
            confidence_score=an.confidence_score,
            risk_score=rs.score if rs else None,
            risk_band=rs.band if rs else None,
            submitted_at=an.submitted_at,
            processing_time_ms=an.processing_time_ms,
        ))

    return PaginatedResponse(
        items=[item.model_dump() for item in items],
        total=total,
        page=pagination.page,
        page_size=pagination.page_size,
        total_pages=(total + pagination.page_size - 1) // pagination.page_size,
    )


@router.get(
    "/stats",
    summary="Get aggregate prediction statistics for the current user",
)
async def get_prediction_stats(
    db: AsyncSessionDep,
    current_user: UserDep,
) -> dict:
    """Return aggregate statistics: counts by verdict, average confidence, etc."""
    base_filter = (
        URLAnalysis.status == "completed"
        if current_user.has_role("admin")
        else and_(URLAnalysis.status == "completed", URLAnalysis.user_id == current_user.id)
    )

    # Verdict counts
    verdict_result = await db.execute(
        select(URLAnalysis.final_verdict, func.count().label("count"))
        .where(base_filter)
        .group_by(URLAnalysis.final_verdict)
    )
    verdict_counts = {row.final_verdict: row.count for row in verdict_result.all()}

    # Average confidence
    avg_conf_result = await db.execute(
        select(func.avg(URLAnalysis.confidence_score)).where(base_filter)
    )
    avg_confidence = float(avg_conf_result.scalar_one() or 0)

    # Average risk score
    risk_query = (
        select(func.avg(RiskScore.score))
        .join(URLAnalysis, URLAnalysis.id == RiskScore.analysis_id)
        .where(base_filter)
    )
    avg_risk_result = await db.execute(risk_query)
    avg_risk = float(avg_risk_result.scalar_one() or 0)

    total = sum(verdict_counts.values())

    return {
        "total_scans": total,
        "verdict_distribution": verdict_counts,
        "average_confidence": round(avg_confidence, 4),
        "average_risk_score": round(avg_risk, 1),
        "detection_rate": round(
            verdict_counts.get("phishing", 0) / max(total, 1), 4
        ),
    }


@router.get(
    "/{analysis_id}",
    response_model=AnalysisSummaryResponse,
    summary="Get a single analysis summary",
    responses={404: {"model": ErrorResponse}},
)
async def get_prediction(
    analysis_id: uuid.UUID,
    db: AsyncSessionDep,
    current_user: UserDep,
) -> AnalysisSummaryResponse:
    """Return a concise summary for one analysis."""
    result = await db.execute(
        select(URLAnalysis).where(URLAnalysis.id == analysis_id)
    )
    an = result.scalar_one_or_none()
    if not an:
        raise HTTPException(status_code=404, detail="Analysis not found")

    if an.user_id != current_user.id and not current_user.has_role("admin"):
        raise HTTPException(status_code=403, detail="Access denied")

    rs_result = await db.execute(
        select(RiskScore).where(RiskScore.analysis_id == analysis_id)
    )
    rs = rs_result.scalar_one_or_none()

    return AnalysisSummaryResponse(
        analysis_id=an.id,
        url=an.url,
        final_verdict=an.final_verdict,
        confidence_score=an.confidence_score,
        risk_score=rs.score if rs else None,
        risk_band=rs.band if rs else None,
        submitted_at=an.submitted_at,
        processing_time_ms=an.processing_time_ms,
    )
