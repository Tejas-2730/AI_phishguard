"""
PhishGuard – API v1 Router
Aggregates all endpoint routers under /api/v1
"""

from fastapi import APIRouter

from app.api.v1.endpoints import (
    auth,
    analysis,
    predictions,
    threat_intel,
    shap,
    dashboard,
    reports,
    admin,
    public_api,
    intelligence,
    soc,
    ai,
    api_keys,
)

router = APIRouter()

router.include_router(auth.router,        prefix="/auth",         tags=["Authentication"])
router.include_router(analysis.router,    prefix="/analysis",     tags=["URL Analysis"])
router.include_router(predictions.router, prefix="/predictions",  tags=["Predictions"])
router.include_router(threat_intel.router,prefix="/threat-intel", tags=["Threat Intelligence"])
router.include_router(shap.router,        prefix="/shap",         tags=["Explainable AI"])
router.include_router(dashboard.router,   prefix="/dashboard",    tags=["Dashboard"])
router.include_router(reports.router,     prefix="/reports",      tags=["Reports"])
router.include_router(admin.router,       prefix="/admin",        tags=["Admin"])
router.include_router(public_api.router,  prefix="/public",       tags=["Public API"])
router.include_router(intelligence.router, prefix="/intelligence", tags=["Website Intelligence"])
router.include_router(soc.router,         prefix="/soc",          tags=["SOC"])
router.include_router(ai.router,          prefix="/ai",           tags=["AI Assistant"])
router.include_router(api_keys.router,    prefix="/api-keys",     tags=["API Keys"])


from app.core.dependencies import AsyncSessionDep, OptionalUserDep
from app.schemas.api_schemas import AnalyzeFlatRequest, AnalyzeFlatResponse
from app.services.analysis_service import AnalysisService

_analysis_service = AnalysisService()

@router.post(
    "/analyze",
    response_model=AnalyzeFlatResponse,
    tags=["URL Analysis"],
    summary="Enhanced AI Flat Prediction Pipeline",
)
async def analyze_url_flat(
    body: AnalyzeFlatRequest,
    db: AsyncSessionDep,
    current_user: OptionalUserDep,
) -> AnalyzeFlatResponse:
    """
    Run the full prediction pipeline and return flat result details.
    """
    response = await _analysis_service.analyze(
        url=body.url,
        db=db,
        user_id=current_user.id if current_user else None,
        include_threat_intel=True,
        include_content=True,
    )
    
    flat_features = {}
    if response.features:
        flat_features = response.features.model_dump()
        if "timings" in flat_features:
            del flat_features["timings"]

    raw_confidence = response.confidence_score
    if raw_confidence is not None:
        if raw_confidence > 1.0:
            raw_confidence = raw_confidence / 100.0
            
    risk_val = 50
    if response.risk_score:
        risk_val = response.risk_score.score
        
    return AnalyzeFlatResponse(
        url=response.url,
        prediction=response.final_verdict or "unknown",
        confidence=round(raw_confidence if raw_confidence is not None else 0.5, 4),
        risk_score=risk_val,
        features=flat_features,
        model_version=response.model_predictions[-1].model_version if response.model_predictions else "1.0.0",
    )
