"""PhishGuard – SHAP / Explainability Endpoints"""
from __future__ import annotations
import uuid
import logging
from fastapi import APIRouter, HTTPException, BackgroundTasks
from sqlalchemy import select
from app.core.dependencies import AsyncSessionDep, OptionalUserDep
from app.models.ml_models import SHAPExplanation, SHAPFeatureImportance
from app.models.analysis import URLAnalysis
from app.schemas.api_schemas import SHAPAnalysisResponse, SHAPFeatureItem, GlobalSHAPResponse, map_shap_features
from src.services.website_intelligence.cache_manager import CacheManager
from app.services.analysis_service import compute_shap_background_task

logger = logging.getLogger(__name__)
router = APIRouter()

@router.get("/{analysis_id}", response_model=SHAPAnalysisResponse)
async def get_shap_explanation(
    analysis_id: uuid.UUID,
    db: AsyncSessionDep,
    current_user: OptionalUserDep,
    background_tasks: BackgroundTasks,
):
    # Retrieve the URLAnalysis record to check ownership
    an_result = await db.execute(select(URLAnalysis).where(URLAnalysis.id == analysis_id).limit(1))
    analysis = an_result.scalar_one_or_none()
    if not analysis:
        raise HTTPException(404, f"Analysis {analysis_id} not found")

    # If the analysis is linked to a user, enforce ownership checks
    if analysis.user_id:
        if not current_user:
            raise HTTPException(status_code=401, detail="Authentication required")
        if analysis.user_id != current_user.id and not current_user.has_role("admin"):
            raise HTTPException(status_code=403, detail="Access denied")

    # Check database first
    result = await db.execute(select(SHAPExplanation).where(SHAPExplanation.analysis_id == analysis_id).limit(1))
    exp = result.scalar_one_or_none()
    
    if exp:
        fi_result = await db.execute(
            select(SHAPFeatureImportance)
            .where(SHAPFeatureImportance.explanation_id == exp.id)
            .order_by(SHAPFeatureImportance.rank)
        )
        features = [
            SHAPFeatureItem(
                feature_name=f.feature_name,
                shap_value=f.shap_value,
                abs_shap_value=f.abs_shap_value,
                feature_value=f.feature_value,
                rank=f.rank
            )
            for f in fi_result.scalars().all()
        ]
        return SHAPAnalysisResponse(
            analysis_id=analysis_id,
            model_name="ensemble",
            explanation_type=exp.explanation_type,
            base_value=exp.base_value,
            top_features=features,
            shap_features=map_shap_features(features),
            created_at=exp.created_at
        )

    # If not in DB, manage calculation asynchronously using CacheManager status
    import json
    from datetime import datetime, timezone

    cache = CacheManager()
    raw_status = cache.get("shap_status", str(analysis_id))
    status_val = None
    started_at_str = None

    if raw_status:
        if isinstance(raw_status, dict):
            status_val = raw_status.get("status")
            started_at_str = raw_status.get("started_at")
        elif isinstance(raw_status, str):
            if raw_status.startswith("{"):
                try:
                    parsed = json.loads(raw_status)
                    status_val = parsed.get("status")
                    started_at_str = parsed.get("started_at")
                except:
                    status_val = raw_status
            else:
                status_val = raw_status

    if status_val == "failed":
        logger.warning("SHAP calculation previously failed or timed out for %s", analysis_id)
        raise HTTPException(400, "Explainable AI is currently unavailable.")
        
    if status_val == "running":
        is_stale = False
        if started_at_str:
            try:
                started_at = datetime.fromisoformat(started_at_str)
                if (datetime.now(timezone.utc) - started_at).total_seconds() > 30:
                    is_stale = True
            except Exception as e:
                logger.warning("Error parsing started_at in SHAP status: %s", e)
                is_stale = True
        else:
            is_stale = True

        if is_stale:
            logger.warning("SHAP calculation timed out or crashed. Re-triggering for %s", analysis_id)
            status_val = None  # Force re-trigger below
        else:
            logger.info("SHAP calculation is currently running in background for %s", analysis_id)
            raise HTTPException(404, "Generating explainable AI features in the background...")
        
    if not status_val or status_val == "failed":
        # Trigger execution in the background
        logger.info("Triggering background SHAP calculation for analysis %s", analysis_id)
        cache.set(
            "shap_status",
            str(analysis_id),
            {"status": "running", "started_at": datetime.now(timezone.utc).isoformat()}
        )
        background_tasks.add_task(compute_shap_background_task, analysis_id)
    
    raise HTTPException(404, "Generating explainable AI features in the background...")

@router.get("/global/{model_name}", response_model=GlobalSHAPResponse)
async def get_global_shap(model_name: str, current_user: OptionalUserDep):
    return GlobalSHAPResponse(model_name=model_name,top_features=[],total_features=0,plot_url=f"/static/shap/{model_name}_shap_bar.png")
