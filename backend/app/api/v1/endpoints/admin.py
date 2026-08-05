"""PhishGuard – Admin Endpoints"""
from __future__ import annotations
import time
import uuid
from fastapi import APIRouter
from sqlalchemy import select, func, text, update
from app.core.dependencies import AsyncSessionDep, AdminDep
from app.models.user import User
from app.models.ml_models import MLModel, ModelVersion
from app.schemas.api_schemas import SystemHealthResponse, ModelVersionResponse

router = APIRouter()
_start_time = time.time()

@router.get("/system/health", response_model=SystemHealthResponse)
async def system_health(db: AsyncSessionDep, current_user: AdminDep):
    db_status = "connected"
    try:
        await db.execute(text("SELECT 1"))
    except Exception:
        db_status = "disconnected"
    return SystemHealthResponse(status="healthy" if db_status=="connected" else "degraded",database=db_status,redis="unknown",models_loaded=["rf","xgb","dnn"],version="1.0.0",uptime_seconds=round(time.time()-_start_time,1))

@router.get("/users")
async def list_users(db: AsyncSessionDep, current_user: AdminDep):
    result = await db.execute(select(User).order_by(User.created_at.desc()))
    users = result.scalars().all()
    return {"users": [{"id":str(u.id),"email":u.email,"is_active":u.is_active,"created_at":str(u.created_at)} for u in users], "total": len(users)}

@router.patch("/users/{user_id}")
async def update_user(user_id: str, data: dict, db: AsyncSessionDep, current_user: AdminDep):
    await db.execute(update(User).where(User.id == uuid.UUID(user_id)).values(**{k:v for k,v in data.items() if k in ("is_active","is_verified")}))
    await db.commit()
    return {"message": "User updated"}

@router.get("/models", response_model=list[ModelVersionResponse])
async def list_models(db: AsyncSessionDep, current_user: AdminDep):
    result = await db.execute(select(ModelVersion).join(MLModel).order_by(MLModel.name))
    versions = result.scalars().all()
    return [ModelVersionResponse(model_name=v.model.name if v.model else "?",version=v.version,is_active=v.is_active,accuracy=v.accuracy,roc_auc=None,trained_at=v.trained_at,file_path=v.file_path) for v in versions]

@router.get("/audit-logs")
async def get_audit_logs(db: AsyncSessionDep, current_user: AdminDep, page: int = 1):
    from app.models.ml_models import AuditLog
    result = await db.execute(select(AuditLog).order_by(AuditLog.created_at.desc()).offset((page-1)*20).limit(20))
    logs = result.scalars().all()
    return {"items": [{"id":str(l.id),"action":l.action,"created_at":str(l.created_at)} for l in logs], "page": page}

@router.get("/community-reports")
async def list_community_reports(db: AsyncSessionDep, current_user: AdminDep):
    from app.models.trust import CommunityReport
    result = await db.execute(select(CommunityReport).order_by(CommunityReport.reported_at.desc()))
    reports = result.scalars().all()
    return {
        "reports": [
            {
                "id": str(r.id),
                "analysis_id": str(r.analysis_id),
                "report_type": r.report_type,
                "description": r.description,
                "reported_at": str(r.reported_at),
                "moderation_status": r.moderation_status,
                "votes": {
                    "helpful": r.helpful_votes,
                    "not_helpful": r.not_helpful_votes,
                    "resolved": r.resolved_votes,
                    "false_report": r.false_report_votes
                }
            } for r in reports
        ]
    }

@router.patch("/community-reports/{report_id}")
async def moderate_community_report(
    report_id: str,
    data: dict,
    db: AsyncSessionDep,
    current_user: AdminDep
):
    from app.models.trust import CommunityReport
    status_val = data.get("moderation_status") # approved or rejected
    await db.execute(
        update(CommunityReport)
        .where(CommunityReport.id == uuid.UUID(report_id))
        .values(moderation_status=status_val)
    )
    await db.commit()
    return {"message": f"Report status updated to {status_val}"}

@router.get("/analytics")
async def get_admin_analytics(db: AsyncSessionDep, current_user: AdminDep):
    from app.models.trust import CommunityReport
    from app.models.analysis import URLAnalysis
    
    users_count = (await db.execute(select(func.count(User.id)))).scalar() or 0
    scans_count = (await db.execute(select(func.count(URLAnalysis.id)))).scalar() or 0
    reports_count = (await db.execute(select(func.count(CommunityReport.id)))).scalar() or 0
    
    result = await db.execute(
        select(URLAnalysis.url, func.count(CommunityReport.id).label("cnt"))
        .join(CommunityReport, URLAnalysis.id == CommunityReport.analysis_id)
        .group_by(URLAnalysis.url)
        .order_by(text("cnt DESC"))
        .limit(5)
    )
    top_reported = [{"url": r[0], "count": r[1]} for r in result.all()]

    return {
        "total_users": users_count,
        "total_scans": scans_count,
        "total_reports": reports_count,
        "top_reported_domains": top_reported
    }
