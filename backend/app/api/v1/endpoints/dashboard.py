"""PhishGuard – Dashboard Endpoints

Aggregate dashboard responses are cached in Redis (short TTL, per-user) so
repeated dashboard refreshes never re-run the same aggregation queries.
"""
from __future__ import annotations
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Query
from sqlalchemy import and_, func, select, text
from app.core.cache import cache_get_or_set, get_cache
from app.core.config import get_settings
from app.core.dependencies import AsyncSessionDep, UserDep
from app.models.analysis import URLAnalysis
from app.models.ml_models import RiskScore
from app.models.threat_intel import ThreatIntelligenceReport, WHOISResult, SafeBrowsingResult
from app.schemas.api_schemas import AnalysisSummaryResponse, DashboardStatsResponse, DashboardTrendsResponse, ScanTrendPoint

router = APIRouter()

_settings = get_settings()


async def _load_dashboard_stats(db, current_user) -> dict:
    """Compute dashboard stats (the expensive, cacheable part)."""
    is_admin = current_user.has_role("admin")
    base_filter = (URLAnalysis.status == "completed" if is_admin
                   else and_(URLAnalysis.status == "completed", URLAnalysis.user_id == current_user.id))
    total = (await db.execute(select(func.count()).where(base_filter))).scalar_one() or 0
    phishing = (await db.execute(select(func.count()).where(and_(base_filter, URLAnalysis.final_verdict == "phishing")))).scalar_one() or 0
    avg_risk = float((await db.execute(select(func.avg(RiskScore.score)).join(URLAnalysis, URLAnalysis.id == RiskScore.analysis_id).where(base_filter))).scalar_one() or 0)
    avg_time = float((await db.execute(select(func.avg(URLAnalysis.processing_time_ms)).where(base_filter))).scalar_one() or 0)
    today = datetime.now(tz=timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    scans_today = (await db.execute(select(func.count()).where(and_(base_filter, URLAnalysis.submitted_at >= today)))).scalar_one() or 0
    week = today - timedelta(days=today.weekday())
    scans_week = (await db.execute(select(func.count()).where(and_(base_filter, URLAnalysis.submitted_at >= week)))).scalar_one() or 0
    recent_result = await db.execute(select(URLAnalysis).where(base_filter).order_by(URLAnalysis.submitted_at.desc()).limit(10))
    recent = []
    for an in recent_result.scalars().all():
        rs = (await db.execute(select(RiskScore).where(RiskScore.analysis_id == an.id))).scalar_one_or_none()
        recent.append(AnalysisSummaryResponse(analysis_id=an.id, url=an.url, final_verdict=an.final_verdict, confidence_score=an.confidence_score, risk_score=rs.score if rs else None, risk_band=rs.band if rs else None, submitted_at=an.submitted_at, processing_time_ms=an.processing_time_ms).model_dump())
    return DashboardStatsResponse(total_scans=total, phishing_detected=phishing, legitimate_detected=total - phishing, avg_risk_score=round(avg_risk, 1), avg_processing_time_ms=round(avg_time, 1), scans_today=scans_today, scans_this_week=scans_week, detection_rate=round(phishing / max(total, 1), 4), recent_scans=recent).model_dump()


@router.get("/stats", response_model=DashboardStatsResponse)
async def get_dashboard_stats(db: AsyncSessionDep, current_user: UserDep) -> DashboardStatsResponse:
    async def _producer():
        return await _load_dashboard_stats(db, current_user)

    cached = await cache_get_or_set(
        "dashboard", (str(current_user.id), "stats"), _producer,
        ttl=_settings.API_CACHE_TTL_SECONDS,
    )
    return DashboardStatsResponse(**cached)


async def _load_dashboard_trends(db, current_user, days: int) -> dict:
    """Compute dashboard trends (the expensive, cacheable part)."""
    is_admin = current_user.has_role("admin")
    cutoff = datetime.now(tz=timezone.utc) - timedelta(days=days)
    base_filter = (URLAnalysis.submitted_at >= cutoff if is_admin else and_(URLAnalysis.submitted_at >= cutoff, URLAnalysis.user_id == current_user.id))
    daily_result = await db.execute(select(func.date(URLAnalysis.submitted_at).label("day"), func.count().label("total"), func.count().filter(URLAnalysis.final_verdict == "phishing").label("phishing"), func.count().filter(URLAnalysis.final_verdict == "legitimate").label("legitimate")).where(and_(base_filter, URLAnalysis.status == "completed")).group_by(func.date(URLAnalysis.submitted_at)).order_by(func.date(URLAnalysis.submitted_at)))
    daily = [ScanTrendPoint(date=str(r.day), total=r.total, phishing=r.phishing, legitimate=r.legitimate) for r in daily_result.all()]
    verdict = {r.final_verdict or "unknown": r.count for r in (await db.execute(select(URLAnalysis.final_verdict, func.count().label("count")).where(and_(base_filter, URLAnalysis.status == "completed")).group_by(URLAnalysis.final_verdict))).all()}
    bands = {r.band: r.count for r in (await db.execute(select(RiskScore.band, func.count().label("count")).join(URLAnalysis, URLAnalysis.id == RiskScore.analysis_id).where(base_filter).group_by(RiskScore.band))).all()}

    # Top TLDs and Domains from URLs
    urls_res = await db.execute(select(URLAnalysis.url).where(and_(base_filter, URLAnalysis.status == "completed")))
    urls = [row[0] for row in urls_res.all()]
    tld_counts = {}
    domain_counts = {}
    for url in urls:
        try:
            from urllib.parse import urlparse
            hostname = urlparse(url).hostname or ""
            parts = hostname.split(".")
            if len(parts) > 1:
                tld = parts[-1].lower()
                tld_counts[tld] = tld_counts.get(tld, 0) + 1
            if hostname:
                domain_counts[hostname] = domain_counts.get(hostname, 0) + 1
        except Exception:
            pass

    top_tlds = [{"tld": k, "count": v} for k, v in sorted(tld_counts.items(), key=lambda x: x[1], reverse=True)[:5]]
    top_domains = [{"domain": k, "count": v} for k, v in sorted(domain_counts.items(), key=lambda x: x[1], reverse=True)[:5]]

    # Countries (registrant country from WHOIS)
    whois_countries_res = await db.execute(
        select(WHOISResult.registrant_country, func.count(WHOISResult.id).label("count"))
        .join(ThreatIntelligenceReport, ThreatIntelligenceReport.id == WHOISResult.report_id)
        .join(URLAnalysis, URLAnalysis.id == ThreatIntelligenceReport.analysis_id)
        .where(and_(base_filter, WHOISResult.registrant_country.isnot(None)))
        .group_by(WHOISResult.registrant_country)
        .order_by(text("count DESC"))
        .limit(5)
    )
    top_countries = [{"country": r[0], "count": r[1]} for r in whois_countries_res.all()]

    # Threat types
    threats_res = await db.execute(
        select(SafeBrowsingResult.threat_type, func.count(SafeBrowsingResult.id).label("count"))
        .join(ThreatIntelligenceReport, ThreatIntelligenceReport.id == SafeBrowsingResult.report_id)
        .join(URLAnalysis, URLAnalysis.id == ThreatIntelligenceReport.analysis_id)
        .where(and_(base_filter, SafeBrowsingResult.threat_type.isnot(None)))
        .group_by(SafeBrowsingResult.threat_type)
        .order_by(text("count DESC"))
    )
    threat_types = [{"threat_type": r[0], "count": r[1]} for r in threats_res.all()]

    return DashboardTrendsResponse(
        daily_trends=[p.model_dump() for p in daily],
        verdict_distribution=verdict,
        risk_band_distribution=bands,
        top_tlds=top_tlds,
        top_domains=top_domains,
        top_countries=top_countries,
        threat_types=threat_types,
    ).model_dump()


@router.get("/trends", response_model=DashboardTrendsResponse)
async def get_dashboard_trends(db: AsyncSessionDep, current_user: UserDep, days: int = Query(30, ge=7, le=90)) -> DashboardTrendsResponse:
    async def _producer():
        return await _load_dashboard_trends(db, current_user, days)

    cached = await cache_get_or_set(
        "dashboard", (str(current_user.id), "trends", str(days)), _producer,
        ttl=_settings.API_CACHE_TTL_SECONDS,
    )
    return DashboardTrendsResponse(**cached)
