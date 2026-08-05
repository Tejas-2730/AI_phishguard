"""
PhishGuard – Phase 6 Intelligence Module Endpoints
====================================================
Exposes per-module intelligence data via dedicated GET endpoints.

Endpoints:
  GET  /trust/{analysis_id}       – Trust evaluation summary
  GET  /business/{analysis_id}     – Business identity intelligence
  GET  /domain/{analysis_id}       – Domain intelligence
  GET  /hosting/{analysis_id}      – Hosting intelligence
  GET  /privacy/{analysis_id}      – Privacy intelligence
  GET  /reviews/{analysis_id}      – Review intelligence
  GET  /evidence/{analysis_id}     – Evidence timeline
  GET  /explanations/{analysis_id} – Trust score explanations
  GET  /recommendations/{analysis_id} – AI recommendations
  GET  /timeline/{analysis_id}     – Trust timeline
  GET  /technology/{analysis_id}   – Technology intelligence
  GET  /popularity/{analysis_id}   – Popularity metrics
  GET  /fake-store/{analysis_id}   – Fake store detection
  GET  /scam-patterns/{analysis_id} – Scam pattern detection
  POST /analysis/{analysis_id}/ask – Ask AI about analysis
  GET  /export/{format}/{analysis_id} – Export reports (pdf/json/csv)
"""

from __future__ import annotations

import io
import json
import csv
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status

from app.core.dependencies import AsyncSessionDep, OptionalUserDep, AsyncSession
from app.models.analysis import URLAnalysis
from app.models.trust import (
    TrustScore, BusinessProfile, AIWebsiteIntelligence,
    TechnologyStack, PopularitySignals, PrivacyAnalysis,
    ShoppingAnalysis,
)
from app.schemas.api_schemas import (
    TrustDetailResponse, TrustEvaluationResponse,
    BusinessIdentityResponse, DomainIntelligenceResponse,
    HostingIntelligenceResponse, PrivacyIntelligenceResponse,
    ReviewIntelligenceResponse, EvidenceTimelineResponse,
    EvidenceItemResponse, ExplanationResponse,
    RecommendationResponse, TechnologyIntelligenceResponse,
    PopularityIntelligenceResponse, FakeStoreResponse,
    ScamPatternResponse, TrustTimelineResponse, TimelinePoint,
    ExportResponse, AskQuestionRequest, AskQuestionResponse,
    WebsiteIntelligenceReport,
)
from app.services.analysis_service import AnalysisService
from sqlalchemy import select

router = APIRouter()
_service = AnalysisService()


def _load_trust_evaluation_from_ai_intel(ai_intel: AIWebsiteIntelligence | None) -> dict[str, Any] | None:
    """Extract trust evaluation from AIWebsiteIntelligence JSONB fields."""
    if not ai_intel:
        return None
    try:
        trust_timeline = ai_intel.trust_timeline or {}
        conf_engine = ai_intel.confidence_engine or {}
        return {
            "understanding": ai_intel.understanding,
            "buying_advisor": ai_intel.buying_advisor,
            "fake_store": ai_intel.fake_store,
            "scam_patterns": ai_intel.scam_patterns,
            "content_analysis": ai_intel.content_analysis,
            "contact_verification": ai_intel.contact_verification,
            "product_analysis": ai_intel.product_analysis,
            "confidence_engine": conf_engine,
            "trust_timeline": trust_timeline,
        }
    except Exception:
        return None


async def _get_analysis_with_data(
    analysis_id: uuid.UUID,
    db: AsyncSession,
) -> tuple[URLAnalysis, dict[str, Any]]:
    """Fetch analysis and build the base response data dict."""
    from sqlalchemy.orm import selectinload
    from app.models.threat_intel import ThreatIntelligenceReport

    result = await db.execute(
        select(URLAnalysis)
        .options(
            selectinload(URLAnalysis.risk_score),
            selectinload(URLAnalysis.threat_intel)
            .selectinload(ThreatIntelligenceReport.virustotal),
            selectinload(URLAnalysis.threat_intel)
            .selectinload(ThreatIntelligenceReport.safe_browsing),
            selectinload(URLAnalysis.threat_intel)
            .selectinload(ThreatIntelligenceReport.abuseipdb),
        )
        .where(URLAnalysis.id == analysis_id)
    )
    analysis = result.scalar_one_or_none()
    if not analysis:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Analysis {analysis_id} not found",
        )

    # Build trust score response
    ts_result = await db.execute(
        select(TrustScore).where(TrustScore.analysis_id == analysis_id)
    )
    ts = ts_result.scalar_one_or_none()

    # Build AI intel
    ai_result = await db.execute(
        select(AIWebsiteIntelligence).where(AIWebsiteIntelligence.analysis_id == analysis_id)
    )
    ai_intel = ai_result.scalar_one_or_none()
    ai_data = _load_trust_evaluation_from_ai_intel(ai_intel)

    # Build business profile
    bp_result = await db.execute(
        select(BusinessProfile).where(BusinessProfile.analysis_id == analysis_id)
    )
    bp = bp_result.scalar_one_or_none()

    return analysis, {
        "ts": ts,
        "ai_intel": ai_intel,
        "ai_data": ai_data,
        "bp": bp,
    }


# ── GET /trust/{analysis_id} ────────────────────────────────────────────

@router.get(
    "/trust/{analysis_id}",
    response_model=TrustDetailResponse,
    summary="Get trust evaluation summary",
)
async def get_trust_intelligence(
    analysis_id: uuid.UUID,
    db: AsyncSessionDep,
) -> TrustDetailResponse:
    """Return the complete trust evaluation for an analyzed domain."""
    analysis, data = await _get_analysis_with_data(analysis_id, db)
    ts = data["ts"]

    trust_eval = None
    if ts:
        from src.services.evidence_engine.evidence_engine import (
            TrustEvaluationResult, TrustCategoryResult, EvidenceItem,
        )
        # Build trust evaluation from DB data
        categories_data = []
        evidence_items = []
        if data["ai_data"] and data["ai_data"].get("trust_timeline"):
            timeline = data["ai_data"]["trust_timeline"]
            if isinstance(timeline, dict):
                ev = timeline.get("evidence", [])
                if isinstance(ev, list):
                    evidence_items = [EvidenceItemResponse(
                        description=e.get("description", ""),
                        severity=e.get("severity", "neutral"),
                        source=e.get("source", "unknown"),
                        category=e.get("category", "general"),
                        confidence=e.get("confidence", 0.5),
                        timestamp=e.get("timestamp", ""),
                        recommendation=e.get("recommendation"),
                    ) for e in ev if isinstance(e, dict)]

        trust_eval = TrustEvaluationResponse(
            overall_trust_score=ts.overall_trust if ts else 50,
            overall_risk_score=100 - (ts.overall_trust if ts else 50),
            evidence_confidence="medium",
            privacy_grade="F",
            security_grade="F",
            shopping_recommendation="Proceed Carefully",
            executive_summary=f"Trust score: {ts.overall_trust if ts else 50}/100",
            categories=categories_data,
            evidence=evidence_items,
            total_evidence_items=len(evidence_items),
        )

    return TrustDetailResponse(
        overall_trust=ts.overall_trust if ts else None,
        overall_risk_score=100 - (ts.overall_trust if ts else 50),
        overall_trust_score=ts.overall_trust if ts else None,
        security_score=ts.security_score if ts else None,
        business_score=ts.business_score if ts else None,
        shopping_score=ts.shopping_score if ts else None,
        privacy_score=ts.privacy_score if ts else None,
        community_score=ts.community_score if ts else None,
        trust_evaluation=trust_eval,
        executive_summary=f"Trust score: {ts.overall_trust if ts else 50}/100" if ts else None,
    )


# ── GET /business/{analysis_id} ─────────────────────────────────────────

@router.get(
    "/business/{analysis_id}",
    response_model=BusinessIdentityResponse,
    summary="Get business identity intelligence",
)
async def get_business_intelligence(
    analysis_id: uuid.UUID,
    db: AsyncSessionDep,
) -> BusinessIdentityResponse:
    """Return business identity, verification, and transparency data."""
    _, data = await _get_analysis_with_data(analysis_id, db)
    bp = data["bp"]
    ai_data = data["ai_data"]

    # Extract enhanced Phase 6 fields from AIWebsiteIntelligence.understanding JSONB
    understanding = {}
    if ai_data and isinstance(ai_data, dict):
        understanding = ai_data.get("understanding", {}) or {}

    return BusinessIdentityResponse(
        company_name=bp.company_name if bp else understanding.get("company_name"),
        brand_name=understanding.get("brand_name"),
        business_description=understanding.get("business_description") or understanding.get("summary"),
        industry=understanding.get("industry"),
        industry_confidence=understanding.get("industry_confidence"),
        company_size=understanding.get("company_size"),
        estimated_employees=understanding.get("estimated_employees"),
        years_in_business=understanding.get("years_in_business"),
        social_media=understanding.get("social_media", {}),
        business_confidence_score=bp.transparency_score if bp else 50,
        verification_status="verified" if (bp and not bp.owner_hidden) else "partial" if (bp and bp.company_name) else "unverified",
        transparency_score=bp.transparency_score if bp else 50,
        owner_hidden=bp.owner_hidden if bp else True,
    )


# ── GET /domain/{analysis_id} ───────────────────────────────────────────

@router.get(
    "/domain/{analysis_id}",
    response_model=DomainIntelligenceResponse,
    summary="Get domain intelligence",
)
async def get_domain_intelligence(
    analysis_id: uuid.UUID,
    db: AsyncSessionDep,
) -> DomainIntelligenceResponse:
    """Return domain registration intelligence, registrar reputation, risk indicators."""
    from app.models.phase6 import DomainIntelligence as DomainIntelModel
    result = await db.execute(
        select(DomainIntelModel).where(DomainIntelModel.analysis_id == analysis_id)
    )
    di = result.scalar_one_or_none()

    if not di:
        # Try constructing from AIWebsiteIntelligence
        _, data = await _get_analysis_with_data(analysis_id, db)
        if data["ai_data"] and data["ai_data"].get("trust_timeline"):
            tl = data["ai_data"]["trust_timeline"]
            whois_days = tl.get("domain_age_days", 0) if isinstance(tl, dict) else 0
            return DomainIntelligenceResponse(
                domain_age_days=whois_days,
                domain_trust_score=min(100, max(0, whois_days // 36)),
                domain_confidence="low" if whois_days < 30 else "medium",
            )
        return DomainIntelligenceResponse()

    return DomainIntelligenceResponse(
        registrar=di.registrar,
        registrar_reputation=di.registrar_reputation,
        registrar_score=di.registrar_score,
        is_high_risk_registrar=di.is_high_risk_registrar,
        dnssec_enabled=di.dnssec_enabled,
        dnssec_status=di.dnssec_status,
        name_servers=di.name_servers or [],
        creation_date=di.creation_date,
        expiry_date=di.expiry_date,
        domain_age_days=di.domain_age_days,
        domain_age_years=di.domain_age_years,
        days_until_expiry=di.days_until_expiry,
        is_expiring_soon=di.is_expiring_soon,
        renewal_frequency=di.renewal_frequency,
        domain_timeline=di.domain_timeline or [],
        risk_indicators=di.risk_indicators or [],
        domain_trust_score=di.domain_trust_score,
        domain_confidence=di.domain_confidence,
    )


# ── GET /hosting/{analysis_id} ──────────────────────────────────────────

@router.get(
    "/hosting/{analysis_id}",
    response_model=HostingIntelligenceResponse,
    summary="Get hosting intelligence",
)
async def get_hosting_intelligence(
    analysis_id: uuid.UUID,
    db: AsyncSessionDep,
) -> HostingIntelligenceResponse:
    """Return hosting provider, ASN, cloud, and infrastructure details."""
    from app.models.phase6 import HostingInfo
    result = await db.execute(
        select(HostingInfo).where(HostingInfo.analysis_id == analysis_id)
    )
    hi = result.scalar_one_or_none()

    if not hi:
        return HostingIntelligenceResponse()

    return HostingIntelligenceResponse(
        hosting_provider=hi.hosting_provider,
        cloud_provider=hi.cloud_provider,
        hosting_type=hi.hosting_type,
        is_shared_hosting=hi.is_shared_hosting,
        asn=hi.asn,
        asn_organization=hi.asn_organization,
        country=hi.country,
        hostname=hi.hostname,
        reverse_ip_lookup=hi.reverse_ip_lookup,
        hosting_score=hi.hosting_score,
        hosting_confidence=hi.hosting_confidence,
        reasons=hi.reasons or [],
    )


# ── GET /privacy/{analysis_id} ──────────────────────────────────────────

@router.get(
    "/privacy/{analysis_id}",
    response_model=PrivacyIntelligenceResponse,
    summary="Get privacy intelligence",
)
async def get_privacy_intelligence(
    analysis_id: uuid.UUID,
    db: AsyncSessionDep,
) -> PrivacyIntelligenceResponse:
    """Return privacy audit results with tracking and fingerprinting details."""
    from app.models.phase6 import PrivacyProfile
    result = await db.execute(
        select(PrivacyProfile).where(PrivacyProfile.analysis_id == analysis_id)
    )
    pp = result.scalar_one_or_none()

    if not pp:
        # Fallback to legacy PrivacyAnalysis
        pr_result = await db.execute(
            select(PrivacyAnalysis).where(PrivacyAnalysis.analysis_id == analysis_id)
        )
        pa = pr_result.scalar_one_or_none()
        if pa:
            return PrivacyIntelligenceResponse(
                privacy_policy_exists=pa.privacy_policy_exists,
                cookie_policy_exists=pa.cookie_policy_exists,
                trackers_count=pa.trackers_count,
                ads_count=pa.ads_count,
                third_party_requests=pa.third_party_requests,
                privacy_score=pa.privacy_score,
            )
        return PrivacyIntelligenceResponse()

    return PrivacyIntelligenceResponse(
        privacy_policy_exists=pp.privacy_policy_exists,
        cookie_policy_exists=pp.cookie_policy_exists,
        trackers_count=pp.trackers_count,
        ads_count=pp.ads_count,
        third_party_requests=pp.third_party_requests,
        fingerprinting_detected=pp.fingerprinting_detected,
        session_replay_detected=pp.session_replay_detected,
        cross_site_requests=pp.cross_site_requests,
        privacy_score=pp.privacy_score,
        privacy_grade=pp.privacy_grade,
    )


# ── GET /reviews/{analysis_id} ──────────────────────────────────────────

@router.get(
    "/reviews/{analysis_id}",
    response_model=ReviewIntelligenceResponse,
    summary="Get review intelligence",
)
async def get_review_intelligence(
    analysis_id: uuid.UUID,
    db: AsyncSessionDep,
) -> ReviewIntelligenceResponse:
    """Return aggregated review data from multiple providers."""
    from app.models.phase6 import ReviewAggregate
    result = await db.execute(
        select(ReviewAggregate).where(ReviewAggregate.analysis_id == analysis_id)
    )
    ra = result.scalar_one_or_none()

    if not ra:
        return ReviewIntelligenceResponse()

    return ReviewIntelligenceResponse(
        average_rating=ra.average_rating,
        total_reviews=ra.total_reviews,
        total_sources=ra.total_sources,
        overall_review_score=ra.overall_review_score,
        review_confidence=ra.review_confidence,
        fake_review_probability=ra.fake_review_probability,
        reddit_sentiment=ra.reddit_sentiment,
        reddit_mentions=ra.reddit_mentions,
        top_complaints=ra.top_complaints or [],
        top_positive_feedback=ra.top_positive_feedback or [],
        ai_review_summary=ra.ai_review_summary,
    )


# ── GET /evidence/{analysis_id} ─────────────────────────────────────────

@router.get(
    "/evidence/{analysis_id}",
    response_model=EvidenceTimelineResponse,
    summary="Get evidence timeline",
)
async def get_evidence_timeline(
    analysis_id: uuid.UUID,
    db: AsyncSessionDep,
) -> EvidenceTimelineResponse:
    """Return chronological evidence items found during analysis."""
    from app.models.phase6 import EvidenceTimeline as EvidenceModel

    result = await db.execute(
        select(EvidenceModel)
        .where(EvidenceModel.analysis_id == analysis_id)
        .order_by(EvidenceModel.evidence_timestamp.desc())
    )
    ev_items = result.scalars().all()

    if not ev_items:
        # Fallback to AIWebsiteIntelligence JSONB
        _, data = await _get_analysis_with_data(analysis_id, db)
        if data["ai_data"] and data["ai_data"].get("trust_timeline"):
            tl = data["ai_data"]["trust_timeline"]
            evidence_list = tl.get("evidence", []) if isinstance(tl, dict) else []
            if evidence_list:
                evidence_resp = [
                    EvidenceItemResponse(
                        description=e.get("description", ""),
                        severity=e.get("severity", "neutral"),
                        source=e.get("source", "unknown"),
                        category=e.get("category", "general"),
                        confidence=e.get("confidence", 0.5),
                        timestamp=e.get("timestamp", ""),
                        recommendation=e.get("recommendation"),
                    )
                    for e in evidence_list if isinstance(e, dict)
                ]
                pos = sum(1 for e in evidence_resp if e.severity == "positive")
                neg = sum(1 for e in evidence_resp if e.severity == "negative")
                neu = sum(1 for e in evidence_resp if e.severity == "neutral")
                return EvidenceTimelineResponse(
                    evidence=evidence_resp,
                    total_items=len(evidence_resp),
                    positive_count=pos,
                    negative_count=neg,
                    neutral_count=neu,
                )
        return EvidenceTimelineResponse()

    evidence_resp = [
        EvidenceItemResponse(
            description=ev.description,
            severity=ev.severity,
            source=ev.source,
            category=ev.category,
            confidence=ev.confidence,
            timestamp=ev.evidence_timestamp,
            recommendation=ev.recommendation,
            detail=ev.detail,
        )
        for ev in ev_items
    ]

    pos = sum(1 for e in evidence_resp if e.severity == "positive")
    neg = sum(1 for e in evidence_resp if e.severity == "negative")
    neu = sum(1 for e in evidence_resp if e.severity == "neutral")

    return EvidenceTimelineResponse(
        evidence=evidence_resp,
        total_items=len(evidence_resp),
        positive_count=pos,
        negative_count=neg,
        neutral_count=neu,
    )


# ── GET /explanations/{analysis_id} ─────────────────────────────────────

@router.get(
    "/explanations/{analysis_id}",
    response_model=ExplanationResponse,
    summary="Get trust score explanations",
)
async def get_explanations(
    analysis_id: uuid.UUID,
    db: AsyncSessionDep,
) -> ExplanationResponse:
    """Return human-readable explanations for trust scores."""
    _, data = await _get_analysis_with_data(analysis_id, db)
    ts = data["ts"]

    if not ts:
        return ExplanationResponse()

    positive_signals = []
    negative_signals = []

    if ts.security_score >= 70:
        positive_signals.append({"signal": "Strong security posture", "score": ts.security_score})
    elif ts.security_score < 40:
        negative_signals.append({"signal": "Weak security posture", "score": ts.security_score})

    if ts.business_score >= 60:
        positive_signals.append({"signal": "Verified business information", "score": ts.business_score})
    elif ts.business_score < 30:
        negative_signals.append({"signal": "Limited business verification", "score": ts.business_score})

    if ts.shopping_score >= 60:
        positive_signals.append({"signal": "Good shopping safety", "score": ts.shopping_score})
    elif ts.shopping_score < 30:
        negative_signals.append({"signal": "Poor shopping safety indicators", "score": ts.shopping_score})

    if ts.privacy_score >= 60:
        positive_signals.append({"signal": "Strong privacy practices", "score": ts.privacy_score})
    elif ts.privacy_score < 30:
        negative_signals.append({"signal": "Weak privacy protections", "score": ts.privacy_score})

    overall = ts.overall_trust
    if overall >= 80:
        summary = f"This website appears trustworthy with an overall trust score of {overall}/100. Multiple categories show strong signals."
    elif overall >= 60:
        summary = f"This website has moderate trust (overall score: {overall}/100). Review specific warnings before proceeding."
    elif overall >= 40:
        summary = f"This website has significant trust concerns (overall score: {overall}/100). Avoid sharing personal information."
    else:
        summary = f"This website appears unsafe (overall score: {overall}/100). Strong evidence of scam or phishing activity."

    return ExplanationResponse(
        positive_signals=positive_signals,
        negative_signals=negative_signals,
        positive_factors=[s["signal"] for s in positive_signals],
        risk_factors=[s["signal"] for s in negative_signals],
        human_readable_summary=summary,
        confidence_explanation=f"Based on {len(positive_signals)} positive and {len(negative_signals)} negative signals across all trust categories.",
    )


# ── GET /recommendations/{analysis_id} ──────────────────────────────────

@router.get(
    "/recommendations/{analysis_id}",
    response_model=RecommendationResponse,
    summary="Get AI recommendations",
)
async def get_recommendations(
    analysis_id: uuid.UUID,
    db: AsyncSessionDep,
) -> RecommendationResponse:
    """Return AI recommendations for interacting with the website."""
    _, data = await _get_analysis_with_data(analysis_id, db)
    ts = data["ts"]
    ai_data = data["ai_data"]

    if not ts:
        return RecommendationResponse()

    buying_rec = "Proceed Carefully"
    if ai_data:
        buying_advisor = ai_data.get("buying_advisor") if isinstance(ai_data, dict) else None
        if buying_advisor and isinstance(buying_advisor, dict):
            buying_rec = buying_advisor.get("buying_recommendation", buying_rec)

    overall_trust = ts.overall_trust
    safe_browse = overall_trust >= 60
    safe_buy = overall_trust >= 70 and ts.shopping_score >= 60
    safe_download = overall_trust >= 50
    safe_login = overall_trust >= 50
    safe_card = overall_trust >= 80 and ts.privacy_score >= 70
    safe_children = overall_trust >= 70
    safe_business = overall_trust >= 75

    return RecommendationResponse(
        overall_verdict="legitimate" if overall_trust >= 60 else "suspicious" if overall_trust >= 40 else "unsafe",
        safe_to_browse=safe_browse,
        safe_to_buy=safe_buy,
        safe_to_download=safe_download,
        safe_to_login=safe_login,
        safe_to_enter_card=safe_card,
        safe_for_children=safe_children,
        safe_for_business=safe_business,
        buying_recommendation=buying_rec,
        recommendation_confidence="high" if ts.overall_trust >= 80 else "medium" if ts.overall_trust >= 50 else "low",
    )


# ── GET /timeline/{analysis_id} ─────────────────────────────────────────

@router.get(
    "/timeline/{analysis_id}",
    response_model=TrustTimelineResponse,
    summary="Get trust timeline events",
)
async def get_trust_timeline(
    analysis_id: uuid.UUID,
    db: AsyncSessionDep,
) -> TrustTimelineResponse:
    """Return chronological trust timeline for the domain."""
    _, data = await _get_analysis_with_data(analysis_id, db)
    ai_data = data["ai_data"]

    events = []

    if ai_data and ai_data.get("trust_timeline"):
        tl = ai_data["trust_timeline"]
        if isinstance(tl, dict):
            domain_created = tl.get("domain_created", "")
            if domain_created and domain_created != "Unknown":
                events.append(TimelinePoint(
                    event="Domain Registered",
                    date=domain_created,
                    detail="Initial domain registration",
                    severity="positive",
                ))
            cert_issued = tl.get("certificate_issued", "")
            if cert_issued and cert_issued != "Unknown":
                events.append(TimelinePoint(
                    event="SSL Certificate Issued",
                    date=cert_issued,
                    detail="Secure connection established",
                    severity="positive",
                ))
            last_scan = tl.get("last_scan", "")
            if last_scan:
                events.append(TimelinePoint(
                    event="Last Full Scan",
                    date=last_scan,
                    detail="Complete trust analysis performed",
                    severity="neutral",
                ))
            current_scan = tl.get("current_scan", "")
            if current_scan:
                events.append(TimelinePoint(
                    event="Current Analysis",
                    date=current_scan,
                    detail="Latest trust evaluation completed",
                    severity="neutral",
                ))

    # Add evidence timeline events
    from app.models.phase6 import EvidenceTimeline as EvidenceModel
    ev_result = await db.execute(
        select(EvidenceModel)
        .where(EvidenceModel.analysis_id == analysis_id)
        .order_by(EvidenceModel.evidence_timestamp.desc())
        .limit(20)
    )
    for ev in ev_result.scalars().all():
        events.append(TimelinePoint(
            event=ev.category,
            date=ev.evidence_timestamp,
            detail=ev.description[:200],
            severity=ev.severity,
        ))

    return TrustTimelineResponse(events=events, total_events=len(events))


# ── GET /technology/{analysis_id} ───────────────────────────────────────

@router.get(
    "/technology/{analysis_id}",
    response_model=TechnologyIntelligenceResponse,
    summary="Get technology intelligence",
)
async def get_technology_intelligence(
    analysis_id: uuid.UUID,
    db: AsyncSessionDep,
) -> TechnologyIntelligenceResponse:
    """Return detected technology stack with risk scoring."""
    from app.models.phase6 import TechnologyProfile

    result = await db.execute(
        select(TechnologyProfile).where(TechnologyProfile.analysis_id == analysis_id)
    )
    tp = result.scalar_one_or_none()

    if not tp:
        # Fallback to legacy TechnologyStack
        ts_result = await db.execute(
            select(TechnologyStack).where(TechnologyStack.analysis_id == analysis_id)
        )
        legacy_ts = ts_result.scalar_one_or_none()
        if legacy_ts:
            def _safe_list(d):
                if isinstance(d, dict):
                    return d.get("list", [])
                return []

            return TechnologyIntelligenceResponse(
                frameworks=_safe_list(legacy_ts.frameworks),
                platforms=_safe_list(legacy_ts.platforms),
                servers=_safe_list(legacy_ts.servers),
                cdn=_safe_list(legacy_ts.cdn),
                analytics=_safe_list(legacy_ts.analytics),
                languages=_safe_list(legacy_ts.languages),
            )
        return TechnologyIntelligenceResponse()

    return TechnologyIntelligenceResponse(
        frameworks=tp.frameworks or [],
        platforms=tp.platforms or [],
        servers=tp.servers or [],
        cdn=tp.cdn or [],
        analytics=tp.analytics or [],
        languages=tp.languages or [],
        payment_processors=tp.payment_processors or [],
        security_technology=tp.security_technology or [],
        ecommerce_platforms=tp.ecommerce_platforms or [],
        technology_risk_score=tp.technology_risk_score,
        technology_confidence=tp.technology_confidence,
    )


# ── GET /popularity/{analysis_id} ───────────────────────────────────────

@router.get(
    "/popularity/{analysis_id}",
    response_model=PopularityIntelligenceResponse,
    summary="Get popularity metrics",
)
async def get_popularity_intelligence(
    analysis_id: uuid.UUID,
    db: AsyncSessionDep,
) -> PopularityIntelligenceResponse:
    """Return popularity and web presence metrics."""
    from app.models.phase6 import PopularityMetrics

    result = await db.execute(
        select(PopularityMetrics).where(PopularityMetrics.analysis_id == analysis_id)
    )
    pm = result.scalar_one_or_none()

    if not pm:
        # Fallback to legacy PopularitySignals
        ps_result = await db.execute(
            select(PopularitySignals).where(PopularitySignals.analysis_id == analysis_id)
        )
        ps = ps_result.scalar_one_or_none()
        if ps:
            return PopularityIntelligenceResponse(
                popularity_score=ps.popularity_score,
                brand_recognition=ps.brand_recognition,
                traffic_confidence=ps.traffic_confidence,
                market_presence=ps.market_presence,
            )
        return PopularityIntelligenceResponse()

    return PopularityIntelligenceResponse(
        popularity_score=pm.popularity_score,
        brand_recognition=pm.brand_recognition,
        traffic_confidence=pm.traffic_confidence,
        market_presence=pm.market_presence,
        estimated_traffic=pm.estimated_traffic,
        social_media_presence=pm.social_media_presence or {},
    )


# ── GET /fake-store/{analysis_id} ───────────────────────────────────────

@router.get(
    "/fake-store/{analysis_id}",
    response_model=FakeStoreResponse,
    summary="Get fake store detection results",
)
async def get_fake_store_intelligence(
    analysis_id: uuid.UUID,
    db: AsyncSessionDep,
) -> FakeStoreResponse:
    """Return fake store detection analysis."""
    _, data = await _get_analysis_with_data(analysis_id, db)
    ai_data = data["ai_data"]

    if ai_data and ai_data.get("fake_store"):
        fs = ai_data["fake_store"]
        return FakeStoreResponse(
            is_fake_store=fs.get("is_fake_store", False),
            fake_store_probability=fs.get("fake_store_probability", 0.0),
            indicators=fs.get("indicators", []),
            has_massive_discounts=fs.get("has_massive_discounts", False),
            missing_contact=fs.get("missing_contact", False),
            missing_legal_pages=fs.get("missing_legal_pages", False),
        )

    return FakeStoreResponse()


# ── GET /scam-patterns/{analysis_id} ────────────────────────────────────

@router.get(
    "/scam-patterns/{analysis_id}",
    response_model=ScamPatternResponse,
    summary="Get scam pattern detection results",
)
async def get_scam_pattern_intelligence(
    analysis_id: uuid.UUID,
    db: AsyncSessionDep,
) -> ScamPatternResponse:
    """Return scam pattern detection analysis."""
    _, data = await _get_analysis_with_data(analysis_id, db)
    ai_data = data["ai_data"]

    if ai_data and ai_data.get("scam_patterns"):
        sp = ai_data["scam_patterns"]
        return ScamPatternResponse(
            scam_probability=sp.get("scam_probability", 0.0),
            fake_countdown_timers=sp.get("fake_countdown_timers", False),
            fake_discounts=sp.get("fake_discounts", False),
            fake_support=sp.get("fake_support", False),
            subscription_trap=sp.get("subscription_trap", False),
            crypto_scam=sp.get("crypto_scam", False),
            investment_scam=sp.get("investment_scam", False),
            romance_scam=sp.get("romance_scam", False),
            dropshipping_patterns=sp.get("dropshipping_patterns", False),
            impossible_prices=sp.get("impossible_prices", False),
            detected_patterns=sp.get("detected_patterns", []),
        )

    return ScamPatternResponse()


# ── POST /analysis/{analysis_id}/ask ────────────────────────────────────

@router.post(
    "/analysis/{analysis_id}/ask",
    response_model=AskQuestionResponse,
    summary="Ask AI about an analysis",
)
async def ask_analysis_question(
    analysis_id: uuid.UUID,
    body: AskQuestionRequest,
    db: AsyncSessionDep,
    current_user: OptionalUserDep,
) -> AskQuestionResponse:
    """Ask contextual questions about the website's trust analysis results."""
    result = await db.execute(
        select(URLAnalysis).where(URLAnalysis.id == analysis_id)
    )
    analysis = result.scalar_one_or_none()

    if not analysis:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Analysis {analysis_id} not found",
        )

    response_data = await _service._build_response(analysis, db)

    from src.services.question_answering.question_answering import AIQuestionAnsweringService
    qa_service = AIQuestionAnsweringService()
    answer_text = qa_service.answer_question(body.question, response_data.model_dump())

    return AskQuestionResponse(answer=answer_text)


# ── GET /export/{format}/{analysis_id} ──────────────────────────────────

@router.get(
    "/export/{export_format}/{analysis_id}",
    response_model=ExportResponse,
    summary="Export analysis report",
)
async def export_analysis(
    analysis_id: uuid.UUID,
    export_format: str,
    db: AsyncSessionDep,
) -> ExportResponse:
    """Export analysis results in PDF, JSON, or CSV format."""
    result = await db.execute(
        select(URLAnalysis).where(URLAnalysis.id == analysis_id)
    )
    analysis = result.scalar_one_or_none()

    if not analysis:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Analysis {analysis_id} not found",
        )

    response_data = await _service._build_response(analysis, db)
    data_dict = response_data.model_dump()
    data_dict["analysis_id"] = str(data_dict.get("analysis_id", analysis_id))
    data_dict["exported_at"] = datetime.now(timezone.utc).isoformat()

    filename = f"phishguard_report_{analysis_id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"

    if export_format == "json":
        json_str = json.dumps(data_dict, indent=2, default=str)
        return ExportResponse(
            filename=f"{filename}.json",
            format="json",
            content_type="application/json",
            data=json_str,
            size_bytes=len(json_str.encode("utf-8")),
        )

    elif export_format == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["Field", "Value"])
        for key, val in data_dict.items():
            if isinstance(val, (list, dict)):
                writer.writerow([key, json.dumps(val, default=str)])
            else:
                writer.writerow([key, str(val) if val is not None else ""])
        csv_str = output.getvalue()
        return ExportResponse(
            filename=f"{filename}.csv",
            format="csv",
            content_type="text/csv",
            data=csv_str,
            size_bytes=len(csv_str.encode("utf-8")),
        )

    elif export_format == "pdf":
        # Return JSON as fallback for PDF (PDF generation requires ReportLab or similar)
        json_str = json.dumps(data_dict, indent=2, default=str)
        return ExportResponse(
            filename=f"{filename}.json",
            format="json",
            content_type="application/json",
            data=json_str,
            size_bytes=len(json_str.encode("utf-8")),
            download_url=f"/api/v1/analysis/{analysis_id}",
        )

    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail=f"Unsupported export format: {export_format}. Supported: json, csv, pdf",
    )


# ── POST /assistant/ask ─────────────────────────────────────────────────

@router.post(
    "/assistant/ask",
    response_model=AskQuestionResponse,
    summary="Ask AI general security or domain-specific questions",
)
async def ask_general_assistant(
    body: AskQuestionRequest,
    db: AsyncSessionDep,
) -> AskQuestionResponse:
    """General AI security assistant that handles both general queries and domain context lookup."""
    import re
    question = body.question
    q = question.lower()
    
    # Simple regex to find a domain in the question (e.g. apple.com or https://example.com/page)
    domain_match = re.search(r'(?:https?://)?(?:www\.)?([a-zA-Z0-9-]+\.[a-zA-Z]{2,})', question)
    domain = None
    if domain_match:
        domain = domain_match.group(1).lower()
        
    analysis = None
    if domain:
        # Search URLAnalysis DB for this domain
        result = await db.execute(
            select(URLAnalysis)
            .where(URLAnalysis.url.like(f"%{domain}%"))
            .order_by(URLAnalysis.created_at.desc())
            .limit(1)
        )
        analysis = result.scalar_one_or_none()

    if analysis:
        response_data = await _service._build_response(analysis, db)
        from src.services.question_answering.question_answering import AIQuestionAnsweringService
        qa_service = AIQuestionAnsweringService()
        answer = qa_service.answer_question(question, response_data.model_dump())
        return AskQuestionResponse(answer=f"**[Security context: {domain}]**\n\n{answer}")
    
    # Fallback to general Q&A rule engine
    if "what is phishguard" in q or "about phishguard" in q:
        answer = "PhishGuard AI is an advanced enterprise-grade Phishing Detection and Website Intelligence platform. It uses a machine learning ensemble model (Random Forest, XGBoost, and Deep Neural Networks) combined with real-time threat intelligence feeds and heuristic analysis to evaluate website safety, trust score, and potential scam patterns."
    elif "ml model" in q or "machine learning" in q or "ensemble" in q or "model" in q:
        answer = "PhishGuard uses a three-model machine learning ensemble:\n\n1. **Random Forest**: Highly interpretable and fast tree ensemble.\n2. **XGBoost**: Gradient boosted trees optimized for maximum detection accuracy.\n3. **Deep Neural Network (DNN)**: A Keras-built neural network to find complex non-linear patterns in website infrastructure.\n\nPredictions are aggregated using weighted confidence voting."
    elif "shap" in q or "explainability" in q or "explain" in q:
        answer = "SHAP (SHapley Additive exPlanations) is a game-theoretic approach to explain individual predictions. It calculates the mathematical contribution (positive or negative impact) of each feature (like SSL certificate validity, domain age, URL length) toward the final risk score, showing exactly why a website was flagged."
    elif "threat intelligence" in q or "reputation" in q or "virustotal" in q:
        answer = "PhishGuard integrates live threat intelligence from industry-standard sources, including Google Safe Browsing, VirusTotal, and AbuseIPDB, to check the domain reputation, block status, and malicious hosting activity."
    elif "how to use" in q or "how do i scan" in q:
        answer = "To scan a website, go to the 'Scan URL' section in the sidebar, input the full web address, and click 'Run Security Diagnostics'. Within seconds, PhishGuard will execute feature extraction, ML inference, threat intel queries, and generate a complete security report."
    else:
        answer = "Hello! I am your AI Security Analyst.\n\nI can answer questions about specific scanned websites (e.g., 'Can I buy from apple.com?') or explain how PhishGuard's detection models work (e.g., 'What is SHAP?', 'Which ML models do you use?').\n\n*Tip: Include a scanned domain name in your message if you want to inspect a specific website's threat profile!*"
        
    return AskQuestionResponse(answer=answer)

