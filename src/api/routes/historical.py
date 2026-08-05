"""
PhishGuard AI – Historical Intelligence API Routes
====================================================
FastAPI routes exposing all Phase 8 functionality.

Endpoints:
  GET    /api/historical/domain/{domain}/timeline
  GET    /api/historical/domain/{domain}/trust-history
  GET    /api/historical/domain/{domain}/trust-chart
  GET    /api/historical/domain/{domain}/evidence-history
  GET    /api/historical/domain/{domain}/infrastructure-history
  GET    /api/historical/domain/{domain}/reputation
  GET    /api/historical/domain/{domain}/forecast
  GET    /api/historical/domain/{domain}/probabilities
  GET    /api/historical/domain/{domain}/temporal-reasoning
  GET    /api/historical/domain/{domain}/before-after
  GET    /api/historical/domain/{domain}/summary
  GET    /api/historical/domain/{domain}/report
  GET    /api/historical/domain/{domain}/report/timeline
  GET    /api/historical/domain/{domain}/report/infrastructure
  GET    /api/historical/domain/{domain}/report/trust-evolution
  GET    /api/historical/domain/{domain}/report/risk-evolution
  POST   /api/historical/compare
  POST   /api/historical/search
  GET    /api/historical/knowledge-graph
  GET    /api/historical/knowledge-graph/summary
  GET    /api/historical/campaigns
  GET    /api/historical/campaigns/graph
  GET    /api/historical/stats
  POST   /api/historical/maintenance
  GET    /api/historical/performance
"""

from __future__ import annotations

from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from src.api.dependencies import get_db
from src.api.dependencies_historical import get_historical_service
from src.api.schemas_historical import (
    HistoricalSearchRequest,
    HistoricalCompareRequest,
    ScanRecordResponse,
    TrustHistoryPointResponse,
    TrustHistoryChartResponse,
    EvidenceHistoryPointResponse,
    TimelineEntryResponse,
    ChangeEventResponse,
    KnowledgeGraphResponse,
    CampaignResponse,
    ReputationSnapshotResponse,
    TemporalExplanationResponse,
    TrustChangeExplanationResponse,
    DomainSummaryResponse,
    ForecastResponse,
    ProbabilityEstimateResponse,
    HistoricalReportResponse,
    InfrastructureHistoryResponse,
    SearchResultResponse,
    HistoricalStatsResponse,
)
from src.services.historical_intelligence import HistoricalIntelligenceService

router = APIRouter(prefix="/api/historical", tags=["Historical Intelligence"])


# ═════════════════════════════════════════════════════════════════
#  DOMAIN-SPECIFIC ENDPOINTS
# ═════════════════════════════════════════════════════════════════


@router.get("/domain/{domain}/scans", response_model=List[ScanRecordResponse])
def get_domain_scans(
    domain: str,
    limit: int = Query(50, ge=1, le=500),
    historical: HistoricalIntelligenceService = Depends(get_historical_service),
) -> List[Dict[str, Any]]:
    """Get all historical scans for a domain."""
    return [s.to_dict() for s in historical.scan_store.get_scans_for_domain(domain, limit=limit)]


@router.get("/domain/{domain}/timeline", response_model=List[TimelineEntryResponse])
def get_domain_timeline(
    domain: str,
    historical: HistoricalIntelligenceService = Depends(get_historical_service),
) -> List[Dict[str, Any]]:
    """Get timeline of all events for a domain."""
    return historical.get_timeline(domain)


@router.get("/domain/{domain}/trust-history", response_model=List[TrustHistoryPointResponse])
def get_domain_trust_history(
    domain: str,
    historical: HistoricalIntelligenceService = Depends(get_historical_service),
) -> List[Dict[str, Any]]:
    """Get trust score history for a domain."""
    return historical.get_trust_history(domain)


@router.get("/domain/{domain}/trust-chart", response_model=TrustHistoryChartResponse)
def get_domain_trust_chart(
    domain: str,
    historical: HistoricalIntelligenceService = Depends(get_historical_service),
) -> Dict[str, Any]:
    """Get frontend-ready trust history chart data."""
    return historical.get_trust_history_chart(domain)


@router.get("/domain/{domain}/evidence-history", response_model=List[EvidenceHistoryPointResponse])
def get_domain_evidence_history(
    domain: str,
    historical: HistoricalIntelligenceService = Depends(get_historical_service),
) -> List[Dict[str, Any]]:
    """Get evidence count history for a domain."""
    return historical.get_evidence_history(domain)


@router.get("/domain/{domain}/infrastructure-history")
def get_domain_infrastructure_history(
    domain: str,
    historical: HistoricalIntelligenceService = Depends(get_historical_service),
) -> Dict[str, Any]:
    """Get infrastructure change history for a domain."""
    return historical.get_infrastructure_history(domain)


@router.get("/domain/{domain}/reputation", response_model=ReputationSnapshotResponse)
def get_domain_reputation(
    domain: str,
    historical: HistoricalIntelligenceService = Depends(get_historical_service),
) -> Dict[str, Any]:
    """Get reputation evolution analysis for a domain."""
    snapshot = historical.get_reputation_evolution(domain)
    return {
        "domain": snapshot.domain,
        "timestamp": snapshot.timestamp,
        "trust": {
            "current_score": snapshot.trust.current_score,
            "previous_score": snapshot.trust.previous_score,
            "delta": snapshot.trust.delta,
            "direction": snapshot.trust.direction,
            "volatility": snapshot.trust.volatility,
            "trend_label": snapshot.trust.trend_label,
            "explanation": snapshot.trust.explanation,
        },
        "confidence": {
            "current_score": snapshot.confidence.current_score,
            "previous_score": snapshot.confidence.previous_score,
            "delta": snapshot.confidence.delta,
            "direction": snapshot.confidence.direction,
            "trend_label": snapshot.confidence.trend_label,
            "explanation": snapshot.confidence.explanation,
        },
        "risk": {
            "current_score": snapshot.risk.current_score,
            "previous_score": snapshot.risk.previous_score,
            "delta": snapshot.risk.delta,
            "direction": snapshot.risk.direction,
            "peak_risk": snapshot.risk.peak_risk,
            "trend_label": snapshot.risk.trend_label,
            "explanation": snapshot.risk.explanation,
        },
        "evidence_quality": snapshot.evidence_quality,
        "reputation_velocity": snapshot.reputation_velocity,
        "trust_stability": snapshot.trust_stability,
        "historical_reputation_score": snapshot.historical_reputation_score,
        "sample_size": snapshot.sample_size,
        "explanations": snapshot.explanations,
    }


@router.get("/domain/{domain}/forecast", response_model=ForecastResponse)
def get_domain_forecast(
    domain: str,
    historical: HistoricalIntelligenceService = Depends(get_historical_service),
) -> Dict[str, Any]:
    """Get predictive forecast for a domain."""
    forecast = historical.get_forecast(domain)
    return {
        "domain": forecast.domain,
        "trust": {
            "metric": forecast.trust.metric,
            "current_value": forecast.trust.current_value,
            "predicted_value": forecast.trust.predicted_value,
            "lower_bound": forecast.trust.lower_bound,
            "upper_bound": forecast.trust.upper_bound,
            "trend_direction": forecast.trust.trend_direction,
            "reliability": forecast.trust.reliability,
            "explanation": forecast.trust.explanation,
        },
        "risk": {
            "metric": forecast.risk.metric,
            "current_value": forecast.risk.current_value,
            "predicted_value": forecast.risk.predicted_value,
            "lower_bound": forecast.risk.lower_bound,
            "upper_bound": forecast.risk.upper_bound,
            "trend_direction": forecast.risk.trend_direction,
            "reliability": forecast.risk.reliability,
            "explanation": forecast.risk.explanation,
        },
        "confidence": {
            "metric": forecast.confidence.metric,
            "current_value": forecast.confidence.current_value,
            "predicted_value": forecast.confidence.predicted_value,
            "lower_bound": forecast.confidence.lower_bound,
            "upper_bound": forecast.confidence.upper_bound,
            "trend_direction": forecast.confidence.trend_direction,
            "reliability": forecast.confidence.reliability,
            "explanation": forecast.confidence.explanation,
        },
        "reputation": {
            "metric": forecast.reputation.metric,
            "current_value": forecast.reputation.current_value,
            "predicted_value": forecast.reputation.predicted_value,
            "lower_bound": forecast.reputation.lower_bound,
            "upper_bound": forecast.reputation.upper_bound,
            "trend_direction": forecast.reputation.trend_direction,
            "reliability": forecast.reputation.reliability,
            "explanation": forecast.reputation.explanation,
        },
        "generated_at": forecast.generated_at,
    }


@router.get("/domain/{domain}/probabilities", response_model=List[ProbabilityEstimateResponse])
def get_domain_probabilities(
    domain: str,
    historical: HistoricalIntelligenceService = Depends(get_historical_service),
) -> List[Dict[str, Any]]:
    """Get probability estimates for future events."""
    return historical.get_probability_estimates(domain)


@router.get("/domain/{domain}/temporal-reasoning", response_model=List[TemporalExplanationResponse])
def get_domain_temporal_reasoning(
    domain: str,
    historical: HistoricalIntelligenceService = Depends(get_historical_service),
) -> List[Dict[str, Any]]:
    """Get temporal reasoning explanations for a domain."""
    explanations = historical.get_temporal_reasoning(domain)
    return [e.to_dict() for e in explanations]


@router.get("/domain/{domain}/before-after")
def get_domain_before_after(
    domain: str,
    max_pairs: int = Query(5, ge=1, le=20),
    historical: HistoricalIntelligenceService = Depends(get_historical_service),
) -> List[Dict[str, Any]]:
    """Get before/after comparisons for consecutive scans."""
    comparisons = historical.get_before_after_sequences(domain, max_pairs)
    import dataclasses
    return [dataclasses.asdict(c) for c in comparisons]


@router.get("/domain/{domain}/summary", response_model=DomainSummaryResponse)
def get_domain_summary(
    domain: str,
    historical: HistoricalIntelligenceService = Depends(get_historical_service),
) -> Dict[str, Any]:
    """Get consolidated summary for a domain."""
    return historical.get_domain_summary(domain)


# ═════════════════════════════════════════════════════════════════
#  REPORT ENDPOINTS
# ═════════════════════════════════════════════════════════════════


@router.get("/domain/{domain}/report", response_model=HistoricalReportResponse)
def get_domain_historical_report(
    domain: str,
    historical: HistoricalIntelligenceService = Depends(get_historical_service),
) -> Dict[str, Any]:
    """Generate comprehensive historical report for a domain."""
    return historical.generate_historical_report(domain)


@router.get("/domain/{domain}/report/timeline")
def get_domain_timeline_report(
    domain: str,
    historical: HistoricalIntelligenceService = Depends(get_historical_service),
) -> Dict[str, Any]:
    """Generate timeline report for a domain."""
    return historical.generate_timeline_report(domain)


@router.get("/domain/{domain}/report/infrastructure")
def get_domain_infrastructure_report(
    domain: str,
    historical: HistoricalIntelligenceService = Depends(get_historical_service),
) -> Dict[str, Any]:
    """Generate infrastructure report for a domain."""
    return historical.generate_infrastructure_report(domain)


@router.get("/domain/{domain}/report/trust-evolution")
def get_domain_trust_evolution_report(
    domain: str,
    historical: HistoricalIntelligenceService = Depends(get_historical_service),
) -> Dict[str, Any]:
    """Generate trust evolution report for a domain."""
    return historical.generate_trust_evolution_report(domain)


@router.get("/domain/{domain}/report/risk-evolution")
def get_domain_risk_evolution_report(
    domain: str,
    historical: HistoricalIntelligenceService = Depends(get_historical_service),
) -> Dict[str, Any]:
    """Generate risk evolution report for a domain."""
    return historical.generate_risk_evolution_report(domain)


# ═════════════════════════════════════════════════════════════════
#  COMPARISON & SEARCH
# ═════════════════════════════════════════════════════════════════


@router.post("/compare", response_model=TrustChangeExplanationResponse)
def compare_scans(
    request: HistoricalCompareRequest,
    historical: HistoricalIntelligenceService = Depends(get_historical_service),
) -> Dict[str, Any]:
    """Compare two scans and explain trust changes."""
    explanation = historical.explain_trust_change(request.scan_a_id, request.scan_b_id)
    if not explanation:
        raise HTTPException(status_code=404, detail="One or both scans not found")

    import dataclasses
    result = {
        "domain": explanation.domain,
        "reasons": explanation.reasons,
        "primary_driver": explanation.primary_driver,
        "secondary_factors": explanation.secondary_factors,
        "recommendations": explanation.recommendations,
        "confidence": explanation.confidence,
        "comparison": dataclasses.asdict(explanation.comparison) if explanation.comparison else None,
        "timestamp": explanation.timestamp,
    }
    return result


@router.post("/search", response_model=List[SearchResultResponse])
def search_historical(
    request: HistoricalSearchRequest,
    historical: HistoricalIntelligenceService = Depends(get_historical_service),
) -> List[Dict[str, Any]]:
    """Search historical scans."""
    from src.services.historical_intelligence.historical_search import SearchFilter

    filters = SearchFilter(
        domain=request.domain,
        verdict=request.verdict,
        min_trust=request.min_trust,
        max_trust=request.max_trust,
        start_date=request.start_date,
        end_date=request.end_date,
        limit=request.limit,
    )
    return historical.search(request.query, filters)


# ═════════════════════════════════════════════════════════════════
#  KNOWLEDGE GRAPH
# ═════════════════════════════════════════════════════════════════


@router.get("/knowledge-graph", response_model=KnowledgeGraphResponse)
def get_knowledge_graph(
    historical: HistoricalIntelligenceService = Depends(get_historical_service),
) -> Dict[str, Any]:
    """Get the knowledge graph visualization."""
    return historical.get_knowledge_graph_viz().to_dict()


@router.get("/knowledge-graph/summary")
def get_knowledge_graph_summary(
    historical: HistoricalIntelligenceService = Depends(get_historical_service),
) -> Dict[str, Any]:
    """Get knowledge graph summary."""
    return historical.generate_knowledge_graph_summary()


# ═════════════════════════════════════════════════════════════════
#  CAMPAIGNS
# ═════════════════════════════════════════════════════════════════


@router.get("/campaigns", response_model=List[CampaignResponse])
def get_campaigns(
    historical: HistoricalIntelligenceService = Depends(get_historical_service),
) -> List[Dict[str, Any]]:
    """Get all detected campaigns."""
    campaigns = historical.detect_campaigns()
    return [c.to_dict() for c in campaigns]


@router.get("/campaigns/graph")
def get_campaign_graph(
    historical: HistoricalIntelligenceService = Depends(get_historical_service),
) -> Dict[str, Any]:
    """Get campaign graph visualization."""
    return historical.get_campaign_graph_viz().to_dict()


# ═════════════════════════════════════════════════════════════════
#  STATS & MAINTENANCE
# ═════════════════════════════════════════════════════════════════


@router.get("/stats", response_model=HistoricalStatsResponse)
def get_historical_stats(
    historical: HistoricalIntelligenceService = Depends(get_historical_service),
) -> Dict[str, Any]:
    """Get historical intelligence system statistics."""
    total_scans = historical.scan_store.count_scans()
    all_domains = historical.scan_store.get_all_domains()
    domains_with_history = historical.scan_store.get_domains_with_multiple_scans()

    graph = historical.knowledge_graph
    campaigns = historical.campaign_detector.get_all_campaigns()

    return {
        "total_scans": total_scans,
        "unique_domains": len(all_domains),
        "domains_with_history": len(domains_with_history),
        "total_entities": graph.size(),
        "total_relations": len(graph.get_all_relations()),
        "total_campaigns": len(campaigns),
        "cache_stats": {
            "domain_scans": historical.performance_engine.cache.domain_scans.size,
            "domain_summaries": historical.performance_engine.cache.domain_summaries.size,
            "timeline": historical.performance_engine.cache.timeline_cache.size,
            "forecasts": historical.performance_engine.forecast_cache.size,
        },
    }


@router.get("/performance", response_model=Dict[str, Any])
def get_historical_performance(
    historical: HistoricalIntelligenceService = Depends(get_historical_service),
) -> Dict[str, Any]:
    """Get performance optimization report."""
    return historical.get_performance_report()


@router.post("/maintenance", response_model=Dict[str, Any])
def run_maintenance(
    historical: HistoricalIntelligenceService = Depends(get_historical_service),
) -> Dict[str, Any]:
    """Run background maintenance tasks."""
    return historical.run_maintenance()
