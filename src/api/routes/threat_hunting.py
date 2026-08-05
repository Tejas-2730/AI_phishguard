"""
PhishGuard AI – Threat Hunting API Routes
============================================
Phase 15: REST API endpoints for AI Autonomous Threat Hunting & Cyber Knowledge Graph.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException

from src.api.dependencies_soc import get_soc_service
from src.api.schemas_threat_hunting import (
    AddEntityRequest,
    KnowledgeGraphVisualizationResponse,
    KnowledgeGraphStatsResponse,
    HuntPlanResponse,
    HuntResultResponse,
    ScheduleHuntResponse,
    PredictionResponse,
    ExecutiveSummaryResponse,
    ThreatGraphReportResponse,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/soc/hunt", tags=["threat-hunting"])


def _get_hunter(soc=Depends(get_soc_service)) -> Any:
    """Get the threat hunting orchestrator from SOC service."""
    if not hasattr(soc, 'threat_hunter') or soc.threat_hunter is None:
        raise HTTPException(status_code=503, detail="Threat Hunting not available")
    return soc.threat_hunter


# ── Knowledge Graph Endpoints ────────────────────────────────────────────────

@router.post("/knowledge/entity", response_model=Dict[str, Any])
async def add_entity(
    request: AddEntityRequest,
    hunter: Any = Depends(_get_hunter),
):
    """Add an entity to the Cyber Knowledge Graph."""
    result = hunter.add_entity(
        entity_type=request.entity_type,
        name=request.name,
        label=request.label,
        properties=request.properties,
        tags=request.tags,
        source=request.source,
        confidence=request.confidence,
        risk_score=request.risk_score,
    )
    if not result:
        raise HTTPException(status_code=400, detail="Failed to add entity")
    return result


@router.get("/knowledge/visualization", response_model=KnowledgeGraphVisualizationResponse)
async def knowledge_graph_visualization(
    hunter: Any = Depends(_get_hunter),
):
    """Get the knowledge graph for visualization."""
    return hunter.get_knowledge_graph_visualization()


@router.get("/knowledge/stats", response_model=KnowledgeGraphStatsResponse)
async def knowledge_graph_stats(
    hunter: Any = Depends(_get_hunter),
):
    """Get knowledge graph statistics."""
    return hunter.get_knowledge_graph_stats()


@router.get("/knowledge/query", response_model=Dict[str, Any])
async def query_knowledge_graph(
    entity_type: Optional[str] = None,
    query: str = "",
    tags: Optional[str] = None,
    hunter: Any = Depends(_get_hunter),
):
    """Query the knowledge graph."""
    tag_list = tags.split(",") if tags else None
    return hunter.query_knowledge_graph(
        entity_type=entity_type,
        query=query,
        tags=tag_list,
    )


@router.get("/knowledge/entity/{entity_id}", response_model=Dict[str, Any])
async def get_entity(
    entity_id: str,
    hunter: Any = Depends(_get_hunter),
):
    """Get detailed information about a specific entity."""
    node = hunter.knowledge_graph.get_node(entity_id)
    if not node:
        raise HTTPException(status_code=404, detail="Entity not found")
    return node.to_dict()


# ── Threat Hunting Endpoints ─────────────────────────────────────────────────

@router.post("/plan", response_model=HuntPlanResponse)
async def plan_hunt(
    comprehensive: bool = True,
    hunter: Any = Depends(_get_hunter),
):
    """Generate a threat hunting plan."""
    return hunter.plan_hunt(comprehensive=comprehensive)


@router.post("/execute", response_model=List[Dict[str, Any]])
async def execute_hunt(
    plan_id: Optional[str] = None,
    hunter: Any = Depends(_get_hunter),
):
    """Execute autonomous threat hunting."""
    return hunter.execute_hunt(plan_id=plan_id or "")


@router.post("/schedule", response_model=ScheduleHuntResponse)
async def schedule_hunt(
    interval_minutes: int = 240,
    hunter: Any = Depends(_get_hunter),
):
    """Schedule periodic autonomous hunts."""
    return hunter.schedule_hunt(interval_minutes=interval_minutes)


@router.get("/schedule", response_model=List[Dict[str, Any]])
async def list_scheduled_hunts(
    hunter: Any = Depends(_get_hunter),
):
    """List all scheduled hunts."""
    return hunter.get_scheduled_hunts()


@router.get("/recommendations", response_model=List[Dict[str, Any]])
async def get_hunt_recommendations(
    hunter: Any = Depends(_get_hunter),
):
    """Get hunt recommendations."""
    return hunter.get_hunt_recommendations()


# ── Prediction Endpoints ─────────────────────────────────────────────────────

@router.post("/predict/attack", response_model=PredictionResponse)
async def predict_attacks(
    techniques: Optional[List[str]] = None,
    hunter: Any = Depends(_get_hunter),
):
    """Predict likely next attack techniques."""
    from datetime import datetime, timezone
    predictions = hunter.predict_attacks(techniques=techniques)
    return PredictionResponse(
        predictions=predictions,
        count=len(predictions),
    )


@router.get("/predict/risk", response_model=PredictionResponse)
async def predict_risks(
    hunter: Any = Depends(_get_hunter),
):
    """Predict security risks."""
    predictions = hunter.predict_risks()
    return PredictionResponse(
        predictions=predictions,
        count=len(predictions),
    )


@router.get("/predict/identity", response_model=PredictionResponse)
async def predict_identity_threats(
    hunter: Any = Depends(_get_hunter),
):
    """Predict identity-based threats."""
    predictions = hunter.predict_identity_threats()
    return PredictionResponse(
        predictions=predictions,
        count=len(predictions),
    )


@router.get("/predict/ioc", response_model=PredictionResponse)
async def predict_iocs(
    hunter: Any = Depends(_get_hunter),
):
    """Predict future IOCs."""
    predictions = hunter.predict_iocs()
    return PredictionResponse(
        predictions=predictions,
        count=len(predictions),
    )


@router.get("/forecast/campaigns", response_model=PredictionResponse)
async def forecast_campaigns(
    hunter: Any = Depends(_get_hunter),
):
    """Forecast campaign evolution."""
    predictions = hunter.forecast_campaigns()
    return PredictionResponse(
        predictions=predictions,
        count=len(predictions),
    )


# ── Report Endpoints ─────────────────────────────────────────────────────────

@router.get("/report/executive-summary", response_model=ExecutiveSummaryResponse)
async def executive_summary(
    hunter: Any = Depends(_get_hunter),
):
    """Generate executive summary."""
    return hunter.generate_executive_summary()


@router.get("/report/threat-graph", response_model=ThreatGraphReportResponse)
async def threat_graph_report(
    hunter: Any = Depends(_get_hunter),
):
    """Generate threat graph report."""
    return hunter.generate_threat_graph_report()


@router.get("/report/threat-memory", response_model=Dict[str, Any])
async def threat_memory_report(
    hunter: Any = Depends(_get_hunter),
):
    """Generate threat memory report."""
    return hunter.generate_threat_memory_report()
