"""
PhishGuard AI – Multi-Agent API Routes
=========================================
Phase 17: REST API endpoints for the Multi-Agent system.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query

from src.api.schemas_agents import (
    AgentExecuteRequest, AgentExecuteResponse,
    AgentDebateRequest, AgentDebateResponse,
    AgentConsensusRequest, AgentConsensusResponse,
    AgentListResponse, AgentStatusResponse,
    AgentTasksResponse, AgentMetricsResponse, AgentHealthResponse,
)
from src.api.dependencies_soc import get_current_soc_user
from src.services.enterprise_soc.multi_agent import (
    MultiAgentOrchestrator, PlannerAgent, AgentCoordinator,
    ConsensusEngine, DebateEngine, AgentRegistry,
    TaskMarketplace, AgentMetrics, AgentHealth,
)
from src.services.enterprise_soc.rbac import Permission

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/soc/agents", tags=["Multi-Agent"])

# Lazy initialized singletons
_orchestrator = None
_planner = None
_coordinator = None
_consensus = None
_debate = None
_registry = None
_marketplace = None
_metrics = None
_health_monitor = None


def get_orchestrator():
    global _orchestrator
    if _orchestrator is None:
        _orchestrator = MultiAgentOrchestrator()
    return _orchestrator

def get_planner():
    global _planner
    if _planner is None:
        _planner = PlannerAgent()
    return _planner

def get_coordinator():
    global _coordinator
    if _coordinator is None:
        _coordinator = AgentCoordinator()
    return _coordinator

def get_consensus():
    global _consensus
    if _consensus is None:
        _consensus = ConsensusEngine()
    return _consensus

def get_debate():
    global _debate
    if _debate is None:
        _debate = DebateEngine()
    return _debate

def get_registry():
    global _registry
    if _registry is None:
        _registry = AgentRegistry()
    return _registry

def get_marketplace():
    global _marketplace
    if _marketplace is None:
        _marketplace = TaskMarketplace()
    return _marketplace

def get_agent_metrics():
    global _metrics
    if _metrics is None:
        _metrics = AgentMetrics()
    return _metrics

def get_agent_health():
    global _health_monitor
    if _health_monitor is None:
        _health_monitor = AgentHealth()
    return _health_monitor


@router.post("/execute", response_model=AgentExecuteResponse)
async def execute(
    req: AgentExecuteRequest,
    user: Dict[str, Any] = Depends(get_current_soc_user),
):
    planner = get_planner()
    plan = planner.create_plan(
        objective=req.objective,
        description=req.description,
        source_type=req.source_type,
        source_id=req.source_id,
        priority=req.priority,
    )
    return AgentExecuteResponse(
        plan_id=plan.plan_id,
        objective=plan.objective,
        steps=len(plan.steps),
        status=plan.status,
        estimated_cost=plan.total_estimated_cost,
        estimated_duration_ms=plan.total_estimated_duration_ms,
    )


@router.post("/debate", response_model=AgentDebateResponse)
async def debate(
    req: AgentDebateRequest,
    user: Dict[str, Any] = Depends(get_current_soc_user),
):
    engine = get_debate()
    debate_round = engine.start_debate(topic=req.topic)
    from src.services.enterprise_soc.multi_agent.debate_engine import DebatePosition
    engine.submit_argument(
        debate_id=debate_round.round_id,
        agent_id=req.agent_id,
        agent_type=req.agent_type,
        position=DebatePosition(req.position),
        statement=req.statement,
        confidence=req.confidence,
    )
    return AgentDebateResponse(
        round_id=debate_round.round_id,
        topic=debate_round.topic,
        resolved=debate_round.resolved,
    )


@router.post("/consensus", response_model=AgentConsensusResponse)
async def consensus(
    req: AgentConsensusRequest,
    user: Dict[str, Any] = Depends(get_current_soc_user),
):
    engine = get_consensus()
    from src.services.enterprise_soc.multi_agent.consensus_engine import AgentOpinion
    opinions = [AgentOpinion(**o) for o in req.opinions]
    result = engine.reach_consensus(topic=req.topic, opinions=opinions)
    return AgentConsensusResponse(
        result_id=result.result_id,
        primary_recommendation=result.primary_recommendation,
        consensus_score=result.consensus_score,
        agreement_level=result.agreement_level.value,
        confidence=result.confidence,
        participating_agents=result.participating_agents,
        minority_opinions=[m.to_dict() for m in result.minority_opinions],
        conflict_analysis=result.conflict_analysis,
    )


@router.get("", response_model=AgentListResponse)
async def list_agents(
    user: Dict[str, Any] = Depends(get_current_soc_user),
):
    registry = get_registry()
    agents = registry.get_all_agents()
    return AgentListResponse(
        agents=[{"agent_id": a.agent_id, "agent_type": a.agent_type, "name": a.name,
                 "status": a.status, "enabled": a.enabled, "current_load": a.current_load,
                 "total_tasks": a.total_tasks, "accuracy": a.accuracy}
                for a in agents],
        total=len(agents),
    )


@router.get("/status", response_model=AgentStatusResponse)
async def agent_status(
    user: Dict[str, Any] = Depends(get_current_soc_user),
):
    registry = get_registry()
    agents = registry.get_all_agents()
    return AgentStatusResponse(
        agents={a.agent_id: {"type": a.agent_type, "status": a.status, "load": a.current_load} for a in agents},
        agents_list=[{"agent_id": a.agent_id, "name": a.name, "status": a.status,
                      "type": a.agent_type, "accuracy": a.accuracy, "load": f"{a.current_load}/{a.max_load}"}
                     for a in agents],
    )


@router.get("/tasks", response_model=AgentTasksResponse)
async def agent_tasks(
    status_filter: Optional[str] = Query(None, alias="status"),
    user: Dict[str, Any] = Depends(get_current_soc_user),
):
    marketplace = get_marketplace()
    stats = marketplace.get_stats()
    tasks = marketplace.get_tasks_by_status(status_filter) if status_filter else []
    return AgentTasksResponse(
        total=stats["total_tasks"],
        pending=stats["pending"],
        running=stats["leased"],
        completed=stats["completed"],
        failed=stats["failed"],
        dead_letter=stats["dead_letter"],
        tasks=[{"task_id": t.task_id, "title": t.title, "capability": t.capability,
                "status": t.status, "priority": t.priority, "retry_count": t.retry_count}
               for t in tasks[:50]],
    )


@router.get("/metrics", response_model=AgentMetricsResponse)
async def agent_metrics(
    user: Dict[str, Any] = Depends(get_current_soc_user),
):
    metrics = get_agent_metrics()
    stats = metrics.get_stats()
    return AgentMetricsResponse(
        counters=stats.get("counters", {}),
        gauges=stats.get("gauges", {}),
    )


@router.get("/health", response_model=AgentHealthResponse)
async def agent_health(
    user: Dict[str, Any] = Depends(get_current_soc_user),
):
    health = get_agent_health()
    return AgentHealthResponse(**health.get_all_health())
