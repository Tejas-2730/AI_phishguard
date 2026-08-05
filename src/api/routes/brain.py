"""
PhishGuard AI – SOC Brain API Routes
=======================================
Phase 16: REST API endpoints for the Autonomous SOC Brain.

Endpoints:
  POST   /api/soc/brain/decide          - Make a decision
  POST   /api/soc/brain/simulate        - Simulate a decision
  GET    /api/soc/brain/status          - Get brain status
  GET    /api/soc/brain/tasks           - Get brain tasks
  GET    /api/soc/brain/metrics         - Get brain metrics
  GET    /api/soc/brain/explain/{id}    - Explain a decision
  GET    /api/soc/brain/policies        - List policies
  POST   /api/soc/brain/policies        - Create policy
  POST   /api/soc/brain/feedback        - Submit feedback
  POST   /api/soc/brain/emergency       - Toggle emergency mode
  POST   /api/soc/brain/maintenance     - Toggle maintenance mode
  GET    /api/soc/brain/decision-graph  - Get decision graph
  GET    /api/soc/brain/governance      - Get governance
  GET    /api/soc/brain/learning        - Get learning progress
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query

from src.api.schemas_brain import (
    BrainDecideRequest,
    BrainDecideResponse,
    BrainSimulateRequest,
    BrainSimulateResponse,
    BrainStatusResponse,
    BrainTaskListResponse,
    BrainMetricsResponse,
    BrainExplainResponse,
    BrainPolicyCreateRequest,
    BrainPolicyResponse,
    BrainFeedbackRequest,
    BrainFeedbackResponse,
    BrainModeRequest,
    BrainDecisionGraphResponse,
)
from src.api.dependencies_soc import get_current_soc_user, require_soc_permission
from src.services.enterprise_soc.brain import SOCBrain, BrainPolicy, BrainFeedback
from src.services.enterprise_soc.brain.brain_api import BrainAPI
from src.services.enterprise_soc.brain.brain_models import BrainDecisionOutcome
from src.services.enterprise_soc.rbac import Permission

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/soc/brain", tags=["SOC Brain"])

# Singleton brain instance (lazy initialized)
_brain_instance: Optional[SOCBrain] = None


def get_brain() -> SOCBrain:
    """Get the SOC Brain singleton."""
    global _brain_instance
    if _brain_instance is None:
        _brain_instance = SOCBrain()
        logger.info("SOC Brain singleton created for API")
    return _brain_instance


def get_brain_api() -> BrainAPI:
    """Get the Brain API interface."""
    return get_brain().api


# ════════════════════════════════════════════════════════════════════════
#  POST /api/soc/brain/decide
# ════════════════════════════════════════════════════════════════════════


@router.post("/decide", response_model=BrainDecideResponse)
async def decide(
    request: BrainDecideRequest,
    user: Dict[str, Any] = Depends(get_current_soc_user),
    _=Depends(require_soc_permission(Permission.ALERT_READ)),
):
    """Make a brain decision based on input from any subsystem."""
    brain = get_brain()
    decision = brain.decide(
        source_type=request.source_type,
        source_id=request.source_id,
        source_summary=request.source_summary,
        context=request.context,
    )

    return BrainDecideResponse(
        decision_id=decision.decision_id,
        decision_type=decision.decision_type.value,
        status=decision.status,
        priority=decision.priority.value,
        confidence=decision.confidence,
        reasoning=decision.reasoning,
        expected_outcome=decision.expected_outcome,
        requires_approval=decision.requires_approval,
        global_priority=decision.priority_scores.global_priority,
        alternative_options=[a.to_dict() for a in decision.alternative_options],
        priority_scores=decision.priority_scores.to_dict(),
        confidence_breakdown=decision.confidence_breakdown.to_dict(),
        created_at=decision.created_at,
    )


# ════════════════════════════════════════════════════════════════════════
#  POST /api/soc/brain/simulate
# ════════════════════════════════════════════════════════════════════════


@router.post("/simulate", response_model=BrainSimulateResponse)
async def simulate(
    request: BrainSimulateRequest,
    user: Dict[str, Any] = Depends(get_current_soc_user),
    _=Depends(require_soc_permission(Permission.ALERT_READ)),
):
    """Simulate a brain decision without executing."""
    brain = get_brain()
    result = brain.simulate(
        source_type=request.source_type,
        source_id=request.source_id,
        source_summary=request.source_summary,
        context=request.context,
        override_decision=request.override_decision,
    )
    return BrainSimulateResponse(**result)


# ════════════════════════════════════════════════════════════════════════
#  GET /api/soc/brain/status
# ════════════════════════════════════════════════════════════════════════


@router.get("/decisions")
async def get_decisions(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    source_type: Optional[str] = Query(None),
    decision_type: Optional[str] = Query(None),
    user: Dict[str, Any] = Depends(get_current_soc_user),
):
    """Get recent brain decisions with pagination."""
    brain = get_brain()
    result = brain.decision_engine.get_decisions(
        page=page, page_size=page_size,
        source_type=source_type, decision_type=decision_type,
    )
    return result


@router.get("/status", response_model=BrainStatusResponse)
async def get_status(
    user: Dict[str, Any] = Depends(get_current_soc_user),
):
    """Get SOC Brain status."""
    brain = get_brain()
    status = brain.get_status()
    return BrainStatusResponse(**status)


# ════════════════════════════════════════════════════════════════════════
#  GET /api/soc/brain/tasks
# ════════════════════════════════════════════════════════════════════════


@router.get("/tasks", response_model=BrainTaskListResponse)
async def get_tasks(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    task_type: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    user: Dict[str, Any] = Depends(get_current_soc_user),
):
    """Get SOC Brain tasks with pagination."""
    brain = get_brain()
    result = brain.get_tasks(page=page, page_size=page_size, task_type=task_type, status=status)
    return BrainTaskListResponse(**result)


# ════════════════════════════════════════════════════════════════════════
#  GET /api/soc/brain/metrics
# ════════════════════════════════════════════════════════════════════════


@router.get("/metrics", response_model=BrainMetricsResponse)
async def get_metrics(
    user: Dict[str, Any] = Depends(get_current_soc_user),
):
    """Get SOC Brain metrics."""
    brain = get_brain()
    metrics = brain.get_metrics()
    return BrainMetricsResponse(**metrics)


# ════════════════════════════════════════════════════════════════════════
#  GET /api/soc/brain/explain/{decision_id}
# ════════════════════════════════════════════════════════════════════════


@router.get("/explain/{decision_id}", response_model=BrainExplainResponse)
async def explain_decision(
    decision_id: str,
    user: Dict[str, Any] = Depends(get_current_soc_user),
):
    """Get a human-readable explanation of a brain decision."""
    brain = get_brain()
    explanation = brain.explainability.get_explanation(decision_id)
    if not explanation:
        raise HTTPException(status_code=404, detail=f"Decision {decision_id} not found")
    return BrainExplainResponse(**{**explanation.to_dict(), "decision_id": decision_id})


# ════════════════════════════════════════════════════════════════════════
#  GET /api/soc/brain/policies
# ════════════════════════════════════════════════════════════════════════


@router.get("/policies", response_model=List[BrainPolicyResponse])
async def list_policies(
    policy_type: Optional[str] = Query(None),
    user: Dict[str, Any] = Depends(get_current_soc_user),
):
    """List all SOC Brain policies."""
    brain = get_brain()
    policies = brain.get_policies(policy_type=policy_type)
    return [BrainPolicyResponse(**p.to_dict()) for p in policies]


# ════════════════════════════════════════════════════════════════════════
#  POST /api/soc/brain/policies
# ════════════════════════════════════════════════════════════════════════


@router.post("/policies", response_model=BrainPolicyResponse)
async def create_policy(
    request: BrainPolicyCreateRequest,
    user: Dict[str, Any] = Depends(get_current_soc_user),
    _=Depends(require_soc_permission(Permission.ALERT_WRITE)),
):
    """Create a new SOC Brain policy."""
    brain = get_brain()
    policy = BrainPolicy(
        policy_name=request.policy_name,
        description=request.description,
        policy_type=request.policy_type,
        rules=request.rules,
        enabled=request.enabled,
        priority=request.priority,
    )
    brain.add_policy(policy)
    return BrainPolicyResponse(**policy.to_dict())


# ════════════════════════════════════════════════════════════════════════
#  POST /api/soc/brain/feedback
# ════════════════════════════════════════════════════════════════════════


@router.post("/feedback", response_model=BrainFeedbackResponse)
async def submit_feedback(
    request: BrainFeedbackRequest,
    user: Dict[str, Any] = Depends(get_current_soc_user),
):
    """Submit feedback on a brain decision."""
    brain = get_brain()
    feedback = brain.provide_feedback(
        decision_id=request.decision_id,
        source=request.source,
        feedback_type=request.feedback_type,
        rating=request.rating,
        comment=request.comment,
        created_by=request.created_by or user.get("id", "anonymous"),
    )
    if not feedback:
        raise HTTPException(status_code=400, detail="Invalid feedback")
    return BrainFeedbackResponse(**feedback.to_dict())


# ════════════════════════════════════════════════════════════════════════
#  POST /api/soc/brain/emergency
# ════════════════════════════════════════════════════════════════════════


@router.post("/emergency")
async def toggle_emergency_mode(
    request: BrainModeRequest,
    user: Dict[str, Any] = Depends(get_current_soc_user),
    _=Depends(require_soc_permission(Permission.ALERT_WRITE)),
):
    """Toggle SOC Brain emergency mode."""
    brain = get_brain()
    brain.set_emergency_mode(request.enabled)
    return {"emergency_mode": request.enabled, "status": "updated"}


# ════════════════════════════════════════════════════════════════════════
#  POST /api/soc/brain/maintenance
# ════════════════════════════════════════════════════════════════════════


@router.post("/maintenance")
async def toggle_maintenance_mode(
    request: BrainModeRequest,
    user: Dict[str, Any] = Depends(get_current_soc_user),
    _=Depends(require_soc_permission(Permission.ALERT_WRITE)),
):
    """Toggle SOC Brain maintenance mode."""
    brain = get_brain()
    brain.set_maintenance_mode(request.enabled)
    return {"maintenance_mode": request.enabled, "status": "updated"}


# ════════════════════════════════════════════════════════════════════════
#  GET /api/soc/brain/decision-graph
# ════════════════════════════════════════════════════════════════════════


@router.get("/decision-graph", response_model=BrainDecisionGraphResponse)
async def get_decision_graph(
    user: Dict[str, Any] = Depends(get_current_soc_user),
):
    """Get the decision relationship graph for visualization."""
    brain = get_brain()
    graph = brain.api.get_decision_graph()
    return BrainDecisionGraphResponse(**graph)


# ════════════════════════════════════════════════════════════════════════
#  GET /api/soc/brain/governance
# ════════════════════════════════════════════════════════════════════════


@router.get("/governance")
async def get_governance(
    user: Dict[str, Any] = Depends(get_current_soc_user),
):
    """Get governance summary."""
    brain = get_brain()
    return brain.governance.get_summary()


# ════════════════════════════════════════════════════════════════════════
#  GET /api/soc/brain/learning
# ════════════════════════════════════════════════════════════════════════


@router.get("/learning")
async def get_learning_progress(
    user: Dict[str, Any] = Depends(get_current_soc_user),
):
    """Get learning progress."""
    brain = get_brain()
    return brain.continuous_learning.get_learning_stats()



