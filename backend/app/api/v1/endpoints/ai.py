"""
PhishGuard – AI Endpoints (Phase 2)
=====================================
POST /ai/security-assistant  – AI Security Analyst chat
POST /ai/website-advisor     – AI Website Advisor chat

Both endpoints ground their answers in real analysis data (ML, SHAP,
risk engine, and threat intelligence) — never fabricated values.
"""

from __future__ import annotations

from fastapi import APIRouter

from app.core.dependencies import AsyncSessionDep
from app.schemas.soc_schemas import (
    SecurityAssistantRequest,
    SecurityAssistantResponse,
    WebsiteAdvisorRequest,
    WebsiteAdvisorResponse,
)
from app.services.ai_service import AIService

router = APIRouter()
_service = AIService()


@router.post(
    "/security-assistant",
    response_model=SecurityAssistantResponse,
    summary="Ask the AI Security Analyst a question",
    description=(
        "Explain why a website is risky using the URL analysis, ML prediction, "
        "SHAP explanation, threat intelligence, and risk factors."
    ),
)
async def security_assistant(
    body: SecurityAssistantRequest,
    db: AsyncSessionDep,
) -> SecurityAssistantResponse:
    return await _service.security_assistant(db, body.message, body.analysis_id)


@router.post(
    "/website-advisor",
    response_model=WebsiteAdvisorResponse,
    summary="Ask the AI Website Advisor about a website",
    description=(
        "Get a trust recommendation for a website based on the latest analysis: "
        "risk score, ML result, and threat intelligence."
    ),
)
async def website_advisor(
    body: WebsiteAdvisorRequest,
    db: AsyncSessionDep,
) -> WebsiteAdvisorResponse:
    return await _service.website_advisor(db, body.message, body.analysis_id)
