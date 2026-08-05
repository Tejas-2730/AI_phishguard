"""
PhishGuard – Threat Intelligence Endpoints (Phase 2)
======================================================
GET  /api/v1/threat-intel                  – provider catalog
POST /api/v1/threat-intel/enrich          – enrich a URL/domain/IP across providers
GET  /api/v1/threat-intel/providers       – provider registry snapshot + health
"""

from __future__ import annotations

import uuid
from typing import Any, Literal, Optional

from fastapi import APIRouter, BackgroundTasks, HTTPException, Query, status
from pydantic import BaseModel, Field

from app.core.dependencies import AsyncSessionDep
from app.services.threat_intel import get_orchestrator, get_registry

router = APIRouter()

_orchestrator = get_orchestrator()


class EnrichRequest(BaseModel):
    target: str = Field(min_length=1, max_length=2048, description="URL, domain, or IP to enrich")
    group: Literal["all", "api", "feed", "infra"] = "all"
    providers: Optional[list[str]] = None


class ProviderHealthResponse(BaseModel):
    provider_count: int
    providers: list[dict[str, Any]]


@router.get("", summary="Threat intelligence catalog")
async def list_threat_intel() -> dict[str, Any]:
    return {
        "message": "Phase 2 enrichment service — POST /threat-intel/enrich",
        "providers": get_registry().names,
    }


@router.get("/providers", response_model=ProviderHealthResponse, summary="Provider registry snapshot")
async def provider_health() -> ProviderHealthResponse:
    return ProviderHealthResponse(**(await _orchestrator.health()))


@router.post("/enrich", summary="Enrich a URL/domain/IP across all intelligence providers")
async def enrich(body: EnrichRequest, background: BackgroundTasks) -> dict[str, Any]:
    """
    Runs all applicable providers concurrently (timeout/retry/cache/rate-limit
    handled per provider) and returns a unified enrichment payload with an
    overall threat score and verdict.
    """
    result = await _orchestrator.enrich(
        body.target.strip(), group=body.group, names=body.providers,
    )
    return result
