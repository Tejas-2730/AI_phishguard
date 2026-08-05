"""
PhishGuard AI – Global Threat Intelligence Dependencies
=========================================================
FastAPI dependency injection for Phase 9 Global Threat Intelligence Service.
"""

from __future__ import annotations

from functools import lru_cache

from fastapi import Depends
from sqlalchemy.orm import Session

from src.database.database import get_db
from src.services.global_threat_intelligence import GlobalThreatIntelligenceService


@lru_cache
def get_global_threat_service() -> GlobalThreatIntelligenceService:
    """Dependency that provides a singleton GlobalThreatIntelligenceService."""
    return GlobalThreatIntelligenceService()
