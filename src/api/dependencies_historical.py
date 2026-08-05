"""
PhishGuard AI – Historical Intelligence Dependencies
======================================================
FastAPI dependency injection for the Historical Intelligence Service.
"""

from __future__ import annotations

from fastapi import Depends
from sqlalchemy.orm import Session

from src.database.database import get_db
from src.services.historical_intelligence import HistoricalIntelligenceService


def get_historical_service(
    db: Session = Depends(get_db),
) -> HistoricalIntelligenceService:
    """Dependency that provides the HistoricalIntelligenceService."""
    return HistoricalIntelligenceService(db=db)
