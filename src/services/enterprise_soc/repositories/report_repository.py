"""
PhishGuard AI – Report Database Repository
============================================
Phase 11: DB-backed report storage and retrieval.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from src.database.models_soc import SOCReport
from src.services.enterprise_soc.repositories.base import BaseRepository

logger = logging.getLogger(__name__)


class ReportDatabaseRepository(BaseRepository[SOCReport]):
    """DB-backed report repository for storing generated reports."""

    def __init__(self, db: Optional[Session] = None) -> None:
        super().__init__(SOCReport, db)

    def generate(
        self,
        report_type: str,
        data: Dict[str, Any],
        title: str = "",
        generated_by: str = "system",
        format: str = "json",
    ) -> SOCReport:
        """Create a new report record."""
        return self.create(
            report_type=report_type,
            title=title or f"{report_type.title()} Report",
            data=self.json_encode(data),
            generated_by=generated_by,
            format=format,
        )

    def get_by_type(self, report_type: str, limit: int = 20) -> List[SOCReport]:
        """Get reports by type, most recent first."""
        stmt = (
            select(SOCReport)
            .where(SOCReport.report_type == report_type)
            .order_by(SOCReport.generated_at.desc())
            .limit(limit)
        )
        return list(self.db.execute(stmt).scalars().all())

    def get_recent(self, limit: int = 20) -> List[SOCReport]:
        """Get most recent reports across all types."""
        stmt = (
            select(SOCReport)
            .order_by(SOCReport.generated_at.desc())
            .limit(limit)
        )
        return list(self.db.execute(stmt).scalars().all())

    def get_type_counts(self) -> Dict[str, int]:
        """Get counts by report type."""
        stmt = select(SOCReport.report_type, func.count(SOCReport.id)).group_by(SOCReport.report_type)
        return {row[0]: row[1] for row in self.db.execute(stmt).all()}
