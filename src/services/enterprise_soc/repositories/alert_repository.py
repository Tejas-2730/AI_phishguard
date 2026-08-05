"""
PhishGuard AI – Alert Database Repository
===========================================
Phase 11: DB-backed alert persistence and search.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from src.database.models_soc import SOCAlert, SOCAlertIOCLink
from src.services.enterprise_soc.repositories.base import BaseRepository

logger = logging.getLogger(__name__)


class AlertDatabaseRepository(BaseRepository[SOCAlert]):
    """DB-backed alert repository with search and lifecycle management."""

    def __init__(self, db: Optional[Session] = None) -> None:
        super().__init__(SOCAlert, db)

    def search(
        self,
        status: Optional[str] = None,
        priority: Optional[str] = None,
        source: Optional[str] = None,
        domain: Optional[str] = None,
        min_confidence: float = 0.0,
        max_age_hours: Optional[float] = None,
        page: int = 1,
        page_size: int = 50,
    ) -> Tuple[List[SOCAlert], int]:
        """Search alerts with filters. Returns (results, total)."""
        stmt = select(SOCAlert)

        if status:
            stmt = stmt.where(SOCAlert.status == status)
        if priority:
            stmt = stmt.where(SOCAlert.priority == priority)
        if source:
            stmt = stmt.where(SOCAlert.source == source)
        if domain:
            stmt = stmt.where(SOCAlert.domain.ilike(f"%{domain}%"))
        if min_confidence > 0:
            stmt = stmt.where(SOCAlert.confidence >= min_confidence)
        if max_age_hours is not None:
            cutoff = datetime.now(timezone.utc) - timedelta(hours=max_age_hours)
            stmt = stmt.where(SOCAlert.created_at >= cutoff)

        # Count
        count_stmt = select(func.count()).select_from(stmt.subquery())
        total = self.db.execute(count_stmt).scalar() or 0

        # Order by priority then time
        priority_order = func.case(
            (SOCAlert.priority == "critical", 0),
            (SOCAlert.priority == "high", 1),
            (SOCAlert.priority == "medium", 2),
            else_=3,
        )
        stmt = stmt.order_by(priority_order, SOCAlert.created_at.desc())
        stmt = stmt.offset((page - 1) * page_size).limit(page_size)
        results = list(self.db.execute(stmt).scalars().all())

        return results, total

    def get_by_domain(self, domain: str) -> List[SOCAlert]:
        """Get all alerts for a specific domain."""
        stmt = select(SOCAlert).where(SOCAlert.domain == domain)
        return list(self.db.execute(stmt).all())

    def get_unresolved(self) -> List[SOCAlert]:
        """Get all unresolved alerts (new, acknowledged, investigating)."""
        stmt = select(SOCAlert).where(
            SOCAlert.status.in_(["new", "acknowledged", "investigating"])
        )
        return list(self.db.execute(stmt).all())

    def get_counts(self) -> Dict[str, Any]:
        """Get alert counts by status, priority, and source."""
        # By status
        status_stmt = select(SOCAlert.status, func.count(SOCAlert.id)).group_by(SOCAlert.status)
        by_status = {row[0]: row[1] for row in self.db.execute(status_stmt).all()}

        # By priority
        priority_stmt = select(SOCAlert.priority, func.count(SOCAlert.id)).group_by(SOCAlert.priority)
        by_priority = {row[0]: row[1] for row in self.db.execute(priority_stmt).all()}

        # By source
        source_stmt = select(SOCAlert.source, func.count(SOCAlert.id)).group_by(SOCAlert.source)
        by_source = {row[0]: row[1] for row in self.db.execute(source_stmt).all()}

        # Unresolved count
        unresolved = len(self.get_unresolved())

        return {
            "total": self.count(),
            "by_status": by_status,
            "by_priority": by_priority,
            "by_source": by_source,
            "unresolved": unresolved,
        }

    def clear_expired(self, max_age_hours: int = 168) -> int:
        """Delete expired alerts. Returns count removed."""
        cutoff = datetime.now(timezone.utc) - timedelta(hours=max_age_hours)
        stmt = select(SOCAlert).where(
            SOCAlert.created_at < cutoff,
            SOCAlert.status.in_(["resolved", "dismissed"]),
        )
        expired = list(self.db.execute(stmt).scalars().all())
        for alert in expired:
            self.db.delete(alert)
        self.db.commit()
        return len(expired)

    def link_ioc(self, alert_id: str, ioc_id: str) -> bool:
        """Link an IOC to an alert."""
        # Check if link already exists
        stmt = select(SOCAlertIOCLink).where(
            SOCAlertIOCLink.alert_id == alert_id,
            SOCAlertIOCLink.ioc_id == ioc_id,
        )
        existing = self.db.execute(stmt).scalar_one_or_none()
        if existing:
            return True
        link = SOCAlertIOCLink(alert_id=alert_id, ioc_id=ioc_id)
        self.db.add(link)
        self.db.commit()
        return True
