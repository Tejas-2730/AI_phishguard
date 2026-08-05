from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timezone

from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from src.database.models import Analysis


class AnalysisRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def save(
        self,
        *,
        url: str,
        final_verdict: str,
        confidence_score: float,
        risk_score: float,
        processing_time_ms: float,
        status: str = "completed",
        submitted_at: datetime | None = None,
    ) -> Analysis:
        analysis = Analysis(
            url=url,
            final_verdict=final_verdict,
            confidence_score=confidence_score,
            risk_score=risk_score,
            processing_time_ms=processing_time_ms,
            status=status,
            submitted_at=submitted_at or datetime.now(timezone.utc),
        )
        self.db.add(analysis)
        self.db.commit()
        self.db.refresh(analysis)
        return analysis

    def count_all(self) -> int:
        return self.db.scalar(select(func.count()).select_from(Analysis)) or 0

    def count_since(self, since: datetime) -> int:
        return (
            self.db.scalar(
                select(func.count()).where(Analysis.submitted_at >= since)
            ) or 0
        )

    def count_by_verdict(self, verdict: str) -> int:
        return (
            self.db.scalar(
                select(func.count()).where(Analysis.final_verdict == verdict)
            ) or 0
        )

    def average_risk_score(self) -> float:
        return float(
            self.db.scalar(select(func.avg(Analysis.risk_score))) or 0.0
        )

    def recent(self, limit: int = 10) -> Sequence[Analysis]:
        statement: Select[tuple[Analysis]] = (
            select(Analysis)
            .order_by(Analysis.submitted_at.desc())
            .limit(limit)
        )
        return self.db.scalars(statement).all()
