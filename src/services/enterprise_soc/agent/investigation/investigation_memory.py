"""
PhishGuard AI – Investigation Memory
======================================
Phase 12.2: Storage and retrieval for investigations.

Stores:
  - Previous investigations
  - Similar incident history
  - Analyst feedback on investigations

Supports queries like "Have we seen this attack before?"
by matching against past investigation summaries and root causes.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from src.database.database import SessionLocal
from src.services.enterprise_soc.agent.investigation.investigation_models import (
    InvestigationReport,
    InvestigationStatus,
    RootCauseType,
)

logger = logging.getLogger(__name__)


class InvestigationMemory:
    """
    Investigation Memory — stores and retrieves past investigations.

    Uses in-memory cache for fast access and SQLAlchemy database
    for persistent storage.
    """

    def __init__(self, db: Optional[Session] = None) -> None:
        self._db = db or SessionLocal()
        self._investigations: Dict[str, InvestigationReport] = {}
        self._similar_incidents: List[Dict[str, Any]] = []

        self._load_from_database()
        logger.info("InvestigationMemory initialized with %d stored investigations",
                     len(self._investigations))

    # ── Investigation Storage ──────────────────────────────────────

    def store_investigation(self, report: InvestigationReport) -> None:
        """Store an investigation report in memory and database."""
        self._investigations[report.investigation_id] = report

        # Persist to database
        self._persist_investigation(report)

        # Persist evidence items
        if report.evidence:
            self._persist_evidence(report.investigation_id, report.evidence)

        # Persist attack path if present
        if report.attack_path:
            self._persist_attack_path(report.investigation_id, report.attack_path)

    def get_investigation(self, investigation_id: str) -> Optional[InvestigationReport]:
        """Retrieve an investigation by ID."""
        return self._investigations.get(investigation_id)

    def get_investigations(
        self,
        page: int = 1,
        page_size: int = 50,
        status: Optional[str] = None,
        min_risk: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Get investigations with pagination from database."""
        from src.database.models_soc import SOCInvestigation

        query = self._db.query(SOCInvestigation).order_by(
            SOCInvestigation.created_at.desc()
        )

        if status:
            query = query.filter(SOCInvestigation.status == status)
        if min_risk is not None:
            query = query.filter(SOCInvestigation.risk_score >= min_risk)

        total = query.count()
        offset = (page - 1) * page_size
        rows = query.offset(offset).limit(page_size).all()

        investigations = []
        for row in rows:
            investigations.append({
                "investigation_id": row.id,
                "decision_id": row.decision_id,
                "event_id": row.event_id,
                "status": row.status,
                "risk_score": row.risk_score,
                "summary": row.summary,
                "root_cause": row.root_cause,
                "confidence": row.confidence,
                "created_at": row.created_at.isoformat() if row.created_at else "",
                "case_id": row.case_id,
            })

        return {
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": max(1, (total + page_size - 1) // page_size),
            "investigations": investigations,
        }

    # ── Similar Incident Lookup ────────────────────────────────────

    def find_similar_incidents(
        self,
        domain: str = "",
        root_cause: Optional[str] = None,
        hours_back: int = 720,
        max_results: int = 10,
    ) -> List[Dict[str, Any]]:
        """
        Find similar past incidents.

        Args:
            domain: Domain to match against past investigation domains
            root_cause: Root cause type to filter by
            hours_back: How far back to search (default 30 days)
            max_results: Maximum results

        Returns:
            List of matching past investigation summaries
        """
        from src.database.models_soc import SOCInvestigation
        from datetime import timedelta

        cutoff = datetime.now(timezone.utc) - timedelta(hours=hours_back)

        query = self._db.query(SOCInvestigation).filter(
            SOCInvestigation.created_at >= cutoff
        )

        if root_cause:
            query = query.filter(SOCInvestigation.root_cause == root_cause)

        if domain:
            query = query.filter(SOCInvestigation.summary.ilike(f"%{domain}%"))

        query = query.order_by(SOCInvestigation.risk_score.desc()).limit(max_results)
        rows = query.all()

        results = []
        for row in rows:
            results.append({
                "investigation_id": row.id,
                "risk_score": row.risk_score,
                "summary": row.summary,
                "root_cause": row.root_cause,
                "confidence": row.confidence,
                "created_at": row.created_at.isoformat() if row.created_at else "",
                "case_id": row.case_id,
            })

        return results

    # ── Database Persistence ───────────────────────────────────────

    def _persist_investigation(self, report: InvestigationReport) -> None:
        """Persist investigation to database."""
        try:
            from src.database.models_soc import SOCInvestigation

            db_investigation = SOCInvestigation(
                id=report.investigation_id,
                decision_id=report.decision_id,
                event_id=report.event_id,
                status=report.status.value,
                risk_score=report.risk_score,
                summary=report.summary,
                root_cause=report.root_cause.root_cause.value if report.root_cause else "unknown",
                confidence=report.confidence,
                case_id=report.case_id,
            )
            self._db.add(db_investigation)
            self._db.commit()
        except Exception as e:
            self._db.rollback()
            logger.warning("Failed to persist investigation: %s", e)

    def _persist_evidence(
        self, investigation_id: str, evidence: List[Any],
    ) -> None:
        """Persist evidence items to database."""
        try:
            from src.database.models_soc import SOCInvestigationEvidence

            for ev in evidence:
                db_evidence = SOCInvestigationEvidence(
                    investigation_id=investigation_id,
                    source=ev.source.value,
                    evidence_type=ev.evidence_type,
                    data=str(ev.data),
                    confidence=ev.confidence,
                )
                self._db.add(db_evidence)
            self._db.commit()
        except Exception as e:
            self._db.rollback()
            logger.warning("Failed to persist evidence: %s", e)

    def _persist_attack_path(
        self, investigation_id: str, attack_path: List[Any],
    ) -> None:
        """Persist attack path nodes to database."""
        try:
            from src.database.models_soc import SOCAttackPath

            for node in attack_path:
                target = node.children[0].entity_value if node.children else ""
                db_path = SOCAttackPath(
                    investigation_id=investigation_id,
                    source_entity=node.entity_value,
                    target_entity=target,
                    relationship=f"leads_to:{node.entity_type}",
                    confidence=node.confidence,
                )
                self._db.add(db_path)
            self._db.commit()
        except Exception as e:
            self._db.rollback()
            logger.warning("Failed to persist attack path: %s", e)

    def _load_from_database(self) -> None:
        """Load existing investigations from database into memory."""
        try:
            from src.database.models_soc import SOCInvestigation

            rows = (
                self._db.query(SOCInvestigation)
                .order_by(SOCInvestigation.created_at.desc())
                .limit(100)
                .all()
            )

            for row in rows:
                report = InvestigationReport(
                    investigation_id=row.id,
                    decision_id=row.decision_id,
                    event_id=row.event_id,
                    risk_score=row.risk_score,
                    summary=row.summary,
                    status=InvestigationStatus(row.status) if row.status else InvestigationStatus.PENDING,
                    confidence=row.confidence,
                    case_id=row.case_id,
                )
                if row.root_cause:
                    try:
                        report.root_cause = RootCauseType(row.root_cause)
                    except ValueError:
                        pass
                self._investigations[row.id] = report

        except Exception as e:
            logger.debug("No existing investigations found in DB: %s", e)

    def update_investigation_status(
        self, investigation_id: str, status: InvestigationStatus,
    ) -> bool:
        """Update the status of an investigation."""
        report = self._investigations.get(investigation_id)
        if report:
            report.status = status

        try:
            from src.database.models_soc import SOCInvestigation
            db_inv = self._db.query(SOCInvestigation).filter(
                SOCInvestigation.id == investigation_id
            ).first()
            if db_inv:
                db_inv.status = status.value
                self._db.commit()
                return True
        except Exception as e:
            logger.warning("Failed to update investigation status: %s", e)
        return False

    def update_case_id(self, investigation_id: str, case_id: str) -> None:
        """Link an investigation to a created case."""
        report = self._investigations.get(investigation_id)
        if report:
            report.case_id = case_id

        try:
            from src.database.models_soc import SOCInvestigation
            db_inv = self._db.query(SOCInvestigation).filter(
                SOCInvestigation.id == investigation_id
            ).first()
            if db_inv:
                db_inv.case_id = case_id
                self._db.commit()
        except Exception as e:
            logger.warning("Failed to update case ID: %s", e)

    def close(self) -> None:
        """Close the database session."""
        if self._db:
            self._db.close()
