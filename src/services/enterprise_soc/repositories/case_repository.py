"""
PhishGuard AI – Case Database Repository
==========================================
Phase 11: DB-backed case management with notes, tasks, evidence, history.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from src.database.models_soc import (
    SOCCase, SOCCaseNote, SOCCaseTask, SOCCaseEvidence, SOCCaseHistory,
)
from src.services.enterprise_soc.repositories.base import BaseRepository

logger = logging.getLogger(__name__)


class CaseDatabaseRepository(BaseRepository[SOCCase]):
    """DB-backed case repository with full lifecycle management."""

    def __init__(self, db: Optional[Session] = None) -> None:
        super().__init__(SOCCase, db)

    def create_case(
        self,
        title: str = "",
        description: str = "",
        priority: str = "medium",
        owner: str = "",
        analysts: Optional[List[str]] = None,
        tags: Optional[List[str]] = None,
        domains: Optional[List[str]] = None,
    ) -> SOCCase:
        """Create a new investigation case."""
        case = SOCCase(
            title=title,
            description=description,
            priority=priority,
            owner=owner,
            analysts=self.json_encode(analysts or []),
            tags=self.json_encode(tags or []),
            domains=self.json_encode(domains or []),
        )
        self.db.add(case)
        self.db.commit()
        self.db.refresh(case)

        # Add creation history
        self.add_history(case.id, "created", owner or "system",
                         details=f"Case created with priority {priority}")
        return case

    def search(
        self,
        status: Optional[str] = None,
        priority: Optional[str] = None,
        owner: Optional[str] = None,
        domain: Optional[str] = None,
        tags: Optional[List[str]] = None,
        page: int = 1,
        page_size: int = 20,
    ) -> Tuple[List[SOCCase], int]:
        """Search cases with filters. Returns (results, total)."""
        stmt = select(SOCCase)

        if status:
            stmt = stmt.where(SOCCase.status == status)
        if priority:
            stmt = stmt.where(SOCCase.priority == priority)
        if owner:
            stmt = stmt.where(SOCCase.owner == owner)
        if domain:
            stmt = stmt.where(SOCCase.domains.ilike(f"%{domain}%"))

        # Count
        count_stmt = select(func.count()).select_from(stmt.subquery())
        total = self.db.execute(count_stmt).scalar() or 0

        stmt = stmt.order_by(SOCCase.updated_at.desc())
        stmt = stmt.offset((page - 1) * page_size).limit(page_size)
        results = list(self.db.execute(stmt).scalars().all())
        return results, total

    def get_stats(self) -> Dict[str, Any]:
        """Get case management statistics."""
        total = self.count()

        # By status
        status_stmt = select(SOCCase.status, func.count(SOCCase.id)).group_by(SOCCase.status)
        by_status = {row[0]: row[1] for row in self.db.execute(status_stmt).all()}

        # By priority
        priority_stmt = select(SOCCase.priority, func.count(SOCCase.id)).group_by(SOCCase.priority)
        by_priority = {row[0]: row[1] for row in self.db.execute(priority_stmt).all()}

        # Task counts
        task_stmt = select(func.count(SOCCaseTask.id))
        total_tasks = self.db.execute(task_stmt).scalar() or 0

        open_tasks = self.db.execute(
            select(func.count(SOCCaseTask.id)).where(SOCCaseTask.status == "pending")
        ).scalar() or 0

        # Evidence count
        ev_stmt = select(func.count(SOCCaseEvidence.id))
        total_evidence = self.db.execute(ev_stmt).scalar() or 0

        return {
            "total": total,
            "by_status": by_status,
            "by_priority": by_priority,
            "total_tasks": total_tasks,
            "open_tasks": open_tasks,
            "total_evidence": total_evidence,
        }

    # ── Notes ──────────────────────────────────────────────────────

    def add_note(self, case_id: str, content: str, author: str = "",
                 is_private: bool = False) -> Optional[SOCCaseNote]:
        case = self.get(case_id)
        if not case:
            return None
        note = SOCCaseNote(case_id=case_id, content=content, author=author,
                           is_private=is_private)
        self.db.add(note)
        self.db.commit()
        self.db.refresh(note)
        self.add_history(case_id, "note_added", author, details="Note added")
        return note

    def get_notes(self, case_id: str) -> List[SOCCaseNote]:
        stmt = select(SOCCaseNote).where(SOCCaseNote.case_id == case_id)
        return list(self.db.execute(stmt).scalars().all())

    # ── Tasks ──────────────────────────────────────────────────────

    def add_task(self, case_id: str, title: str, description: str = "",
                 assigned_to: str = "", priority: str = "medium") -> Optional[SOCCaseTask]:
        case = self.get(case_id)
        if not case:
            return None
        task = SOCCaseTask(case_id=case_id, title=title, description=description,
                           assigned_to=assigned_to, priority=priority)
        self.db.add(task)
        self.db.commit()
        self.db.refresh(task)
        return task

    def get_tasks(self, case_id: str) -> List[SOCCaseTask]:
        stmt = select(SOCCaseTask).where(SOCCaseTask.case_id == case_id)
        return list(self.db.execute(stmt).scalars().all())

    def complete_task(self, case_id: str, task_id: str) -> bool:
        stmt = select(SOCCaseTask).where(
            SOCCaseTask.id == task_id, SOCCaseTask.case_id == case_id,
        )
        task = self.db.execute(stmt).scalar_one_or_none()
        if not task:
            return False
        task.status = "completed"
        task.completed_at = datetime.now(timezone.utc)
        self.db.commit()
        return True

    # ── Evidence ───────────────────────────────────────────────────

    def add_evidence(self, case_id: str, evidence_type: str, value: str,
                     description: str = "", source: str = "",
                     integrity_hash: str = "") -> Optional[SOCCaseEvidence]:
        case = self.get(case_id)
        if not case:
            return None
        ev = SOCCaseEvidence(case_id=case_id, evidence_type=evidence_type,
                             value=value, description=description,
                             source=source, integrity_hash=integrity_hash)
        self.db.add(ev)
        self.db.commit()
        self.db.refresh(ev)
        return ev

    def get_evidence(self, case_id: str) -> List[SOCCaseEvidence]:
        stmt = select(SOCCaseEvidence).where(SOCCaseEvidence.case_id == case_id)
        return list(self.db.execute(stmt).scalars().all())

    # ── Linking ────────────────────────────────────────────────────

    def link_ioc(self, case_id: str, ioc_id: str) -> bool:
        case = self.get(case_id)
        if not case:
            return False
        iocs = self.json_decode(case.iocs, [])
        if ioc_id not in iocs:
            iocs.append(ioc_id)
            case.iocs = self.json_encode(iocs)
            self.db.commit()
        return True

    def link_threat_actor(self, case_id: str, actor_id: str) -> bool:
        case = self.get(case_id)
        if not case:
            return False
        actors = self.json_decode(case.threat_actors, [])
        if actor_id not in actors:
            actors.append(actor_id)
            case.threat_actors = self.json_encode(actors)
            self.db.commit()
        return True

    def link_campaign(self, case_id: str, campaign_id: str) -> bool:
        case = self.get(case_id)
        if not case:
            return False
        campaigns = self.json_decode(case.campaigns, [])
        if campaign_id not in campaigns:
            campaigns.append(campaign_id)
            case.campaigns = self.json_encode(campaigns)
            self.db.commit()
        return True

    def link_domain(self, case_id: str, domain: str) -> bool:
        case = self.get(case_id)
        if not case:
            return False
        domains = self.json_decode(case.domains, [])
        if domain not in domains:
            domains.append(domain)
            case.domains = self.json_encode(domains)
            self.db.commit()
        return True

    # ── History ────────────────────────────────────────────────────

    def add_history(self, case_id: str, action: str, actor: str = "system",
                    details: str = "", previous_state: Optional[str] = None,
                    new_state: Optional[str] = None) -> SOCCaseHistory:
        entry = SOCCaseHistory(
            case_id=case_id, action=action, actor=actor,
            details=details, previous_state=previous_state, new_state=new_state,
        )
        self.db.add(entry)
        self.db.commit()
        self.db.refresh(entry)
        return entry

    def get_history(self, case_id: str) -> List[SOCCaseHistory]:
        stmt = select(SOCCaseHistory).where(SOCCaseHistory.case_id == case_id)
        return list(self.db.execute(stmt).all())
