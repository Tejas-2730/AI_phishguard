"""
PhishGuard – SOC Case Service (Phase 2)
=========================================
Incident case management: CRUD, status transitions, assignment, notes,
tasks, evidence (with integrity hashes), and a full case-history trail.

Every state-changing operation records an entry in soc_case_history and the
tamper-evident audit log (via the AuditService in soc_ops_service).
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.soc_ops import (
    SOCCase, SOCCaseEvidence, SOCCaseHistory, SOCCaseNote, SOCCaseTask,
)
from app.schemas.soc_ops_schemas import (
    CaseAssignRequest, CaseCreateRequest, CaseDetailResponse, CaseEvidenceCreateRequest,
    CaseEvidenceResponse, CaseHistoryResponse, CaseListResponse, CaseNoteCreateRequest,
    CaseNoteResponse, CaseResponse, CaseStatsResponse, CaseStatusRequest,
    CaseTaskCreateRequest, CaseTaskResponse, CaseUpdateRequest,
)
from app.services.soc_ops_service import (
    AuditService, as_utc, hostname_of,
)
from app.core.logging import get_logger

logger = get_logger(__name__)

_TERMINAL_STATUSES = {"closed", "cancelled"}


class CaseService:
    """Incident case lifecycle management."""

    def __init__(self) -> None:
        self.audit = AuditService()

    # ------------------------------------------------------------------
    # CRUD
    # ------------------------------------------------------------------

    async def create_case(
        self, db: AsyncSession, body: CaseCreateRequest, actor: str = "analyst",
    ) -> CaseResponse:
        case = SOCCase(
            title=body.title, description=body.description,
            priority=body.priority, status="open", owner=body.owner,
            analysts=body.analysts or [], tags=body.tags or [],
            domains=[hostname_of(d) or d for d in body.domains if d],
            iocs=[], threat_actors=[], campaigns=[], infrastructure=[],
        )
        db.add(case)
        await db.flush()
        await self._record_history(db, case.id, "created", actor, f"Case created: {body.title}")
        await self.audit.record(db, actor, "case.create", "case", str(case.id), body.title)
        return await self.get_case(db, case.id)  # type: ignore[return-value]

    async def search_cases(
        self, db: AsyncSession, status: str | None = None,
        priority: str | None = None, owner: str | None = None,
        domain: str | None = None, search: str | None = None,
        page: int = 1, page_size: int = 20,
    ) -> CaseListResponse:
        stmt = select(SOCCase)
        if status:
            stmt = stmt.where(SOCCase.status == status)
        if priority:
            stmt = stmt.where(SOCCase.priority == priority)
        if owner:
            stmt = stmt.where(SOCCase.owner == owner)
        if domain:
            stmt = stmt.where(SOCCase.domains.cast(str).contains(domain.lower()))
        if search:
            like = f"%{search}%"
            stmt = stmt.where(or_(
                SOCCase.title.ilike(like), SOCCase.description.ilike(like),
            ))
        total = int((await db.execute(select(func.count()).select_from(stmt.subquery()))).scalar_one() or 0)
        rows = (await db.execute(
            stmt.order_by(SOCCase.created_at.desc())
            .offset((page - 1) * page_size).limit(page_size)
        )).scalars().all()
        return CaseListResponse(
            items=[await self._to_response(db, c) for c in rows],
            total=total, page=page, page_size=page_size,
            total_pages=max(1, (total + page_size - 1) // page_size),
        )

    async def get_case(self, db: AsyncSession, case_id: uuid.UUID) -> CaseDetailResponse | None:
        case = (await db.execute(select(SOCCase).where(SOCCase.id == case_id))).scalar_one_or_none()
        if not case:
            return None
        notes = (await db.execute(
            select(SOCCaseNote).where(SOCCaseNote.case_id == case_id)
            .order_by(SOCCaseNote.created_at.desc())
        )).scalars().all()
        tasks = (await db.execute(
            select(SOCCaseTask).where(SOCCaseTask.case_id == case_id)
            .order_by(SOCCaseTask.created_at.asc())
        )).scalars().all()
        evidence = (await db.execute(
            select(SOCCaseEvidence).where(SOCCaseEvidence.case_id == case_id)
            .order_by(SOCCaseEvidence.collected_at.desc())
        )).scalars().all()
        history = (await db.execute(
            select(SOCCaseHistory).where(SOCCaseHistory.case_id == case_id)
            .order_by(SOCCaseHistory.timestamp.asc())
        )).scalars().all()
        base = await self._to_response(db, case)
        detail = CaseDetailResponse(**base.model_dump())
        detail.notes = [self._note_response(n) for n in notes]
        detail.tasks = [self._task_response(t) for t in tasks]
        detail.evidence = [self._evidence_response(e) for e in evidence]
        detail.history = [
            CaseHistoryResponse(
                id=h.id, case_id=h.case_id, action=h.action, actor=h.actor,
                timestamp=h.timestamp, details=h.details,
                previous_state=h.previous_state, new_state=h.new_state,
            )
            for h in history
        ]
        return detail

    async def update_case(
        self, db: AsyncSession, case_id: uuid.UUID,
        body: CaseUpdateRequest, actor: str = "analyst",
    ) -> CaseResponse | None:
        case = (await db.execute(select(SOCCase).where(SOCCase.id == case_id))).scalar_one_or_none()
        if not case:
            return None
        changes: list[str] = []
        data = body.model_dump(exclude_unset=True)
        for key, value in data.items():
            if value is None or not hasattr(case, key):
                continue
            if key == "domains" and isinstance(value, list):
                value = [hostname_of(d) or d for d in value if d]
            setattr(case, key, value)
            changes.append(key)
        if "status" in data and data["status"] in _TERMINAL_STATUSES and not case.closed_at:
            case.closed_at = datetime.now(timezone.utc)
        if data.get("status") not in _TERMINAL_STATUSES and data.get("status") is not None:
            case.closed_at = None
        if changes:
            await self._record_history(db, case.id, "updated", actor, f"Updated: {', '.join(changes)}")
            await self.audit.record(db, actor, "case.update", "case", str(case_id), ", ".join(changes))
        await db.flush()
        return await self.get_case(db, case.id)  # type: ignore[return-value]

    async def delete_case(self, db: AsyncSession, case_id: uuid.UUID, actor: str = "analyst") -> bool:
        case = (await db.execute(select(SOCCase).where(SOCCase.id == case_id))).scalar_one_or_none()
        if not case:
            return False
        await db.delete(case)
        await self.audit.record(db, actor, "case.delete", "case", str(case_id), case.title)
        await db.flush()
        return True

    # ------------------------------------------------------------------
    # Status / assignment
    # ------------------------------------------------------------------

    async def change_status(
        self, db: AsyncSession, case_id: uuid.UUID,
        body: CaseStatusRequest, actor: str = "analyst",
    ) -> CaseResponse | None:
        case = (await db.execute(select(SOCCase).where(SOCCase.id == case_id))).scalar_one_or_none()
        if not case:
            return None
        old = case.status
        case.status = body.new_status
        if body.new_status in _TERMINAL_STATUSES:
            case.closed_at = datetime.now(timezone.utc)
        else:
            case.closed_at = None
        await self._record_history(
            db, case.id, "status_change", actor,
            body.reason or f"{old} → {body.new_status}",
            previous_state=old, new_state=body.new_status,
        )
        await self.audit.record(db, actor, "case.status", "case", str(case_id), f"{old} → {body.new_status}")
        await db.flush()
        return await self.get_case(db, case.id)  # type: ignore[return-value]

    async def assign_case(
        self, db: AsyncSession, case_id: uuid.UUID,
        body: CaseAssignRequest, actor: str = "analyst",
    ) -> CaseResponse | None:
        case = (await db.execute(select(SOCCase).where(SOCCase.id == case_id))).scalar_one_or_none()
        if not case:
            return None
        case.owner = body.owner
        if body.analysts:
            case.analysts = list(dict.fromkeys(body.analysts))
        await self._record_history(
            db, case.id, "assigned", actor,
            f"owner={body.owner or 'unassigned'}, analysts={len(body.analysts)}",
        )
        await self.audit.record(db, actor, "case.assign", "case", str(case_id), body.owner)
        await db.flush()
        return await self.get_case(db, case.id)  # type: ignore[return-value]

    # ------------------------------------------------------------------
    # Notes / tasks / evidence
    # ------------------------------------------------------------------

    async def add_note(
        self, db: AsyncSession, case_id: uuid.UUID,
        body: CaseNoteCreateRequest, actor: str = "analyst",
    ) -> CaseNoteResponse | None:
        if not (await self._case_exists(db, case_id)):
            return None
        note = SOCCaseNote(
            case_id=case_id, content=body.content,
            author=body.author or actor, is_private=body.is_private,
        )
        db.add(note)
        await db.flush()
        await self.audit.record(db, actor, "case.note", "case", str(case_id), "note added")
        return self._note_response(note)

    async def add_task(
        self, db: AsyncSession, case_id: uuid.UUID,
        body: CaseTaskCreateRequest, actor: str = "analyst",
    ) -> CaseTaskResponse | None:
        if not (await self._case_exists(db, case_id)):
            return None
        task = SOCCaseTask(
            case_id=case_id, title=body.title, description=body.description,
            assigned_to=body.assigned_to, priority=body.priority, due_at=body.due_at,
        )
        db.add(task)
        await db.flush()
        await self.audit.record(db, actor, "case.task", "case", str(case_id), body.title)
        return self._task_response(task)

    async def complete_task(
        self, db: AsyncSession, case_id: uuid.UUID, task_id: uuid.UUID, actor: str = "analyst",
    ) -> CaseTaskResponse | None:
        task = (await db.execute(select(SOCCaseTask).where(
            SOCCaseTask.id == task_id, SOCCaseTask.case_id == case_id,
        ))).scalar_one_or_none()
        if not task:
            return None
        task.status = "completed"
        task.completed_at = datetime.now(timezone.utc)
        await db.flush()
        await self.audit.record(db, actor, "case.task.complete", "case", str(case_id), task.title)
        return self._task_response(task)

    async def add_evidence(
        self, db: AsyncSession, case_id: uuid.UUID,
        body: CaseEvidenceCreateRequest, actor: str = "analyst",
    ) -> CaseEvidenceResponse | None:
        if not (await self._case_exists(db, case_id)):
            return None
        collected_at = datetime.now(timezone.utc)
        integrity = hashlib.sha256(
            f"{body.evidence_type}|{body.value}|{collected_at.isoformat()}".encode("utf-8")
        ).hexdigest()
        item = SOCCaseEvidence(
            case_id=case_id, evidence_type=body.evidence_type, value=body.value[:8000],
            description=body.description, source=body.source,
            collected_at=collected_at, integrity_hash=integrity, tags=body.tags or [],
        )
        db.add(item)
        await db.flush()
        await self.audit.record(db, actor, "case.evidence", "case", str(case_id), body.evidence_type)
        return self._evidence_response(item)

    # ------------------------------------------------------------------
    # Stats
    # ------------------------------------------------------------------

    async def stats(self, db: AsyncSession) -> CaseStatsResponse:
        total = int((await db.execute(select(func.count()).select_from(SOCCase))).scalar_one() or 0)
        by_status = {s: int(c) for s, c in (await db.execute(
            select(SOCCase.status, func.count()).group_by(SOCCase.status)
        )).all()}
        by_priority = {p: int(c) for p, c in (await db.execute(
            select(SOCCase.priority, func.count()).group_by(SOCCase.priority)
        )).all()}
        total_tasks = int((await db.execute(select(func.count()).select_from(SOCCaseTask))).scalar_one() or 0)
        open_tasks = int((await db.execute(
            select(func.count()).select_from(SOCCaseTask).where(SOCCaseTask.status != "completed")
        )).scalar_one() or 0)
        total_evidence = int((await db.execute(select(func.count()).select_from(SOCCaseEvidence))).scalar_one() or 0)
        # Count distinct IOC values referenced across all cases (JSON column)
        all_cases = (await db.execute(select(SOCCase.iocs))).scalars().all()
        unique_iocs: set[str] = set()
        for iocs in all_cases:
            unique_iocs.update(str(v) for v in (iocs or []))
        total_iocs = len(unique_iocs)
        return CaseStatsResponse(
            total=total, by_status=by_status, by_priority=by_priority,
            total_tasks=total_tasks, open_tasks=open_tasks,
            total_evidence=total_evidence, total_iocs=total_iocs,
        )

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    async def _case_exists(self, db: AsyncSession, case_id: uuid.UUID) -> bool:
        return (await db.execute(select(SOCCase.id).where(SOCCase.id == case_id))).scalar_one_or_none() is not None

    async def _record_history(
        self, db: AsyncSession, case_id: uuid.UUID, action: str, actor: str,
        details: str, previous_state: str | None = None, new_state: str | None = None,
    ) -> None:
        db.add(SOCCaseHistory(
            case_id=case_id, action=action, actor=actor, details=details,
            previous_state=previous_state, new_state=new_state,
        ))
        await db.flush()

    async def _to_response(self, db: AsyncSession, case: SOCCase) -> CaseResponse:
        note_count = int((await db.execute(
            select(func.count()).select_from(SOCCaseNote).where(SOCCaseNote.case_id == case.id)
        )).scalar_one() or 0)
        evidence_count = int((await db.execute(
            select(func.count()).select_from(SOCCaseEvidence).where(SOCCaseEvidence.case_id == case.id)
        )).scalar_one() or 0)
        return CaseResponse(
            id=case.id, title=case.title, description=case.description or "",
            priority=case.priority, status=case.status, owner=case.owner or "",
            analysts=list(case.analysts or []), tags=list(case.tags or []),
            domains=list(case.domains or []),
            ioc_count=len(case.iocs or []),
            threat_actors=list(case.threat_actors or []),
            campaigns=list(case.campaigns or []),
            note_count=note_count, evidence_count=evidence_count,
            created_at=case.created_at, updated_at=case.updated_at,
            closed_at=as_utc(case.closed_at), resolution=case.resolution or "",
        )

    @staticmethod
    def _note_response(n: SOCCaseNote) -> CaseNoteResponse:
        return CaseNoteResponse(
            id=n.id, case_id=n.case_id, content=n.content, author=n.author,
            is_private=n.is_private, created_at=n.created_at,
        )

    @staticmethod
    def _task_response(t: SOCCaseTask) -> CaseTaskResponse:
        return CaseTaskResponse(
            id=t.id, case_id=t.case_id, title=t.title, description=t.description or "",
            assigned_to=t.assigned_to, status=t.status, priority=t.priority,
            created_at=t.created_at, completed_at=as_utc(t.completed_at),
        )

    @staticmethod
    def _evidence_response(e: SOCCaseEvidence) -> CaseEvidenceResponse:
        return CaseEvidenceResponse(
            id=e.id, case_id=e.case_id, evidence_type=e.evidence_type,
            value=e.value, description=e.description, source=e.source,
            collected_at=e.collected_at, integrity_hash=e.integrity_hash,
            tags=list(e.tags or []),
        )
