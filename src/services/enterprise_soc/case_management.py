"""
PhishGuard AI – Case Management
=================================
Part 4: Implement Investigation Cases with full lifecycle support.

Each case contains: ID, Priority, Status, Owner, Analysts,
Timeline, Evidence, IOCs, Threat Actors, Campaigns, Infrastructure,
Notes, Attachments, Tags, Tasks, History, Audit Log.

Supports: Open, Assign, Escalate, Close, Archive workflows.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set
from collections import defaultdict

logger = logging.getLogger(__name__)


class CaseStatus(str, Enum):
    OPEN = "open"
    ASSIGNED = "assigned"
    IN_PROGRESS = "in_progress"
    ESCALATED = "escalated"
    RESOLVED = "resolved"
    CLOSED = "closed"
    ARCHIVED = "archived"


class CasePriority(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class CaseTask:
    """A task within an investigation case."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    title: str = ""
    description: str = ""
    assigned_to: str = ""
    status: str = "pending"  # pending, in_progress, completed, blocked
    priority: CasePriority = CasePriority.MEDIUM
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    completed_at: Optional[str] = None
    due_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "assigned_to": self.assigned_to,
            "status": self.status,
            "priority": self.priority.value,
            "created_at": self.created_at,
            "completed_at": self.completed_at,
            "due_at": self.due_at,
        }


@dataclass
class CaseNote:
    """An analyst note on a case."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    content: str = ""
    author: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    is_private: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "content": self.content,
            "author": self.author,
            "created_at": self.created_at,
            "is_private": self.is_private,
        }


@dataclass
class CaseEvidence:
    """Evidence linked to a case."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    evidence_type: str = ""
    value: str = ""
    description: str = ""
    source: str = ""
    collected_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    hash: str = ""
    tags: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "evidence_type": self.evidence_type,
            "value": self.value,
            "description": self.description,
            "source": self.source,
            "collected_at": self.collected_at,
            "hash": self.hash,
            "tags": self.tags,
        }


@dataclass
class CaseHistoryEntry:
    """An audit trail entry for a case."""
    action: str = ""
    actor: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    details: str = ""
    previous_state: Optional[str] = None
    new_state: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action": self.action,
            "actor": self.actor,
            "timestamp": self.timestamp,
            "details": self.details,
            "previous_state": self.previous_state,
            "new_state": self.new_state,
        }


@dataclass
class InvestigationCase:
    """A full investigation case."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    title: str = ""
    description: str = ""
    priority: CasePriority = CasePriority.MEDIUM
    status: CaseStatus = CaseStatus.OPEN
    owner: str = ""
    analysts: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)

    # Linked intelligence
    domains: List[str] = field(default_factory=list)
    iocs: List[str] = field(default_factory=list)
    threat_actors: List[str] = field(default_factory=list)
    campaigns: List[str] = field(default_factory=list)
    infrastructure: List[str] = field(default_factory=list)

    # Case content
    notes: List[CaseNote] = field(default_factory=list)
    tasks: List[CaseTask] = field(default_factory=list)
    evidence: List[CaseEvidence] = field(default_factory=list)
    attachments: List[str] = field(default_factory=list)

    # Audit
    history: List[CaseHistoryEntry] = field(default_factory=list)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    closed_at: Optional[str] = None
    resolution: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "priority": self.priority.value,
            "status": self.status.value,
            "owner": self.owner,
            "analysts": self.analysts,
            "tags": self.tags,
            "domains": self.domains,
            "ioc_count": len(self.iocs),
            "threat_actors": self.threat_actors,
            "campaigns": self.campaigns,
            "infrastructure": self.infrastructure,
            "note_count": len(self.notes),
            "task_counts": {
                "total": len(self.tasks),
                "pending": sum(1 for t in self.tasks if t.status == "pending"),
                "completed": sum(1 for t in self.tasks if t.status == "completed"),
            },
            "evidence_count": len(self.evidence),
            "history_count": len(self.history),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "closed_at": self.closed_at,
            "resolution": self.resolution,
        }

    def to_summary(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "priority": self.priority.value,
            "status": self.status.value,
            "owner": self.owner,
            "analyst_count": len(self.analysts),
            "domain_count": len(self.domains),
            "task_summary": f"{sum(1 for t in self.tasks if t.status == 'completed')}/{len(self.tasks)}",
            "updated_at": self.updated_at,
            "age_hours": round(
                (datetime.now(timezone.utc) - datetime.fromisoformat(self.created_at)).total_seconds() / 3600, 1
            ),
        }


class CaseManagementEngine:
    """
    Case Management Engine — manages the full lifecycle of investigation cases.

    Supports: Open, Assign, Escalate, Close, Archive workflows
    with full audit trail, task management, and evidence tracking.
    """

    def __init__(self) -> None:
        self._cases: Dict[str, InvestigationCase] = {}
        self._status_index: Dict[str, Set[str]] = defaultdict(set)
        self._owner_index: Dict[str, Set[str]] = defaultdict(set)
        self._domain_index: Dict[str, Set[str]] = defaultdict(set)
        self._tag_index: Dict[str, Set[str]] = defaultdict(set)

    # ── CRUD Operations ────────────────────────────────────────────

    def create_case(
        self,
        title: str = "",
        description: str = "",
        priority: CasePriority = CasePriority.MEDIUM,
        owner: str = "",
        analysts: Optional[List[str]] = None,
        tags: Optional[List[str]] = None,
        domains: Optional[List[str]] = None,
    ) -> InvestigationCase:
        """Create a new investigation case."""
        case = InvestigationCase(
            title=title,
            description=description,
            priority=priority,
            owner=owner,
            analysts=analysts or [],
            tags=tags or [],
            domains=domains or [],
        )

        case.history.append(CaseHistoryEntry(
            action="created",
            actor=owner or "system",
            details=f"Case created with priority {priority.value}",
        ))

        self._index_case(case)
        logger.info("Case created: %s (priority=%s)", case.id, priority.value)
        return case

    def get_case(self, case_id: str) -> Optional[InvestigationCase]:
        return self._cases.get(case_id)

    def update_case(
        self,
        case_id: str,
        title: Optional[str] = None,
        description: Optional[str] = None,
        priority: Optional[CasePriority] = None,
        actor: str = "system",
    ) -> Optional[InvestigationCase]:
        """Update case metadata."""
        case = self._cases.get(case_id)
        if not case:
            return None

        if title:
            case.history.append(CaseHistoryEntry(
                action="updated", actor=actor,
                details=f"Title changed to: {title}",
            ))
            case.title = title

        if description:
            case.description = description

        if priority and priority != case.priority:
            case.history.append(CaseHistoryEntry(
                action="priority_changed", actor=actor,
                previous_state=case.priority.value,
                new_state=priority.value,
                details=f"Priority changed from {case.priority.value} to {priority.value}",
            ))
            case.priority = priority

        case.updated_at = datetime.now(timezone.utc).isoformat()
        return case

    def delete_case(self, case_id: str) -> bool:
        case = self._cases.pop(case_id, None)
        if not case:
            return False
        self._remove_index(case)
        return True

    def list_cases(
        self,
        status: Optional[CaseStatus] = None,
        priority: Optional[CasePriority] = None,
        owner: Optional[str] = None,
        tags: Optional[List[str]] = None,
        domain: Optional[str] = None,
        page: int = 1,
        page_size: int = 20,
    ) -> List[InvestigationCase]:
        """List cases with optional filters."""
        if status:
            ids = self._status_index.get(status.value, set())
        elif owner:
            ids = self._owner_index.get(owner, set())
        elif domain:
            ids = self._domain_index.get(domain, set())
        elif tags:
            ids = set()
            for tag in tags:
                ids.update(self._tag_index.get(tag, set()))
        else:
            ids = set(self._cases.keys())

        cases = [self._cases[cid] for cid in ids if cid in self._cases]

        if priority:
            cases = [c for c in cases if c.priority == priority]

        cases.sort(key=lambda x: x.updated_at, reverse=True)
        start = (page - 1) * page_size
        return cases[start:start + page_size]

    def get_case_stats(self) -> Dict[str, Any]:
        """Get case statistics."""
        cases = list(self._cases.values())
        return {
            "total": len(cases),
            "by_status": {
                s.value: sum(1 for c in cases if c.status == s)
                for s in CaseStatus
            },
            "by_priority": {
                p.value: sum(1 for c in cases if c.priority == p)
                for p in CasePriority
            },
            "total_tasks": sum(len(c.tasks) for c in cases),
            "open_tasks": sum(sum(1 for t in c.tasks if t.status == "pending") for c in cases),
            "total_evidence": sum(len(c.evidence) for c in cases),
            "total_iocs": sum(len(c.iocs) for c in cases),
        }

    # ── Status Workflow ────────────────────────────────────────────

    def change_status(
        self,
        case_id: str,
        new_status: CaseStatus,
        actor: str = "system",
        reason: str = "",
    ) -> Optional[InvestigationCase]:
        """Change case status with audit trail."""
        case = self._cases.get(case_id)
        if not case:
            return None

        old_status = case.status
        case.status = new_status
        case.updated_at = datetime.now(timezone.utc).isoformat()

        if new_status == CaseStatus.CLOSED or new_status == CaseStatus.RESOLVED:
            case.closed_at = datetime.now(timezone.utc).isoformat()

        # Update indexes
        self._status_index[old_status.value].discard(case_id)
        self._status_index[new_status.value].add(case_id)

        case.history.append(CaseHistoryEntry(
            action="status_change", actor=actor,
            previous_state=old_status.value,
            new_state=new_status.value,
            details=reason or f"Status changed from {old_status.value} to {new_status.value}",
        ))

        logger.info("Case %s status: %s -> %s (by %s)", case_id, old_status.value, new_status.value, actor)
        return case

    def assign_case(
        self, case_id: str, owner: str, analysts: Optional[List[str]] = None,
    ) -> Optional[InvestigationCase]:
        """Assign a case to an analyst."""
        case = self._cases.get(case_id)
        if not case:
            return None

        old_owner = case.owner
        case.owner = owner
        if analysts:
            case.analysts = list(set(case.analysts + analysts))

        case.status = CaseStatus.ASSIGNED
        case.updated_at = datetime.now(timezone.utc).isoformat()

        self._owner_index[old_owner].discard(case_id)
        self._owner_index[owner].add(case_id)
        self._status_index[CaseStatus.OPEN.value].discard(case_id)
        self._status_index[CaseStatus.ASSIGNED.value].add(case_id)

        case.history.append(CaseHistoryEntry(
            action="assigned", actor=owner,
            previous_state=f"Owner: {old_owner}",
            new_state=f"Owner: {owner}",
            details=f"Case assigned to {owner}" + (f" with {len(analysts)} analysts" if analysts else ""),
        ))
        return case

    def escalate_case(
        self, case_id: str, reason: str = "", actor: str = "system",
    ) -> Optional[InvestigationCase]:
        """Escalate a case."""
        case = self._cases.get(case_id)
        if not case:
            return None

        old_status = case.status
        case.status = CaseStatus.ESCALATED
        case.priority = CasePriority.HIGH if case.priority == CasePriority.LOW else case.priority
        case.updated_at = datetime.now(timezone.utc).isoformat()

        self._status_index[old_status.value].discard(case_id)
        self._status_index[CaseStatus.ESCALATED.value].add(case_id)

        case.history.append(CaseHistoryEntry(
            action="escalated", actor=actor,
            previous_state=old_status.value,
            new_state=CaseStatus.ESCALATED.value,
            details=reason or "Case escalated",
        ))
        return case

    # ── Case Content ───────────────────────────────────────────────

    def add_note(
        self, case_id: str, content: str, author: str = "", is_private: bool = False,
    ) -> Optional[CaseNote]:
        case = self._cases.get(case_id)
        if not case:
            return None
        note = CaseNote(content=content, author=author, is_private=is_private)
        case.notes.append(note)
        case.updated_at = datetime.now(timezone.utc).isoformat()
        return note

    def add_task(
        self, case_id: str, title: str, description: str = "",
        assigned_to: str = "", priority: CasePriority = CasePriority.MEDIUM,
    ) -> Optional[CaseTask]:
        case = self._cases.get(case_id)
        if not case:
            return None
        task = CaseTask(
            title=title, description=description,
            assigned_to=assigned_to, priority=priority,
        )
        case.tasks.append(task)
        case.updated_at = datetime.now(timezone.utc).isoformat()
        return task

    def complete_task(self, case_id: str, task_id: str) -> bool:
        case = self._cases.get(case_id)
        if not case:
            return False
        for task in case.tasks:
            if task.id == task_id:
                task.status = "completed"
                task.completed_at = datetime.now(timezone.utc).isoformat()
                case.updated_at = datetime.now(timezone.utc).isoformat()
                return True
        return False

    def add_evidence(
        self, case_id: str, evidence_type: str, value: str,
        description: str = "", source: str = "", tags: Optional[List[str]] = None,
    ) -> Optional[CaseEvidence]:
        case = self._cases.get(case_id)
        if not case:
            return None
        ev = CaseEvidence(
            evidence_type=evidence_type, value=value,
            description=description, source=source, tags=tags or [],
        )
        case.evidence.append(ev)
        case.updated_at = datetime.now(timezone.utc).isoformat()
        return ev

    def link_ioc(self, case_id: str, ioc_id: str) -> bool:
        case = self._cases.get(case_id)
        if not case:
            return False
        if ioc_id not in case.iocs:
            case.iocs.append(ioc_id)
            case.updated_at = datetime.now(timezone.utc).isoformat()
        return True

    def link_threat_actor(self, case_id: str, actor_id: str) -> bool:
        case = self._cases.get(case_id)
        if not case:
            return False
        if actor_id not in case.threat_actors:
            case.threat_actors.append(actor_id)
            case.updated_at = datetime.now(timezone.utc).isoformat()
        return True

    def link_campaign(self, case_id: str, campaign_id: str) -> bool:
        case = self._cases.get(case_id)
        if not case:
            return False
        if campaign_id not in case.campaigns:
            case.campaigns.append(campaign_id)
            case.updated_at = datetime.now(timezone.utc).isoformat()
        return True

    def link_domain(self, case_id: str, domain: str) -> bool:
        case = self._cases.get(case_id)
        if not case:
            return False
        if domain not in case.domains:
            case.domains.append(domain)
            self._domain_index[domain].add(case_id)
            case.updated_at = datetime.now(timezone.utc).isoformat()
        return True

    # ── Internal ───────────────────────────────────────────────────

    def _index_case(self, case: InvestigationCase) -> None:
        self._cases[case.id] = case
        self._status_index[case.status.value].add(case.id)
        self._owner_index[case.owner].add(case.id)
        for domain in case.domains:
            self._domain_index[domain].add(case.id)
        for tag in case.tags:
            self._tag_index[tag].add(case.id)

    def _remove_index(self, case: InvestigationCase) -> None:
        self._status_index[case.status.value].discard(case.id)
        self._owner_index[case.owner].discard(case.id)
        for domain in case.domains:
            self._domain_index[domain].discard(case.id)
        for tag in case.tags:
            self._tag_index[tag].discard(case.id)
