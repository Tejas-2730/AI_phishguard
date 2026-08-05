"""
PhishGuard AI – SOC Brain Decision Memory
===========================================
Phase 16: Persistent storage and retrieval of brain decisions.

Provides in-memory cache and database-backed persistence for
all brain decisions, tasks, and memory entries.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from src.database.database import SessionLocal, get_db
from src.database import models_soc
from src.services.enterprise_soc.brain.brain_models import (
    BrainDecision,
    BrainDecisionType,
    BrainDecisionOutcome,
    BrainPriority,
    AlternativeOption,
    PriorityScores,
    ConfidenceBreakdown,
    ResourceUsage,
    BrainTask,
    BrainTaskType,
    BrainTaskStatus,
    BrainMemory,
    BrainFeedback,
)

logger = logging.getLogger(__name__)


class DecisionMemory:
    """
    SOC Brain Decision Memory.

    Combines an in-memory cache with database-backed persistence.
    All decisions are persisted to the database and cached in memory
    for fast retrieval.
    """

    def __init__(self, db: Optional[Session] = None) -> None:
        self._db = db or SessionLocal()
        self._cache: Dict[str, BrainDecision] = {}
        self._task_cache: Dict[str, BrainTask] = {}
        self._memory_cache: Dict[str, BrainMemory] = {}

        # Load existing decisions from DB
        self._load_from_db()

        logger.info("DecisionMemory initialized with %d cached decisions", len(self._cache))

    # ════════════════════════════════════════════════════════════════════════
    #  Decision Storage
    # ════════════════════════════════════════════════════════════════════════

    def store_decision(self, decision: BrainDecision) -> None:
        """Store a decision in memory and persist to database."""
        self._cache[decision.decision_id] = decision
        self._persist_decision(decision)

    def update_decision(self, decision: BrainDecision) -> None:
        """Update an existing decision in memory and database."""
        self._cache[decision.decision_id] = decision
        self._update_decision_db(decision)

    def get_decision(self, decision_id: str) -> Optional[BrainDecision]:
        """Get a decision by ID, checking cache first."""
        if decision_id in self._cache:
            return self._cache[decision_id]
        return self._load_decision_from_db(decision_id)

    def get_decisions_paginated(
        self,
        page: int = 1,
        page_size: int = 50,
        source_type: Optional[str] = None,
        decision_type: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Get decisions with pagination and optional filtering."""
        decisions = list(self._cache.values())

        if source_type:
            decisions = [d for d in decisions if d.source_type == source_type]
        if decision_type:
            decisions = [d for d in decisions if d.decision_type.value == decision_type]

        decisions.sort(key=lambda d: d.created_at, reverse=True)
        total = len(decisions)
        start = (page - 1) * page_size
        paged = decisions[start:start + page_size]

        return {
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": max(1, (total + page_size - 1) // page_size),
            "decisions": [d.to_summary() for d in paged],
        }

    def get_recent_decisions(
        self, limit: int = 20, min_priority: Optional[str] = None,
    ) -> List[BrainDecision]:
        """Get recent decisions, optionally filtered by minimum priority."""
        decisions = sorted(
            self._cache.values(),
            key=lambda d: d.created_at,
            reverse=True,
        )
        if min_priority:
            priority_order = {
                "critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0,
            }
            min_level = priority_order.get(min_priority, 0)
            decisions = [
                d for d in decisions
                if priority_order.get(d.priority.value, 0) >= min_level
            ]
        return decisions[:limit]

    # ════════════════════════════════════════════════════════════════════════
    #  Task Storage
    # ════════════════════════════════════════════════════════════════════════

    def store_task(self, task: BrainTask) -> None:
        """Store a task in memory and persist to database."""
        self._task_cache[task.task_id] = task
        self._persist_task(task)

    def update_task(self, task: BrainTask) -> None:
        """Update an existing task."""
        self._task_cache[task.task_id] = task
        self._update_task_db(task)

    def get_task(self, task_id: str) -> Optional[BrainTask]:
        """Get a task by ID."""
        if task_id in self._task_cache:
            return self._task_cache[task_id]
        return self._load_task_from_db(task_id)

    def get_tasks_by_status(self, status: BrainTaskStatus) -> List[BrainTask]:
        """Get all tasks with a given status."""
        return [
            t for t in self._task_cache.values()
            if t.status == status
        ]

    def get_pending_tasks(self) -> List[BrainTask]:
        """Get all pending tasks, sorted by priority and scheduled time."""
        tasks = [
            t for t in self._task_cache.values()
            if t.status == BrainTaskStatus.PENDING
        ]
        priority_order = {
            BrainPriority.CRITICAL: 4, BrainPriority.HIGH: 3,
            BrainPriority.MEDIUM: 2, BrainPriority.LOW: 1, BrainPriority.INFO: 0,
        }
        tasks.sort(
            key=lambda t: (
                -priority_order.get(t.priority, 0),
                t.scheduled_at,
            ),
        )
        return tasks

    def get_tasks_paginated(
        self,
        page: int = 1,
        page_size: int = 50,
        task_type: Optional[str] = None,
        status: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Get tasks with pagination."""
        tasks = list(self._task_cache.values())
        if task_type:
            tasks = [t for t in tasks if t.task_type.value == task_type]
        if status:
            tasks = [t for t in tasks if t.status.value == status]

        tasks.sort(key=lambda t: t.created_at, reverse=True)
        total = len(tasks)
        start = (page - 1) * page_size
        paged = tasks[start:start + page_size]

        return {
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": max(1, (total + page_size - 1) // page_size),
            "tasks": [t.to_dict() for t in paged],
        }

    # ════════════════════════════════════════════════════════════════════════
    #  Memory Storage
    # ════════════════════════════════════════════════════════════════════════

    def store_memory(self, memory: BrainMemory) -> None:
        """Store a memory entry."""
        self._memory_cache[memory.memory_key] = memory
        self._persist_memory(memory)

    def get_memory(self, memory_key: str) -> Optional[BrainMemory]:
        """Get a memory entry by key."""
        if memory_key in self._memory_cache:
            entry = self._memory_cache[memory_key]
            # Check expiry
            if entry.expires_at:
                expires = datetime.fromisoformat(entry.expires_at)
                if expires < datetime.now(timezone.utc):
                    del self._memory_cache[memory_key]
                    return None
            return entry
        return self._load_memory_from_db(memory_key)

    def search_memories(
        self, memory_type: Optional[str] = None, tags: Optional[List[str]] = None,
    ) -> List[BrainMemory]:
        """Search memory entries by type and tags."""
        results = list(self._memory_cache.values())
        if memory_type:
            results = [m for m in results if m.memory_type == memory_type]
        if tags:
            results = [m for m in results if any(t in m.tags for t in tags)]
        return results

    # ════════════════════════════════════════════════════════════════════════
    #  Database Persistence
    # ════════════════════════════════════════════════════════════════════════

    def _persist_decision(self, decision: BrainDecision) -> None:
        """Persist a decision to the database."""
        try:
            existing = self._db.query(models_soc.SOCDecision).filter(
                models_soc.SOCDecision.id == decision.decision_id,
            ).first()
            if existing:
                return

            db_decision = models_soc.SOCDecision(
                id=decision.decision_id,
                decision_type=decision.decision_type.value,
                status=decision.status,
                priority=decision.priority.value,
                source_type=decision.source_type,
                source_id=decision.source_id,
                source_summary=decision.source_summary,
                confidence=decision.confidence,
                reasoning=decision.reasoning,
                supporting_evidence=json.dumps(decision.supporting_evidence),
                expected_outcome=decision.expected_outcome,
                alternative_options=json.dumps(
                    [a.to_dict() for a in decision.alternative_options],
                ),
                incident_priority=decision.priority_scores.incident_priority,
                campaign_priority=decision.priority_scores.campaign_priority,
                business_priority=decision.priority_scores.business_priority,
                threat_priority=decision.priority_scores.threat_priority,
                response_priority=decision.priority_scores.response_priority,
                global_priority=decision.priority_scores.global_priority,
                action_taken=decision.action_taken,
                executed_by=decision.executed_by,
                result=json.dumps(decision.result),
                outcome=decision.outcome.value,
                requires_approval=decision.requires_approval,
                approved_by=decision.approved_by,
                governance_id=decision.governance_id,
            )
            self._db.add(db_decision)
            self._db.commit()
        except Exception as e:
            self._db.rollback()
            logger.warning("Failed to persist decision %s: %s", decision.decision_id[:8], e)

    def _update_decision_db(self, decision: BrainDecision) -> None:
        """Update a decision in the database."""
        try:
            db_decision = self._db.query(models_soc.SOCDecision).filter(
                models_soc.SOCDecision.id == decision.decision_id,
            ).first()
            if db_decision:
                db_decision.status = decision.status
                db_decision.outcome = decision.outcome.value
                db_decision.action_taken = decision.action_taken
                db_decision.executed_by = decision.executed_by
                db_decision.result = json.dumps(decision.result)
                db_decision.global_priority = decision.priority_scores.global_priority
                self._db.commit()
        except Exception as e:
            self._db.rollback()
            logger.warning("Failed to update decision %s: %s", decision.decision_id[:8], e)

    def _load_decision_from_db(self, decision_id: str) -> Optional[BrainDecision]:
        """Load a single decision from the database."""
        try:
            db_decision = self._db.query(models_soc.SOCDecision).filter(
                models_soc.SOCDecision.id == decision_id,
            ).first()
            if db_decision:
                return self._db_to_decision(db_decision)
        except Exception as e:
            logger.warning("Failed to load decision %s: %s", decision_id[:8], e)
        return None

    def _load_from_db(self) -> None:
        """Load all decisions from the database into cache on startup."""
        try:
            db_decisions = self._db.query(models_soc.SOCDecision).order_by(
                models_soc.SOCDecision.created_at.desc(),
            ).limit(500).all()
            for db_d in db_decisions:
                try:
                    decision = self._db_to_decision(db_d)
                    self._cache[decision.decision_id] = decision
                except Exception as e:
                    logger.debug("Skipping decision load: %s", e)

            # Load tasks
            db_tasks = self._db.query(models_soc.SOCTask).order_by(
                models_soc.SOCTask.created_at.desc(),
            ).limit(500).all()
            for db_t in db_tasks:
                try:
                    task = self._db_to_task(db_t)
                    self._task_cache[task.task_id] = task
                except Exception as e:
                    logger.debug("Skipping task load: %s", e)

            logger.debug(
                "Loaded %d decisions and %d tasks from DB",
                len(db_decisions), len(db_tasks),
            )
        except Exception as e:
            logger.warning("Failed to load from DB: %s", e)

    def _db_to_decision(self, db_d: models_soc.SOCDecision) -> BrainDecision:
        """Convert a DB decision model to a BrainDecision."""
        return BrainDecision(
            decision_id=db_d.id,
            decision_type=BrainDecisionType(db_d.decision_type),
            status=db_d.status,
            priority=BrainPriority(db_d.priority),
            source_type=db_d.source_type,
            source_id=db_d.source_id,
            source_summary=db_d.source_summary,
            confidence=db_d.confidence,
            reasoning=db_d.reasoning,
            supporting_evidence=json.loads(db_d.supporting_evidence or "[]"),
            expected_outcome=db_d.expected_outcome,
            alternative_options=[
                AlternativeOption(**a) for a in json.loads(db_d.alternative_options or "[]")
            ],
            priority_scores=PriorityScores(
                incident_priority=db_d.incident_priority,
                campaign_priority=db_d.campaign_priority,
                business_priority=db_d.business_priority,
                threat_priority=db_d.threat_priority,
                response_priority=db_d.response_priority,
                global_priority=db_d.global_priority,
            ),
            action_taken=db_d.action_taken,
            executed_by=db_d.executed_by,
            executed_at=db_d.executed_at.isoformat() if db_d.executed_at else None,
            result=json.loads(db_d.result or "{}"),
            outcome=BrainDecisionOutcome(db_d.outcome),
            requires_approval=db_d.requires_approval,
            approved_by=db_d.approved_by,
            governance_id=db_d.governance_id,
            created_at=db_d.created_at.isoformat() if db_d.created_at else "",
            updated_at=db_d.updated_at.isoformat() if db_d.updated_at else "",
        )

    def _persist_task(self, task: BrainTask) -> None:
        """Persist a task to the database."""
        try:
            db_task = models_soc.SOCTask(
                id=task.task_id,
                task_type=task.task_type.value,
                status=task.status.value,
                priority=task.priority.value,
                title=task.title,
                description=task.description,
                scheduled_at=datetime.fromisoformat(task.scheduled_at) if task.scheduled_at else datetime.now(timezone.utc),
                depends_on=json.dumps(task.depends_on),
                decision_id=task.decision_id,
                owner=task.owner,
                config=json.dumps(task.config),
                result=json.dumps(task.result),
                errors=json.dumps(task.errors),
                retry_count=task.retry_count,
                max_retries=task.max_retries,
            )
            self._db.add(db_task)
            self._db.commit()
        except Exception as e:
            self._db.rollback()
            logger.warning("Failed to persist task %s: %s", task.task_id[:8], e)

    def _update_task_db(self, task: BrainTask) -> None:
        """Update a task in the database."""
        try:
            db_task = self._db.query(models_soc.SOCTask).filter(
                models_soc.SOCTask.id == task.task_id,
            ).first()
            if db_task:
                db_task.status = task.status.value
                db_task.result = json.dumps(task.result)
                db_task.errors = json.dumps(task.errors)
                db_task.retry_count = task.retry_count
                if task.completed_at:
                    db_task.completed_at = datetime.fromisoformat(task.completed_at)
                self._db.commit()
        except Exception as e:
            self._db.rollback()
            logger.warning("Failed to update task %s: %s", task.task_id[:8], e)

    def _load_task_from_db(self, task_id: str) -> Optional[BrainTask]:
        """Load a single task from the database."""
        try:
            db_task = self._db.query(models_soc.SOCTask).filter(
                models_soc.SOCTask.id == task_id,
            ).first()
            if db_task:
                return self._db_to_task(db_task)
        except Exception as e:
            logger.warning("Failed to load task %s: %s", task_id[:8], e)
        return None

    def _db_to_task(self, db_t: models_soc.SOCTask) -> BrainTask:
        """Convert a DB task model to BrainTask."""
        return BrainTask(
            task_id=db_t.id,
            task_type=BrainTaskType(db_t.task_type),
            status=BrainTaskStatus(db_t.status),
            priority=BrainPriority(db_t.priority),
            title=db_t.title,
            description=db_t.description,
            scheduled_at=db_t.scheduled_at.isoformat() if db_t.scheduled_at else "",
            started_at=db_t.started_at.isoformat() if db_t.started_at else None,
            completed_at=db_t.completed_at.isoformat() if db_t.completed_at else None,
            depends_on=json.loads(db_t.depends_on or "[]"),
            decision_id=db_t.decision_id or "",
            owner=db_t.owner,
            config=json.loads(db_t.config or "{}"),
            result=json.loads(db_t.result or "{}"),
            errors=json.loads(db_t.errors or "[]"),
            retry_count=db_t.retry_count,
            max_retries=db_t.max_retries,
        )

    def _persist_memory(self, memory: BrainMemory) -> None:
        """Persist a memory entry to the database."""
        try:
            existing = self._db.query(models_soc.SOCBrainMemory).filter(
                models_soc.SOCBrainMemory.memory_key == memory.memory_key,
            ).first()
            if existing:
                existing.data = json.dumps(memory.data)
                existing.confidence = memory.confidence
                self._db.commit()
                return

            db_memory = models_soc.SOCBrainMemory(
                memory_key=memory.memory_key,
                memory_type=memory.memory_type,
                data=json.dumps(memory.data),
                tags=json.dumps(memory.tags),
                confidence=memory.confidence,
                ttl_hours=memory.ttl_hours,
            )
            self._db.add(db_memory)
            self._db.commit()
        except Exception as e:
            self._db.rollback()
            logger.warning("Failed to persist memory %s: %s", memory.memory_key, e)

    def _load_memory_from_db(self, memory_key: str) -> Optional[BrainMemory]:
        """Load a memory entry from the database."""
        try:
            db_memory = self._db.query(models_soc.SOCBrainMemory).filter(
                models_soc.SOCBrainMemory.memory_key == memory_key,
            ).first()
            if db_memory:
                return BrainMemory(
                    memory_id=db_memory.id,
                    memory_key=db_memory.memory_key,
                    memory_type=db_memory.memory_type,
                    data=json.loads(db_memory.data or "{}"),
                    tags=json.loads(db_memory.tags or "[]"),
                    confidence=db_memory.confidence,
                    ttl_hours=db_memory.ttl_hours,
                    created_at=db_memory.created_at.isoformat() if db_memory.created_at else "",
                    expires_at=db_memory.expires_at.isoformat() if db_memory.expires_at else None,
                )
        except Exception as e:
            logger.warning("Failed to load memory %s: %s", memory_key, e)
        return None

    def close(self) -> None:
        """Close the database session."""
        if self._db:
            self._db.close()
