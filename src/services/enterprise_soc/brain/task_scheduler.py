"""
PhishGuard AI – SOC Brain Task Scheduler
===========================================
Phase 16: Coordinate and schedule all SOC Brain tasks.

Coordinates:
  - Investigations
  - Threat Hunts
  - SOAR Playbooks
  - Connector jobs
  - Reporting
  - Prediction refresh
  - Campaign updates
  - Knowledge Graph updates

Avoids duplicate work and manages task dependencies.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Set

from src.services.enterprise_soc.brain.brain_models import (
    BrainTask,
    BrainTaskType,
    BrainTaskStatus,
    BrainPriority,
    ResourceUsage,
    BrainDecision,
)

logger = logging.getLogger(__name__)


class TaskScheduler:
    """
    SOC Brain Task Scheduler.

    Manages task lifecycle: create, schedule, execute, complete.
    Prevents duplicate work and respects task dependencies.
    """

    def __init__(self) -> None:
        self._tasks: Dict[str, BrainTask] = {}
        self._running_tasks: Set[str] = set()
        self._completed_tasks: Set[str] = set()
        self._dedup_cache: Dict[str, str] = {}  # dedup_key -> task_id
        logger.info("TaskScheduler initialized")

    # ════════════════════════════════════════════════════════════════════════
    #  Task Creation
    # ════════════════════════════════════════════════════════════════════════

    def schedule_task(
        self,
        task_type: BrainTaskType,
        title: str,
        description: str = "",
        priority: BrainPriority = BrainPriority.MEDIUM,
        config: Optional[Dict[str, Any]] = None,
        depends_on: Optional[List[str]] = None,
        decision_id: str = "",
        owner: str = "system",
        deadline_at: Optional[str] = None,
        dedup_key: str = "",
    ) -> Optional[BrainTask]:
        """
        Schedule a new task.

        Args:
            task_type: Type of task to schedule
            title: Human-readable title
            description: Detailed description
            priority: Task priority
            config: Configuration for the task execution
            depends_on: List of task IDs this task depends on
            decision_id: Associated brain decision ID
            owner: Who/what will execute the task
            deadline_at: ISO format deadline
            dedup_key: If provided, prevents duplicate tasks with the same key

        Returns:
            BrainTask if scheduled, None if duplicate
        """
        # Deduplication check
        if dedup_key:
            existing_id = self._dedup_cache.get(dedup_key)
            if existing_id and existing_id in self._tasks:
                existing = self._tasks[existing_id]
                if existing.status in (BrainTaskStatus.PENDING, BrainTaskStatus.RUNNING):
                    logger.debug(
                        "Duplicate task prevented: %s (existing: %s)",
                        dedup_key, existing_id[:8],
                    )
                    return None

        task = BrainTask(
            task_type=task_type,
            status=BrainTaskStatus.PENDING,
            priority=priority,
            title=title,
            description=description,
            config=config or {},
            depends_on=depends_on or [],
            decision_id=decision_id,
            owner=owner,
            deadline_at=deadline_at,
        )

        self._tasks[task.task_id] = task

        if dedup_key:
            self._dedup_cache[dedup_key] = task.task_id

        logger.info(
            "Task scheduled: type=%s title=%s priority=%s",
            task_type.value, title, priority.value,
        )

        return task

    def schedule_from_decision(self, decision: BrainDecision) -> List[BrainTask]:
        """
        Schedule tasks based on a brain decision.

        Automatically determines which tasks need to be scheduled
        based on the decision type.
        """
        tasks = []
        dedup_prefix = f"{decision.source_type}:{decision.source_id}"

        if decision.decision_type.value == "investigate":
            task = self.schedule_task(
                task_type=BrainTaskType.INVESTIGATION,
                title=f"Investigate: {decision.source_summary[:100]}",
                description=f"Full investigation triggered by brain decision {decision.decision_id[:8]}",
                priority=decision.priority,
                config={"source_id": decision.source_id, "source_type": decision.source_type},
                decision_id=decision.decision_id,
                dedup_key=f"{dedup_prefix}:investigate",
            )
            if task:
                tasks.append(task)

        elif decision.decision_type.value == "hunt":
            task = self.schedule_task(
                task_type=BrainTaskType.HUNT,
                title=f"Threat Hunt: {decision.source_summary[:100]}",
                priority=decision.priority,
                config={"source_id": decision.source_id},
                decision_id=decision.decision_id,
                dedup_key=f"{dedup_prefix}:hunt",
            )
            if task:
                tasks.append(task)

        elif decision.decision_type.value == "correlate":
            task = self.schedule_task(
                task_type=BrainTaskType.ANALYSIS,
                title=f"Correlation: {decision.source_summary[:100]}",
                priority=decision.priority,
                config={"source_id": decision.source_id},
                decision_id=decision.decision_id,
                dedup_key=f"{dedup_prefix}:correlate",
            )
            if task:
                tasks.append(task)

        elif decision.decision_type.value in ("notify", "escalate"):
            task = self.schedule_task(
                task_type=BrainTaskType.NOTIFICATION,
                title=f"Notify: {decision.source_summary[:100]}",
                priority=decision.priority,
                decision_id=decision.decision_id,
                dedup_key=f"{dedup_prefix}:notify",
            )
            if task:
                tasks.append(task)

        # Always schedule a cleanup task for completed decisions
        if decision.decision_type.value in ("close", "ignore"):
            self.schedule_task(
                task_type=BrainTaskType.CLEANUP,
                title=f"Cleanup: {decision.source_summary[:100]}",
                priority=BrainPriority.LOW,
                decision_id=decision.decision_id,
                dedup_key=f"{dedup_prefix}:cleanup",
            )

        return tasks

    # ════════════════════════════════════════════════════════════════════════
    #  Task Execution
    # ════════════════════════════════════════════════════════════════════════

    def get_ready_tasks(self) -> List[BrainTask]:
        """
        Get all tasks that are ready to execute.

        A task is ready when:
          - Its status is PENDING
          - All dependencies are completed
          - It's not past its deadline (if set)
          - It hasn't exceeded max retries
        """
        ready = []
        now = datetime.now(timezone.utc)

        for task in self._tasks.values():
            if task.status != BrainTaskStatus.PENDING:
                continue

            # Check deadline
            if task.deadline_at:
                deadline = datetime.fromisoformat(task.deadline_at)
                if deadline < now:
                    task.status = BrainTaskStatus.CANCELLED
                    continue

            # Check dependencies
            deps_met = all(
                dep in self._completed_tasks or
                (dep in self._tasks and self._tasks[dep].status == BrainTaskStatus.COMPLETED)
                for dep in task.depends_on
            )
            if not deps_met:
                continue

            # Check retries
            if task.retry_count >= task.max_retries:
                continue

            ready.append(task)

        # Sort by priority then scheduled time
        priority_order = {
            BrainPriority.CRITICAL: 4, BrainPriority.HIGH: 3,
            BrainPriority.MEDIUM: 2, BrainPriority.LOW: 1, BrainPriority.INFO: 0,
        }
        ready.sort(key=lambda t: (
            -priority_order.get(t.priority, 0),
            t.scheduled_at,
        ))

        return ready

    def start_task(self, task_id: str) -> Optional[BrainTask]:
        """Mark a task as running."""
        task = self._tasks.get(task_id)
        if not task:
            return None

        task.status = BrainTaskStatus.RUNNING
        task.started_at = datetime.now(timezone.utc).isoformat()
        self._running_tasks.add(task_id)
        logger.info("Task started: %s (%s)", task.title[:50], task_id[:8])
        return task

    def complete_task(
        self,
        task_id: str,
        result: Optional[Dict[str, Any]] = None,
        status: BrainTaskStatus = BrainTaskStatus.COMPLETED,
        resource_usage: Optional[ResourceUsage] = None,
    ) -> Optional[BrainTask]:
        """Mark a task as completed."""
        task = self._tasks.get(task_id)
        if not task:
            return None

        task.status = status
        task.completed_at = datetime.now(timezone.utc).isoformat()
        if result:
            task.result = result
        if resource_usage:
            task.resource_usage = resource_usage

        self._running_tasks.discard(task_id)
        if status == BrainTaskStatus.COMPLETED:
            self._completed_tasks.add(task_id)

        logger.info(
            "Task completed: %s (%s) status=%s",
            task.title[:50], task_id[:8], status.value,
        )
        return task

    def fail_task(self, task_id: str, error: str) -> Optional[BrainTask]:
        """Mark a task as failed and increment retry count."""
        task = self._tasks.get(task_id)
        if not task:
            return None

        task.retry_count += 1
        task.errors.append(error)
        self._running_tasks.discard(task_id)

        if task.retry_count >= task.max_retries:
            task.status = BrainTaskStatus.FAILED
            task.completed_at = datetime.now(timezone.utc).isoformat()
            logger.warning(
                "Task failed permanently: %s (%s) after %d retries",
                task.title[:50], task_id[:8], task.retry_count,
            )
        else:
            task.status = BrainTaskStatus.PENDING
            logger.info(
                "Task failed, will retry: %s (%s) attempt %d/%d",
                task.title[:50], task_id[:8], task.retry_count, task.max_retries,
            )

        return task

    # ════════════════════════════════════════════════════════════════════════
    #  Task Query
    # ════════════════════════════════════════════════════════════════════════

    def get_task(self, task_id: str) -> Optional[BrainTask]:
        return self._tasks.get(task_id)

    def get_tasks_by_type(self, task_type: BrainTaskType) -> List[BrainTask]:
        return [
            t for t in self._tasks.values()
            if t.task_type == task_type
        ]

    def get_tasks_by_decision(self, decision_id: str) -> List[BrainTask]:
        return [
            t for t in self._tasks.values()
            if t.decision_id == decision_id
        ]

    def get_all_tasks(
        self,
        status: Optional[BrainTaskStatus] = None,
        task_type: Optional[BrainTaskType] = None,
        limit: int = 100,
    ) -> List[BrainTask]:
        """Get all tasks with optional filtering."""
        tasks = list(self._tasks.values())

        if status:
            tasks = [t for t in tasks if t.status == status]
        if task_type:
            tasks = [t for t in tasks if t.task_type == task_type]

        tasks.sort(key=lambda t: t.created_at, reverse=True)
        return tasks[:limit]

    def get_task_stats(self) -> Dict[str, Any]:
        """Get task scheduling statistics."""
        stats = {
            "total": len(self._tasks),
            "pending": 0,
            "running": 0,
            "completed": 0,
            "failed": 0,
            "cancelled": 0,
            "by_type": {},
            "by_priority": {},
        }

        for task in self._tasks.values():
            # Count by status
            status_key = task.status.value
            if status_key in stats:
                stats[status_key] += 1
            else:
                stats[status_key] = 1

            # Count by type
            type_key = task.task_type.value
            stats["by_type"][type_key] = stats["by_type"].get(type_key, 0) + 1

            # Count by priority
            priority_key = task.priority.value
            stats["by_priority"][priority_key] = stats["by_priority"].get(priority_key, 0) + 1

        stats["running_count"] = len(self._running_tasks)
        return stats

    def cancel_task(self, task_id: str) -> bool:
        """Cancel a pending or running task."""
        task = self._tasks.get(task_id)
        if not task:
            return False
        if task.status in (BrainTaskStatus.PENDING, BrainTaskStatus.RUNNING):
            task.status = BrainTaskStatus.CANCELLED
            task.completed_at = datetime.now(timezone.utc).isoformat()
            self._running_tasks.discard(task_id)
            return True
        return False

    def cleanup_old_tasks(self, max_age_hours: int = 168) -> int:
        """Remove old completed tasks from the in-memory cache."""
        cutoff = datetime.now(timezone.utc) - timedelta(hours=max_age_hours)
        to_remove = []
        for tid, task in self._tasks.items():
            completed = datetime.fromisoformat(task.completed_at) if task.completed_at else None
            if completed and completed < cutoff:
                to_remove.append(tid)
        for tid in to_remove:
            del self._tasks[tid]
            self._completed_tasks.discard(tid)
        return len(to_remove)
