"""
PhishGuard AI – Multi-Agent Task Marketplace
===============================================
Phase 17: Task Queue, Priority Queue, Dependency Graph, Task Leasing,
Retry Policy, Dead Letter Queue, Task Metrics.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)


class TaskPriority(int, Enum):
    CRITICAL = 100
    HIGH = 75
    MEDIUM = 50
    LOW = 25
    INFO = 10


@dataclass
class MarketplaceTask:
    """A task in the marketplace."""
    task_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    title: str = ""
    description: str = ""
    capability: str = ""
    priority: TaskPriority = TaskPriority.MEDIUM
    status: str = "pending"  # pending, leased, running, completed, failed, dead_letter
    depends_on: List[str] = field(default_factory=list)
    plan_id: str = ""
    step_id: str = ""
    assigned_agent_id: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    leased_at: Optional[str] = None
    lease_expires_at: Optional[str] = None
    completed_at: Optional[str] = None
    retry_count: int = 0
    max_retries: int = 3
    timeout_ms: float = 30000.0
    cost: float = 0.0
    result: Dict[str, Any] = field(default_factory=dict)
    error: str = ""


class TaskMarketplace:
    """
    Task Marketplace — manages the lifecycle of all agent tasks.

    Supports priority queuing, dependency resolution, task leasing with
    expiry, retry policies, and a dead letter queue for permanently failed tasks.
    """

    def __init__(self) -> None:
        self._tasks: Dict[str, MarketplaceTask] = {}
        self._pending_queue: List[MarketplaceTask] = []
        self._dead_letter_queue: List[MarketplaceTask] = []
        self._dependents: Dict[str, Set[str]] = {}  # task_id -> {dependent_task_ids}
        self._max_dlq_size: int = 100
        logger.info("TaskMarketplace initialized")

    def submit_task(self, task: MarketplaceTask) -> str:
        """Submit a task to the marketplace."""
        self._tasks[task.task_id] = task

        if task.depends_on:
            for dep in task.depends_on:
                if dep not in self._dependents:
                    self._dependents[dep] = set()
                self._dependents[dep].add(task.task_id)

        if not task.depends_on:
            self._pending_queue.append(task)

        self._pending_queue.sort(key=lambda t: t.priority, reverse=True)

        logger.debug("Task submitted: %s cap=%s priority=%s", task.task_id[:8], task.capability, task.priority.name)
        return task.task_id

    def lease_task(self, capability: str, agent_id: str, lease_seconds: int = 60) -> Optional[MarketplaceTask]:
        """Lease the highest-priority task for a given capability."""
        for i, task in enumerate(self._pending_queue):
            if task.capability != capability:
                continue
            if task.status != "pending":
                continue

            task.status = "leased"
            task.assigned_agent_id = agent_id
            task.leased_at = datetime.now(timezone.utc).isoformat()
            task.lease_expires_at = (datetime.now(timezone.utc) + timedelta(seconds=lease_seconds)).isoformat()
            self._pending_queue.pop(i)
            return task

        return None

    def complete_task(self, task_id: str, result: Dict[str, Any]) -> bool:
        """Mark a task as completed and unblock dependents."""
        task = self._tasks.get(task_id)
        if not task:
            return False

        task.status = "completed"
        task.result = result
        task.completed_at = datetime.now(timezone.utc).isoformat()

        # Check dependents
        dependent_ids = self._dependents.pop(task_id, set())
        for dep_id in dependent_ids:
            dep_task = self._tasks.get(dep_id)
            if dep_task and dep_task.status == "pending":
                # Check if all dependencies are met
                if all(
                    self._tasks.get(d) and self._tasks[d].status == "completed"
                    for d in dep_task.depends_on
                ):
                    self._pending_queue.append(dep_task)
                    self._pending_queue.sort(key=lambda t: t.priority, reverse=True)

        return True

    def fail_task(self, task_id: str, error: str) -> bool:
        """Fail a task and possibly move to dead letter queue."""
        task = self._tasks.get(task_id)
        if not task:
            return False

        task.retry_count += 1
        task.error = error

        if task.retry_count >= task.max_retries:
            task.status = "dead_letter"
            self._dead_letter_queue.append(task)
            if len(self._dead_letter_queue) > self._max_dlq_size:
                self._dead_letter_queue.pop(0)
            logger.warning("Task %s moved to DLQ after %d retries: %s",
                           task_id[:8], task.max_retries, error)
        else:
            task.status = "pending"
            self._pending_queue.append(task)
            self._pending_queue.sort(key=lambda t: t.priority, reverse=True)

        return True

    def release_expired_leases(self) -> int:
        """Release any leases that have expired."""
        now = datetime.now(timezone.utc)
        released = 0
        for task in list(self._tasks.values()):
            if task.status == "leased" and task.lease_expires_at:
                expires = datetime.fromisoformat(task.lease_expires_at)
                if expires < now:
                    task.status = "pending"
                    task.assigned_agent_id = ""
                    task.lease_expires_at = None
                    self._pending_queue.append(task)
                    released += 1
        if released:
            self._pending_queue.sort(key=lambda t: t.priority, reverse=True)
        return released

    def get_pending_count(self) -> int:
        return len(self._pending_queue)

    def get_dlq_count(self) -> int:
        return len(self._dead_letter_queue)

    def get_task(self, task_id: str) -> Optional[MarketplaceTask]:
        return self._tasks.get(task_id)

    def get_tasks_by_status(self, status: str) -> List[MarketplaceTask]:
        return [t for t in self._tasks.values() if t.status == status]

    def get_stats(self) -> Dict[str, Any]:
        tasks = self._tasks.values()
        return {
            "total_tasks": len(tasks),
            "pending": len(self._pending_queue),
            "leased": sum(1 for t in tasks if t.status == "leased"),
            "running": sum(1 for t in tasks if t.status == "running"),
            "completed": sum(1 for t in tasks if t.status == "completed"),
            "failed": sum(1 for t in tasks if t.status == "failed"),
            "dead_letter": len(self._dead_letter_queue),
            "by_priority": {
                "critical": sum(1 for t in tasks if t.priority == TaskPriority.CRITICAL),
                "high": sum(1 for t in tasks if t.priority == TaskPriority.HIGH),
                "medium": sum(1 for t in tasks if t.priority == TaskPriority.MEDIUM),
                "low": sum(1 for t in tasks if t.priority == TaskPriority.LOW),
            },
        }
