"""
PhishGuard AI – Multi-Agent Scheduler
========================================
Phase 17: Schedule agent execution, manage intervals, recurring tasks.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone, timedelta
from typing import Any, Callable, Dict, List, Optional

logger = logging.getLogger(__name__)


class AgentScheduler:
    """
    Agent Scheduler — manages scheduled/recurring agent executions.

    Supports one-time delayed tasks, recurring intervals, and cron-like schedules.
    """

    def __init__(self) -> None:
        self._schedules: Dict[str, Dict[str, Any]] = {}
        self._execution_log: List[Dict[str, Any]] = []
        logger.info("AgentScheduler initialized")

    def schedule_once(
        self, schedule_id: str, agent_id: str, task: Callable,
        delay_seconds: float = 0, args: Optional[tuple] = None,
    ) -> bool:
        """Schedule a one-time task execution."""
        run_at = datetime.now(timezone.utc) + timedelta(seconds=delay_seconds)
        self._schedules[schedule_id] = {
            "agent_id": agent_id,
            "task": task,
            "args": args or (),
            "run_at": run_at,
            "interval_seconds": 0,
            "recurring": False,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        return True

    def schedule_recurring(
        self, schedule_id: str, agent_id: str, task: Callable,
        interval_seconds: float, args: Optional[tuple] = None,
    ) -> bool:
        """Schedule a recurring task."""
        self._schedules[schedule_id] = {
            "agent_id": agent_id,
            "task": task,
            "args": args or (),
            "run_at": datetime.now(timezone.utc),
            "interval_seconds": interval_seconds,
            "recurring": True,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        return True

    def cancel_schedule(self, schedule_id: str) -> bool:
        return self._schedules.pop(schedule_id, None) is not None

    def get_due_tasks(self) -> List[Dict[str, Any]]:
        """Get all tasks that are due for execution."""
        now = datetime.now(timezone.utc)
        due = []
        for sid, schedule in list(self._schedules.items()):
            if schedule["run_at"] <= now:
                due.append({"schedule_id": sid, **schedule})
        return due

    def record_execution(self, schedule_id: str, success: bool, duration_ms: float) -> None:
        schedule = self._schedules.get(schedule_id)
        if not schedule:
            return
        self._execution_log.append({
            "schedule_id": schedule_id,
            "agent_id": schedule["agent_id"],
            "success": success,
            "duration_ms": duration_ms,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
        if schedule["recurring"]:
            schedule["run_at"] = datetime.now(timezone.utc) + timedelta(seconds=schedule["interval_seconds"])

    def get_stats(self) -> Dict[str, Any]:
        return {
            "active_schedules": len(self._schedules),
            "total_executions": len(self._execution_log),
            "recurring": sum(1 for s in self._schedules.values() if s["recurring"]),
        }
