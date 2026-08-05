"""
PhishGuard AI – Hunt Scheduler
================================
Phase 15: Schedule and manage recurring autonomous threat hunts.

Manages periodic execution of hunt plans and recommendations
with configurable intervals, concurrency limits, and status tracking.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Callable

logger = logging.getLogger(__name__)


@dataclass
class ScheduledHunt:
    """A scheduled hunt with interval and status tracking."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = ""
    plan_id: str = ""
    interval_minutes: int = 240
    max_concurrent: int = 3
    enabled: bool = True
    last_run: Optional[str] = None
    next_run: Optional[str] = None
    run_count: int = 0
    last_result: Optional[str] = None  # success, failed
    consecutive_failures: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "plan_id": self.plan_id,
            "interval_minutes": self.interval_minutes,
            "max_concurrent": self.max_concurrent,
            "enabled": self.enabled,
            "last_run": self.last_run,
            "next_run": self.next_run,
            "run_count": self.run_count,
            "last_result": self.last_result,
            "consecutive_failures": self.consecutive_failures,
        }


class HuntScheduler:
    """
    Schedules and manages periodic autonomous threat hunts.

    Supports:
    - Fixed-interval scheduling
    - One-shot hunts
    - Concurrency limiting
    - Failure tracking and auto-disable
    """

    def __init__(self, hunt_executor: Any = None) -> None:
        self.hunt_executor = hunt_executor
        self._scheduled_hunts: Dict[str, ScheduledHunt] = {}
        self._run_history: List[Dict[str, Any]] = []

    def schedule_plan(
        self,
        plan: Any,
        interval_minutes: int = 240,
    ) -> ScheduledHunt:
        """Schedule a hunt plan for recurring execution."""
        plan_id = getattr(plan, 'id', '') if hasattr(plan, 'id') else str(plan)
        plan_name = getattr(plan, 'name', '') if hasattr(plan, 'name') else 'unknown'

        now = datetime.now(timezone.utc)
        scheduled = ScheduledHunt(
            name=f"Scheduled: {plan_name}",
            plan_id=plan_id,
            interval_minutes=interval_minutes,
            next_run=(now + timedelta(minutes=interval_minutes)).isoformat(),
        )
        self._scheduled_hunts[scheduled.id] = scheduled
        return scheduled

    def unschedule(self, hunt_id: str) -> bool:
        """Remove a scheduled hunt."""
        return self._scheduled_hunts.pop(hunt_id, None) is not None

    def get_due_hunts(self) -> List[ScheduledHunt]:
        """Get all hunts that are due for execution."""
        now = datetime.now(timezone.utc)
        due: List[ScheduledHunt] = []
        for hunt in self._scheduled_hunts.values():
            if not hunt.enabled:
                continue
            if not hunt.next_run:
                due.append(hunt)
            elif datetime.fromisoformat(hunt.next_run) <= now:
                due.append(hunt)
        return due

    def mark_completed(
        self, hunt_id: str, success: bool, message: str = "",
    ) -> None:
        """Mark a scheduled hunt as completed."""
        hunt = self._scheduled_hunts.get(hunt_id)
        if not hunt:
            return

        now = datetime.now(timezone.utc)
        hunt.last_run = now.isoformat()
        hunt.next_run = (now + timedelta(minutes=hunt.interval_minutes)).isoformat()
        hunt.run_count += 1
        hunt.last_result = "success" if success else "failed"

        if not success:
            hunt.consecutive_failures += 1
            if hunt.consecutive_failures >= 5:
                hunt.enabled = False
                logger.warning("Auto-disabled hunt %s after 5 consecutive failures", hunt.name)
        else:
            hunt.consecutive_failures = 0

        self._run_history.append({
            "hunt_id": hunt_id,
            "name": hunt.name,
            "timestamp": now.isoformat(),
            "success": success,
            "message": message,
        })

    def get_scheduled_hunts(self) -> List[ScheduledHunt]:
        return list(self._scheduled_hunts.values())

    def get_run_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        return sorted(
            self._run_history,
            key=lambda r: r["timestamp"],
            reverse=True,
        )[:limit]

    def get_stats(self) -> Dict[str, Any]:
        total = len(self._scheduled_hunts)
        enabled = sum(1 for h in self._scheduled_hunts.values() if h.enabled)
        successful = sum(1 for r in self._run_history if r.get("success"))
        failed = sum(1 for r in self._run_history if not r.get("success"))

        return {
            "total_scheduled": total,
            "enabled": enabled,
            "disabled": total - enabled,
            "total_runs": len(self._run_history),
            "successful_runs": successful,
            "failed_runs": failed,
            "success_rate": round(successful / max(len(self._run_history), 1) * 100, 1),
        }
