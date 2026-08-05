"""
PhishGuard AI – Multi-Agent Coordinator
==========================================
Phase 17: Coordinate parallel execution, sequential execution,
agent synchronization, timeout handling, cancellation, retries.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from src.services.enterprise_soc.multi_agent.task_marketplace import TaskMarketplace, MarketplaceTask
from src.services.enterprise_soc.multi_agent.agent_registry import AgentRegistry

logger = logging.getLogger(__name__)


class AgentCoordinator:
    """
    Agent Coordinator — manages the execution lifecycle of agent tasks.

    Supports:
      - Parallel execution (multiple agents simultaneously)
      - Sequential execution (ordered by dependencies)
      - Agent synchronization (wait for all/any to complete)
      - Timeout handling
      - Cancellation
      - Retries
    """

    def __init__(
        self,
        task_marketplace: Optional[TaskMarketplace] = None,
        agent_registry: Optional[AgentRegistry] = None,
    ) -> None:
        self.marketplace = task_marketplace or TaskMarketplace()
        self.agent_registry = agent_registry or AgentRegistry()
        self._running_tasks: Dict[str, Dict[str, Any]] = {}
        self._execution_history: List[Dict[str, Any]] = []
        logger.info("AgentCoordinator initialized")

    def execute_parallel(
        self,
        tasks: List[MarketplaceTask],
        task_runner: Callable,
        timeout_ms: float = 30000.0,
    ) -> Dict[str, Any]:
        """
        Execute multiple tasks in parallel.

        Args:
            tasks: List of tasks to execute
            task_runner: Function that executes a single task
            timeout_ms: Maximum total execution time

        Returns:
            Dict with results keyed by task_id
        """
        results: Dict[str, Any] = {}
        start_time = time.time()

        for task in tasks:
            task_id = self.marketplace.submit_task(task)
            self._running_tasks[task_id] = {
                "task": task, "started_at": datetime.now(timezone.utc).isoformat(),
            }

        # Execute tasks (simulated parallel - in production would use asyncio/threads)
        for task in tasks:
            if time.time() - start_time > timeout_ms / 1000:
                results[task.task_id] = {"error": "timeout", "status": "timeout"}
                continue

            try:
                self.marketplace.lease_task(task.capability, "coordinator")
                task_result = task_runner(task)
                self.marketplace.complete_task(task.task_id, task_result)
                results[task.task_id] = {"status": "completed", **task_result}
            except Exception as e:
                self.marketplace.fail_task(task.task_id, str(e))
                results[task.task_id] = {"status": "failed", "error": str(e)}
            finally:
                self._running_tasks.pop(task.task_id, None)

        elapsed_ms = (time.time() - start_time) * 1000
        self._execution_history.append({
            "mode": "parallel",
            "task_count": len(tasks),
            "duration_ms": elapsed_ms,
            "completed": sum(1 for r in results.values() if r.get("status") == "completed"),
            "failed": sum(1 for r in results.values() if r.get("status") == "failed"),
        })

        return results

    def execute_sequential(
        self,
        tasks: List[MarketplaceTask],
        task_runner: Callable,
        timeout_ms: float = 60000.0,
    ) -> Dict[str, Any]:
        """
        Execute tasks sequentially, respecting dependencies.

        Args:
            tasks: Ordered list of tasks (dependencies first)
            task_runner: Function that executes a single task
            timeout_ms: Maximum total execution time

        Returns:
            Dict with results keyed by task_id
        """
        results: Dict[str, Any] = {}
        start_time = time.time()

        for task in tasks:
            if time.time() - start_time > timeout_ms / 1000:
                results[task.task_id] = {"error": "total_timeout", "status": "timeout"}
                continue

            # Check dependencies
            deps_met = all(
                results.get(dep, {}).get("status") == "completed"
                for dep in task.depends_on
            )
            if not deps_met:
                results[task.task_id] = {"status": "blocked", "reason": "dependencies_not_met"}
                continue

            task_id = self.marketplace.submit_task(task)
            self._running_tasks[task_id] = {
                "task": task, "started_at": datetime.now(timezone.utc).isoformat(),
            }

            try:
                self.marketplace.lease_task(task.capability, "coordinator")
                task_result = task_runner(task)
                self.marketplace.complete_task(task.task_id, task_result)
                results[task.task_id] = {"status": "completed", **task_result}
            except Exception as e:
                self.marketplace.fail_task(task.task_id, str(e))
                results[task.task_id] = {"status": "failed", "error": str(e)}
            finally:
                self._running_tasks.pop(task_id, None)

        elapsed_ms = (time.time() - start_time) * 1000
        self._execution_history.append({
            "mode": "sequential",
            "task_count": len(tasks),
            "duration_ms": elapsed_ms,
            "completed": sum(1 for r in results.values() if r.get("status") == "completed"),
            "failed": sum(1 for r in results.values() if r.get("status") == "failed"),
        })

        return results

    def cancel_task(self, task_id: str) -> bool:
        """Cancel a running or pending task."""
        if task_id in self._running_tasks:
            task = self._running_tasks.pop(task_id)["task"]
            self.marketplace.fail_task(task_id, "cancelled")
            logger.info("Task cancelled: %s", task_id[:8])
            return True
        return False

    def cancel_all(self) -> int:
        """Cancel all running tasks."""
        count = len(self._running_tasks)
        for task_id in list(self._running_tasks.keys()):
            self.cancel_task(task_id)
        return count

    def wait_for_all(self, task_ids: List[str], timeout_ms: float = 30000.0) -> Dict[str, str]:
        """Wait for all specified tasks to complete."""
        start = time.time()
        statuses: Dict[str, str] = {}

        remaining = set(task_ids)
        while remaining and time.time() - start < timeout_ms / 1000:
            for tid in list(remaining):
                task = self.marketplace.get_task(tid)
                if task:
                    if task.status == "completed":
                        statuses[tid] = "completed"
                        remaining.discard(tid)
                    elif task.status in ("failed", "dead_letter"):
                        statuses[tid] = "failed"
                        remaining.discard(tid)
            if remaining:
                time.sleep(0.1)

        for tid in remaining:
            statuses[tid] = "timeout"

        return statuses

    def get_stats(self) -> Dict[str, Any]:
        return {
            "running_tasks": len(self._running_tasks),
            "execution_history": self._execution_history[-50:],
            "marketplace": self.marketplace.get_stats(),
        }
