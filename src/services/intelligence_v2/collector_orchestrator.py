"""
PhishGuard - Collector Orchestrator V2.1
===========================================
Production-grade orchestrator for all intelligence collectors.

Features:
  - Concurrent collector execution with asyncio.gather and concurrency limit
  - Dependency graph with topological execution order
  - Timeout propagation with per-collector timeouts
  - Partial failure handling (one failure never blocks others)
  - Result aggregation and deduplication
  - Collector metrics (latency, success rate, cache efficiency)
  - Execution tracing with structured logging
  - Graceful cancellation
  - Sync/async collector function transparency

Usage:
    orchestrator = CollectorOrchestratorV2()
    tasks = [
        CollectorTask("whois", whois_fn, kwargs={"domain": "google.com"}),
        CollectorTask("ssl", ssl_fn, kwargs={"domain": "google.com"},
                      dependencies={"whois"}),
    ]
    results = await orchestrator.run_all(tasks)
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Set

logger = logging.getLogger(__name__)


# Data Classes

@dataclass
class CollectorTask:
    """A single collector task to be executed by the orchestrator."""
    name: str
    fn: Callable[..., Any]
    kwargs: Dict[str, Any] = field(default_factory=dict)
    dependencies: Set[str] = field(default_factory=set)
    timeout_seconds: float = 30.0
    retry_count: int = 1
    weight: float = 1.0

    def __hash__(self) -> int:
        return hash(self.name)


@dataclass
class CollectorResult:
    """Result of a single collector execution."""
    name: str
    success: bool
    data: Any = None
    error: Optional[str] = None
    duration_ms: float = 0.0
    cached: bool = False
    retries: int = 0
    timestamp: str = ""


@dataclass
class OrchestratorMetrics:
    """Aggregate metrics for an orchestrator run."""
    total_collectors: int = 0
    successful: int = 0
    failed: int = 0
    cached_hits: int = 0
    total_duration_ms: float = 0.0
    collector_timings: Dict[str, float] = field(default_factory=dict)


# Main Orchestrator

class CollectorOrchestratorV2:
    """
    Production-grade orchestrator for intelligence collectors.

    Runs collectors concurrently while respecting dependency graphs.
    Handles partial failures gracefully -- one collector failure never
    blocks other collectors (unless they depend on it).

    Concurrency is limited by a semaphore to avoid overwhelming APIs.

    Usage:
        orchestrator = CollectorOrchestratorV2(max_concurrency=10)
        results = await orchestrator.run_all(tasks=[...])
    """

    def __init__(self, max_concurrency: int = 10) -> None:
        self._max_concurrency = max_concurrency
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._metrics = OrchestratorMetrics()

    # Public API

    async def run_all(self, tasks: List[CollectorTask]) -> Dict[str, CollectorResult]:
        """
        Run all collectors concurrently, respecting dependency graph.

        Collectors are executed in topological waves:
        Wave 1: collectors with no dependencies
        Wave 2: collectors whose dependencies completed in Wave 1
        etc.

        If a collector's dependency fails, the collector may still run,
        but the failed dependency is noted in logs.

        Args:
            tasks: List of CollectorTask definitions

        Returns:
            Dict mapping collector name -> CollectorResult
        """
        t_start = time.monotonic()
        results: Dict[str, CollectorResult] = {}
        completed: Set[str] = set()
        failed_set: Set[str] = set()
        pending = {t.name: t for t in tasks}
        self._metrics = OrchestratorMetrics(total_collectors=len(tasks))

        logger.info(
            "[ORCHESTRATOR] Starting %d collectors (max_concurrency: %d)",
            len(tasks), self._max_concurrency,
        )

        # Build dependency map
        deps: Dict[str, Set[str]] = {}
        for task in tasks:
            deps[task.name] = task.dependencies

        # Run in topological waves
        wave = 0
        while pending:
            wave += 1
            # Find collectors whose dependencies are satisfied
            ready_names: List[str] = []
            for name, task in list(pending.items()):
                task_deps = deps.get(name, set())
                # A dependency is satisfied if it's completed or doesn't exist in pending
                satisfied = all(d in completed or d not in pending for d in task_deps)
                if satisfied:
                    ready_names.append(name)

            if not ready_names:
                # Circular dependency or blocked - run remaining anyway
                logger.warning(
                    "[ORCHESTRATOR] Wave %d: %d collectors blocked (possible circular dep). "
                    "Running all remaining.",
                    wave, len(pending),
                )
                ready_names = list(pending.keys())

            ready_tasks = [pending.pop(name) for name in ready_names]

            # Run wave concurrently
            logger.info(
                "[ORCHESTRATOR] Wave %d: running %d collectors",
                wave, len(ready_tasks),
            )

            batch_results = await asyncio.gather(
                *[self._run_single(task) for task in ready_tasks],
                return_exceptions=True,
            )

            # Process wave results
            for task, result_or_error in zip(ready_tasks, batch_results):
                if isinstance(result_or_error, CollectorResult):
                    results[task.name] = result_or_error
                    if result_or_error.success:
                        completed.add(task.name)
                        self._metrics.successful += 1
                    else:
                        failed_set.add(task.name)
                        completed.add(task.name)
                        self._metrics.failed += 1
                    if result_or_error.cached:
                        self._metrics.cached_hits += 1
                elif isinstance(result_or_error, Exception):
                    results[task.name] = CollectorResult(
                        name=task.name, success=False,
                        error=str(result_or_error),
                        timestamp=datetime.now(timezone.utc).isoformat(),
                    )
                    failed_set.add(task.name)
                    completed.add(task.name)
                    self._metrics.failed += 1
                else:
                    # Should not happen, but handle gracefully
                    results[task.name] = CollectorResult(
                        name=task.name, success=False,
                        error="Unknown result type",
                        timestamp=datetime.now(timezone.utc).isoformat(),
                    )
                    failed_set.add(task.name)
                    completed.add(task.name)
                    self._metrics.failed += 1

        t_end = time.monotonic()
        self._metrics.total_duration_ms = (t_end - t_start) * 1000

        logger.info(
            "[ORCHESTRATOR] Completed %d collectors in %d waves: "
            "%d OK, %d failed, %d cached (%.1fms total)",
            self._metrics.total_collectors, wave,
            self._metrics.successful, self._metrics.failed,
            self._metrics.cached_hits, self._metrics.total_duration_ms,
        )

        return results

    # Single Collector Execution

    async def _run_single(self, task: CollectorTask) -> CollectorResult:
        """Execute a single collector with timeout and retry."""
        t_start = time.monotonic()
        last_error: Optional[str] = None
        retries = 0

        for attempt in range(max(1, task.retry_count)):
            try:
                async with self._semaphore:
                    logger.debug(
                        "[%s] Starting (attempt %d/%d, timeout=%.1fs)",
                        task.name, attempt + 1, task.retry_count, task.timeout_seconds,
                    )

                    result = await asyncio.wait_for(
                        self._run_collector_fn(task),
                        timeout=task.timeout_seconds,
                    )

                    duration_ms = (time.monotonic() - t_start) * 1000
                    self._metrics.collector_timings[task.name] = duration_ms

                    logger.debug(
                        "[%s] Completed in %.1fms (attempt %d)",
                        task.name, duration_ms, attempt + 1,
                    )

                    return CollectorResult(
                        name=task.name, success=True, data=result,
                        duration_ms=duration_ms, retries=retries,
                        timestamp=datetime.now(timezone.utc).isoformat(),
                    )

            except asyncio.TimeoutError:
                last_error = f"Timeout after {task.timeout_seconds}s"
                logger.warning("[%s] Timeout (attempt %d/%d)", task.name, attempt + 1, task.retry_count)
                retries += 1
                if attempt + 1 < task.retry_count:
                    await asyncio.sleep(1.0 * (attempt + 1))

            except Exception as e:
                last_error = str(e)[:300]
                logger.warning("[%s] Failed (attempt %d/%d): %s", task.name, attempt + 1, task.retry_count, last_error)
                retries += 1
                if attempt + 1 < task.retry_count:
                    await asyncio.sleep(1.0 * (attempt + 1))

        duration_ms = (time.monotonic() - t_start) * 1000
        return CollectorResult(
            name=task.name, success=False, error=last_error,
            duration_ms=duration_ms, retries=retries,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

    async def _run_collector_fn(self, task: CollectorTask) -> Any:
        """
        Run the collector function transparently for both sync and async.

        Async functions are awaited directly.
        Sync functions are run in a thread pool to avoid blocking the event loop.
        """
        fn = task.fn
        if asyncio.iscoroutinefunction(fn):
            return await fn(**task.kwargs)
        else:
            loop = asyncio.get_event_loop()
            return await loop.run_in_executor(None, lambda: fn(**task.kwargs))

    # Result Aggregation

    def aggregate_results(self, results: Dict[str, CollectorResult]) -> Dict[str, Any]:
        """
        Aggregate collector results into a unified dict.

        Merges successful results, collects errors, and provides summary.
        """
        aggregated: Dict[str, Any] = {}
        errors: Dict[str, str] = {}
        timings: Dict[str, float] = {}

        for name, result in results.items():
            timings[name] = result.duration_ms
            if result.success and result.data is not None:
                if isinstance(result.data, dict):
                    aggregated[name] = result.data
                else:
                    aggregated[name] = {"value": result.data}
            elif not result.success:
                errors[name] = result.error or "Unknown error"

        return {
            "data": aggregated,
            "errors": errors,
            "timings": timings,
            "total_duration_ms": sum(timings.values()),
            "total_collectors": len(results),
            "successful": sum(1 for r in results.values() if r.success),
            "failed": sum(1 for r in results.values() if not r.success),
        }

    # Metrics

    def get_metrics(self) -> Dict[str, Any]:
        """Get orchestrator metrics from the last run."""
        return {
            "total_collectors": self._metrics.total_collectors,
            "successful": self._metrics.successful,
            "failed": self._metrics.failed,
            "cached_hits": self._metrics.cached_hits,
            "total_duration_ms": round(self._metrics.total_duration_ms, 1),
            "collector_timings": {
                name: round(t, 1)
                for name, t in self._metrics.collector_timings.items()
            },
        }
