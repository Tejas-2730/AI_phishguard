"""
PhishGuard AI – SOC Brain Resource Optimizer
===============================================
Phase 16: Optimize resource usage across all subsystems.

Optimizes:
  - Connector quotas
  - API limits
  - LLM usage
  - CPU
  - Memory
  - Database queries
  - Cache usage
  - Parallel execution
  - Retry budgets
"""

from __future__ import annotations

import logging
import time
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Tuple

from src.services.enterprise_soc.brain.brain_models import ResourceUsage

logger = logging.getLogger(__name__)


class ResourceOptimizer:
    """
    Resource Optimizer.

    Tracks and optimizes resource consumption across all SOC subsystems.
    Manages quotas, rate limits, and budgets for connectors, APIs, and LLMs.
    """

    def __init__(self) -> None:
        # Resource budgets
        self._budgets: Dict[str, float] = {
            "llm_calls_per_minute": 10.0,
            "api_calls_per_minute": 100.0,
            "db_queries_per_second": 50.0,
            "parallel_tasks": 5.0,
            "retry_budget": 10.0,
        }

        # Usage tracking
        self._usage: Dict[str, List[Tuple[float, float]]] = defaultdict(list)
        self._rate_limits: Dict[str, float] = {}

        # Cost tracking
        self._llm_cost_total: float = 0.0
        self._api_cost_total: float = 0.0
        self._connector_quotas: Dict[str, Dict[str, Any]] = {}

        logger.info("ResourceOptimizer initialized")

    # ════════════════════════════════════════════════════════════════════════
    #  Resource Estimation
    # ════════════════════════════════════════════════════════════════════════

    def estimate_resource_usage(
        self,
        task_type: str,
        config: Optional[Dict[str, Any]] = None,
    ) -> ResourceUsage:
        """
        Estimate resource usage for a given task type and configuration.

        Args:
            task_type: Type of task (investigation, hunt, playbook, etc.)
            config: Task configuration

        Returns:
            Estimated ResourceUsage
        """
        config = config or {}
        usage = ResourceUsage()

        base_estimates = {
            "investigation": ResourceUsage(
                estimated_cost=5.0,
                estimated_duration_ms=30000.0,
                llm_calls=3,
                api_calls=10,
                db_queries=50,
            ),
            "hunt": ResourceUsage(
                estimated_cost=3.0,
                estimated_duration_ms=15000.0,
                llm_calls=2,
                api_calls=5,
                db_queries=30,
            ),
            "playbook": ResourceUsage(
                estimated_cost=2.0,
                estimated_duration_ms=10000.0,
                llm_calls=1,
                api_calls=8,
                db_queries=20,
            ),
            "connector": ResourceUsage(
                estimated_cost=0.5,
                estimated_duration_ms=5000.0,
                api_calls=15,
                db_queries=10,
            ),
            "report": ResourceUsage(
                estimated_cost=1.0,
                estimated_duration_ms=8000.0,
                llm_calls=1,
                api_calls=3,
                db_queries=15,
            ),
            "prediction_refresh": ResourceUsage(
                estimated_cost=2.0,
                estimated_duration_ms=12000.0,
                llm_calls=2,
                api_calls=5,
                db_queries=25,
            ),
            "campaign_update": ResourceUsage(
                estimated_cost=2.0,
                estimated_duration_ms=10000.0,
                llm_calls=2,
                api_calls=5,
                db_queries=20,
            ),
            "graph_update": ResourceUsage(
                estimated_cost=3.0,
                estimated_duration_ms=20000.0,
                llm_calls=1,
                api_calls=3,
                db_queries=40,
            ),
            "analysis": ResourceUsage(
                estimated_cost=1.0,
                estimated_duration_ms=5000.0,
                llm_calls=1,
                api_calls=5,
                db_queries=15,
            ),
            "notification": ResourceUsage(
                estimated_cost=0.1,
                estimated_duration_ms=1000.0,
                api_calls=2,
                db_queries=5,
            ),
            "cleanup": ResourceUsage(
                estimated_cost=0.1,
                estimated_duration_ms=2000.0,
                api_calls=1,
                db_queries=10,
            ),
        }

        base = base_estimates.get(task_type, ResourceUsage(
            estimated_cost=1.0, estimated_duration_ms=5000.0,
        ))

        # Adjust based on complexity
        complexity = config.get("complexity", 1.0)
        usage.estimated_cost = base.estimated_cost * complexity
        usage.estimated_duration_ms = base.estimated_duration_ms * complexity
        usage.llm_calls = int(base.llm_calls * complexity)
        usage.api_calls = int(base.api_calls * complexity)
        usage.db_queries = int(base.db_queries * complexity)

        return usage

    # ════════════════════════════════════════════════════════════════════════
    #  Rate Limiting
    # ════════════════════════════════════════════════════════════════════════

    def check_rate_limit(self, resource: str) -> Tuple[bool, float]:
        """
        Check if a resource is within rate limits.

        Args:
            resource: Resource type to check

        Returns:
            Tuple of (allowed, wait_seconds)
        """
        budget = self._budgets.get(resource)
        if budget is None:
            return True, 0.0

        now = time.time()
        window = 60.0  # 1-minute window

        # Clean old entries
        self._usage[resource] = [
            (ts, val) for ts, val in self._usage[resource]
            if now - ts < window
        ]

        # Count usage in window
        current_usage = sum(val for _, val in self._usage[resource])

        if current_usage >= budget:
            # Calculate wait time
            oldest = self._usage[resource][0][0] if self._usage[resource] else now
            wait = max(0.0, oldest + window - now)
            return False, wait

        return True, 0.0

    def record_usage(self, resource: str, amount: float = 1.0) -> None:
        """Record resource usage for rate limiting."""
        self._usage[resource].append((time.time(), amount))

    def get_rate_limit_status(self) -> Dict[str, Dict[str, Any]]:
        """Get current rate limit status for all resources."""
        now = time.time()
        status = {}

        for resource, budget in self._budgets.items():
            # Calculate current usage
            current = sum(
                val for ts, val in self._usage[resource]
                if now - ts < 60
            )
            allowed, _ = self.check_rate_limit(resource)

            status[resource] = {
                "budget": budget,
                "current_usage": current,
                "utilization_pct": round((current / budget) * 100, 1) if budget > 0 else 0,
                "allowed": allowed,
            }

        return status

    # ════════════════════════════════════════════════════════════════════════
    #  Connector Quota Management
    # ════════════════════════════════════════════════════════════════════════

    def set_connector_quota(
        self,
        connector_name: str,
        max_calls_per_hour: int = 60,
        max_calls_per_day: int = 1000,
    ) -> None:
        """Set quota for a connector."""
        self._connector_quotas[connector_name] = {
            "max_calls_per_hour": max_calls_per_hour,
            "max_calls_per_day": max_calls_per_day,
            "calls_this_hour": 0,
            "calls_this_day": 0,
            "last_reset_hour": time.time(),
            "last_reset_day": time.time(),
        }

    def check_connector_quota(self, connector_name: str) -> bool:
        """Check if a connector is within its quota."""
        quota = self._connector_quotas.get(connector_name)
        if not quota:
            return True

        now = time.time()

        # Reset hourly counter
        if now - quota["last_reset_hour"] > 3600:
            quota["calls_this_hour"] = 0
            quota["last_reset_hour"] = now

        # Reset daily counter
        if now - quota["last_reset_day"] > 86400:
            quota["calls_this_day"] = 0
            quota["last_reset_day"] = now

        # Check limits
        if quota["calls_this_hour"] >= quota["max_calls_per_hour"]:
            return False
        if quota["calls_this_day"] >= quota["max_calls_per_day"]:
            return False

        quota["calls_this_hour"] += 1
        quota["calls_this_day"] += 1
        return True

    def get_connector_quota_status(self) -> Dict[str, Dict[str, Any]]:
        """Get connector quota status."""
        status = {}
        for name, quota in self._connector_quotas.items():
            status[name] = {
                "hourly_limit": quota["max_calls_per_hour"],
                "hourly_used": quota["calls_this_hour"],
                "daily_limit": quota["max_calls_per_day"],
                "daily_used": quota["calls_this_day"],
            }
        return status

    # ════════════════════════════════════════════════════════════════════════
    #  LLM Cost Tracking
    # ════════════════════════════════════════════════════════════════════════

    def track_llm_call(self, cost: float = 0.01) -> None:
        """Track an LLM API call and its cost."""
        self._llm_cost_total += cost
        self.record_usage("llm_calls_per_minute")

    def track_api_call(self, cost: float = 0.001) -> None:
        """Track an external API call and its cost."""
        self._api_cost_total += cost
        self.record_usage("api_calls_per_minute")

    def get_cost_summary(self) -> Dict[str, Any]:
        """Get cost tracking summary."""
        return {
            "llm_cost_total": round(self._llm_cost_total, 4),
            "api_cost_total": round(self._api_cost_total, 4),
            "total_cost": round(self._llm_cost_total + self._api_cost_total, 4),
        }

    # ════════════════════════════════════════════════════════════════════════
    #  Parallel Execution Optimization
    # ════════════════════════════════════════════════════════════════════════

    def get_parallel_budget(self) -> int:
        """Get the available parallel task budget."""
        current_parallel = len(self._usage.get("parallel_tasks", []))
        budget = int(self._budgets.get("parallel_tasks", 5))
        return max(0, budget - current_parallel)

    def acquire_parallel_slot(self) -> bool:
        """Try to acquire a parallel execution slot."""
        if self.get_parallel_budget() <= 0:
            return False
        self.record_usage("parallel_tasks")
        return True

    def release_parallel_slot(self) -> None:
        """Release a parallel execution slot."""
        # Remove one entry from usage
        if self._usage["parallel_tasks"]:
            self._usage["parallel_tasks"].pop()

    def get_summary(self) -> Dict[str, Any]:
        """Get full resource optimizer summary."""
        return {
            "rate_limits": self.get_rate_limit_status(),
            "connector_quotas": self.get_connector_quota_status(),
            "costs": self.get_cost_summary(),
            "parallel_budget": self.get_parallel_budget(),
            "retry_budget": self._budgets.get("retry_budget", 10),
        }
