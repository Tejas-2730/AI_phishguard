"""
PhishGuard AI – SOC Brain Health
====================================
Phase 16: Health monitoring and status reporting for the SOC Brain.

Monitors:
  - Component health
  - Processing pipeline health
  - Memory/cache health
  - Database connectivity
  - Subsystem responsiveness
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


class BrainHealth:
    """
    Brain Health Monitor — tracks the health of all brain components.

    Provides a single endpoint for overall system health status.
    """

    def __init__(self) -> None:
        self._start_time = datetime.now(timezone.utc)
        self._component_health: Dict[str, Dict[str, Any]] = {}
        self._health_checks: List[Dict[str, Any]] = []
        self._consecutive_failures: Dict[str, int] = {}
        logger.info("BrainHealth initialized")

    def register_component(self, name: str, initial_status: str = "healthy") -> None:
        """Register a component for health monitoring."""
        self._component_health[name] = {
            "status": initial_status,
            "last_check": datetime.now(timezone.utc).isoformat(),
            "last_healthy": datetime.now(timezone.utc).isoformat(),
            "consecutive_failures": 0,
            "total_checks": 0,
            "failed_checks": 0,
        }

    def report_healthy(self, name: str, details: Optional[str] = None) -> None:
        """Report a component as healthy."""
        if name not in self._component_health:
            self.register_component(name)

        component = self._component_health[name]
        component["status"] = "healthy"
        component["last_check"] = datetime.now(timezone.utc).isoformat()
        component["last_healthy"] = datetime.now(timezone.utc).isoformat()
        component["consecutive_failures"] = 0
        component["total_checks"] += 1
        component["last_details"] = details

    def report_unhealthy(
        self, name: str, error: str, is_critical: bool = False,
    ) -> None:
        """Report a component as unhealthy."""
        if name not in self._component_health:
            self.register_component(name, "unhealthy")

        component = self._component_health[name]
        component["status"] = "critical" if is_critical else "unhealthy"
        component["last_check"] = datetime.now(timezone.utc).isoformat()
        component["consecutive_failures"] += 1
        component["total_checks"] += 1
        component["failed_checks"] += 1
        component["last_error"] = error
        component["last_details"] = error

        self._consecutive_failures[name] = (
            self._consecutive_failures.get(name, 0) + 1
        )

    def run_health_check(self, name: str, check_func) -> bool:
        """Run a health check function and update status."""
        try:
            start = time.time()
            result = check_func()
            elapsed_ms = (time.time() - start) * 1000

            if result:
                self.report_healthy(name)
                return True
            else:
                self.report_unhealthy(name, "Health check returned false")
                return False

        except Exception as e:
            self.report_unhealthy(name, str(e))
            return False

    def get_uptime_hours(self) -> float:
        """Get the brain's uptime in hours."""
        delta = datetime.now(timezone.utc) - self._start_time
        return delta.total_seconds() / 3600

    def get_status(self) -> Dict[str, Any]:
        """Get overall brain health status."""
        total_components = len(self._component_health)
        healthy_components = sum(
            1 for c in self._component_health.values()
            if c["status"] in ("healthy", "degraded")
        )
        unhealthy_components = total_components - healthy_components

        return {
            "brain_status": "healthy" if unhealthy_components == 0 else "degraded" if unhealthy_components < total_components / 2 else "critical",
            "uptime_hours": round(self.get_uptime_hours(), 2),
            "started_at": self._start_time.isoformat(),
            "components": dict(self._component_health),
            "summary": {
                "total_components": total_components,
                "healthy": healthy_components,
                "unhealthy": unhealthy_components,
            },
        }

    def get_component_health(self, name: str) -> Optional[Dict[str, Any]]:
        """Get health status for a specific component."""
        return self._component_health.get(name)
