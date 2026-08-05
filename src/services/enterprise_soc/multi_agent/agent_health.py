"""
PhishGuard AI – Multi-Agent Health
======================================
Phase 17: Monitor failures, latency, memory, CPU, retries, availability.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


class AgentHealth:
    """
    Agent Health — monitors the health of all agents in the system.

    Tracks failures, latency, retries, availability for each agent.
    """

    def __init__(self) -> None:
        self._agent_health: Dict[str, Dict[str, Any]] = {}
        self._alerts: List[Dict[str, Any]] = []
        self._consecutive_failure_threshold: int = 3
        logger.info("AgentHealth initialized")

    def register_agent(self, agent_id: str, agent_type: str, name: str) -> None:
        self._agent_health[agent_id] = {
            "agent_id": agent_id,
            "agent_type": agent_type,
            "name": name,
            "status": "healthy",
            "consecutive_failures": 0,
            "total_checks": 0,
            "successful_checks": 0,
            "failed_checks": 0,
            "avg_latency_ms": 0.0,
            "last_heartbeat": datetime.now(timezone.utc).isoformat(),
            "last_error": "",
            "registered_at": datetime.now(timezone.utc).isoformat(),
        }

    def report_healthy(self, agent_id: str, latency_ms: float = 0.0) -> None:
        health = self._agent_health.get(agent_id)
        if not health:
            return
        health["status"] = "healthy"
        health["consecutive_failures"] = 0
        health["total_checks"] += 1
        health["successful_checks"] += 1
        health["avg_latency_ms"] = (
            (health["avg_latency_ms"] * (health["total_checks"] - 1) + latency_ms)
            / health["total_checks"]
        )
        health["last_heartbeat"] = datetime.now(timezone.utc).isoformat()

    def report_unhealthy(self, agent_id: str, error: str) -> None:
        health = self._agent_health.get(agent_id)
        if not health:
            return
        health["consecutive_failures"] += 1
        health["total_checks"] += 1
        health["failed_checks"] += 1
        health["last_error"] = error

        if health["consecutive_failures"] >= self._consecutive_failure_threshold:
            health["status"] = "unhealthy"
            self._alerts.append({
                "agent_id": agent_id,
                "type": "health_degraded",
                "message": f"Agent {health['name']} unhealthy after {health['consecutive_failures']} consecutive failures",
                "timestamp": datetime.now(timezone.utc).isoformat(),
            })
        else:
            health["status"] = "degraded"

    def get_agent_health(self, agent_id: str) -> Optional[Dict[str, Any]]:
        return self._agent_health.get(agent_id)

    def get_all_health(self) -> Dict[str, Any]:
        return {
            "agents": list(self._agent_health.values()),
            "summary": {
                "healthy": sum(1 for h in self._agent_health.values() if h["status"] == "healthy"),
                "degraded": sum(1 for h in self._agent_health.values() if h["status"] == "degraded"),
                "unhealthy": sum(1 for h in self._agent_health.values() if h["status"] == "unhealthy"),
                "total": len(self._agent_health),
            },
            "alerts": self._alerts[-20:],
        }
