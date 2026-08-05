"""
PhishGuard AI – Multi-Agent Reports
=======================================
Phase 17: Generate reports on multi-agent activity, performance, and health.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


class AgentReports:
    """Generate reports from multi-agent data."""

    def generate_activity_report(
        self, agent_metrics_snapshot: Dict[str, Any],
        agent_health: Dict[str, Any],
        task_stats: Dict[str, Any],
        consensus_stats: Dict[str, Any],
    ) -> Dict[str, Any]:
        return {
            "report_type": "multi_agent_activity",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "agents": {
                "total": agent_health.get("summary", {}).get("total", 0),
                "healthy": agent_health.get("summary", {}).get("healthy", 0),
                "unhealthy": agent_health.get("summary", {}).get("unhealthy", 0),
            },
            "tasks": task_stats,
            "consensus": consensus_stats,
            "metrics": agent_metrics_snapshot,
        }
