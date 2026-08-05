"""
PhishGuard AI – Multi-Agent Metrics
======================================
Phase 17: Agent latency, consensus accuracy, decision latency, LLM cost,
connector usage, task completion, success rate.
"""

from __future__ import annotations

import logging
import time
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


class AgentMetrics:
    """
    Agent Metrics — collects and exposes metrics for the multi-agent system.

    Tracks agent latency, consensus accuracy, decision latency,
    LLM cost, connector usage, task completion, and success rates.
    """

    def __init__(self) -> None:
        self._counters: Dict[str, float] = defaultdict(float)
        self._gauges: Dict[str, float] = {}
        self._histograms: Dict[str, List[float]] = defaultdict(list)
        self._timings: Dict[str, List[float]] = defaultdict(list)
        logger.info("AgentMetrics initialized")

    def increment(self, name: str, value: float = 1.0) -> None:
        self._counters[name] += value

    def gauge(self, name: str, value: float) -> None:
        self._gauges[name] = value

    def histogram(self, name: str, value: float) -> None:
        self._histograms[name].append(value)
        if len(self._histograms[name]) > 1000:
            self._histograms[name] = self._histograms[name][-1000:]

    def timing(self, name: str, duration_ms: float) -> None:
        self._timings[name].append(duration_ms)
        if len(self._timings[name]) > 1000:
            self._timings[name] = self._timings[name][-1000:]

    def record_agent_execution(self, agent_type: str, success: bool, duration_ms: float, cost: float = 0.0) -> None:
        self.increment(f"agent.{agent_type}.executions")
        if success:
            self.increment(f"agent.{agent_type}.success")
        else:
            self.increment(f"agent.{agent_type}.failure")
        self.timing(f"agent.{agent_type}.latency_ms", duration_ms)
        self.histogram(f"agent.{agent_type}.cost", cost)

    def record_consensus(self, agents_involved: int, consensus_score: float, duration_ms: float) -> None:
        self.increment("consensus.total")
        self.histogram("consensus.score", consensus_score)
        self.histogram("consensus.agents", float(agents_involved))
        self.timing("consensus.duration_ms", duration_ms)

    def record_task_outcome(self, task_type: str, success: bool, duration_ms: float) -> None:
        self.increment(f"task.{task_type}")
        if success:
            self.increment("task.completed")
        else:
            self.increment("task.failed")
        self.timing(f"task.{task_type}.duration_ms", duration_ms)

    def get_stats(self) -> Dict[str, Any]:
        snapshot = {
            "counters": dict(self._counters),
            "gauges": dict(self._gauges),
        }
        for name in self._timings:
            vals = self._timings[name]
            if vals:
                snapshot[f"timing_{name}"] = {
                    "avg": sum(vals) / len(vals),
                    "min": min(vals), "max": max(vals),
                    "count": len(vals),
                }
        return snapshot
