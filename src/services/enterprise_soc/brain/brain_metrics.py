"""
PhishGuard AI – SOC Brain Metrics
====================================
Phase 16: Metrics collection and observability for the SOC Brain.

Instruments every component with:
  - Decision accuracy
  - Automation rate
  - False positive rate
  - Resource consumption
  - Connector utilization
  - LLM utilization
  - Latency
  - Tracing
"""

from __future__ import annotations

import logging
import time
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Tuple

from src.services.enterprise_soc.brain.brain_models import BrainMetric

logger = logging.getLogger(__name__)


class BrainMetrics:
    """
    Brain Metrics — collects and exposes metrics for observability.

    Supports gauge, counter, histogram, and timing metric types.
    All metrics are time-stamped and can be labeled.
    """

    def __init__(self) -> None:
        self._metrics: Dict[str, List[BrainMetric]] = defaultdict(list)
        self._counters: Dict[str, float] = defaultdict(float)
        self._gauges: Dict[str, float] = {}
        self._histograms: Dict[str, List[float]] = defaultdict(list)
        self._timers: Dict[str, List[float]] = defaultdict(list)
        self._max_history: int = 1000

        logger.info("BrainMetrics initialized")

    # ════════════════════════════════════════════════════════════════════════
    #  Metric Recording
    # ════════════════════════════════════════════════════════════════════════

    def increment(self, name: str, value: float = 1.0, labels: Optional[Dict[str, str]] = None) -> None:
        """Increment a counter metric."""
        self._counters[name] += value
        self._record(BrainMetric(
            metric_name=name, metric_type="counter",
            value=value, labels=labels or {},
        ))

    def gauge(self, name: str, value: float, labels: Optional[Dict[str, str]] = None) -> None:
        """Set a gauge metric."""
        self._gauges[name] = value
        self._record(BrainMetric(
            metric_name=name, metric_type="gauge",
            value=value, labels=labels or {},
        ))

    def histogram(self, name: str, value: float, labels: Optional[Dict[str, str]] = None) -> None:
        """Record a histogram observation."""
        self._histograms[name].append(value)
        if len(self._histograms[name]) > 1000:
            self._histograms[name] = self._histograms[name][-1000:]
        self._record(BrainMetric(
            metric_name=name, metric_type="histogram",
            value=value, labels=labels or {},
        ))

    def timing(self, name: str, duration_ms: float, labels: Optional[Dict[str, str]] = None) -> None:
        """Record a timing metric."""
        self._timers[name].append(duration_ms)
        if len(self._timers[name]) > 1000:
            self._timers[name] = self._timers[name][-1000:]
        self._record(BrainMetric(
            metric_name=name, metric_type="timing",
            value=duration_ms, labels=labels or {},
        ))

    def _record(self, metric: BrainMetric) -> None:
        """Store a metric in the in-memory history."""
        self._metrics[metric.metric_name].append(metric)
        if len(self._metrics[metric.metric_name]) > self._max_history:
            self._metrics[metric.metric_name] = self._metrics[metric.metric_name][-self._max_history:]

    # ════════════════════════════════════════════════════════════════════════
    #  Context Managers for Timing
    # ════════════════════════════════════════════════════════════════════════

    class Timer:
        """Context manager for timing operations."""

        def __init__(self, metrics: "BrainMetrics", name: str, labels: Optional[Dict[str, str]] = None):
            self._metrics = metrics
            self._name = name
            self._labels = labels or {}
            self._start: Optional[float] = None

        def __enter__(self):
            self._start = time.time()
            return self

        def __exit__(self, *args):
            if self._start:
                elapsed = (time.time() - self._start) * 1000
                self._metrics.timing(self._name, elapsed, self._labels)

    def timer(self, name: str, labels: Optional[Dict[str, str]] = None) -> "Timer":
        """Create a timer context manager."""
        return self.Timer(self, name, labels)

    # ════════════════════════════════════════════════════════════════════════
    #  Metric Queries
    # ════════════════════════════════════════════════════════════════════════

    def get_counter(self, name: str) -> float:
        """Get the current value of a counter."""
        return self._counters.get(name, 0.0)

    def get_gauge(self, name: str) -> Optional[float]:
        """Get the current value of a gauge."""
        return self._gauges.get(name)

    def get_histogram_stats(self, name: str) -> Optional[Dict[str, float]]:
        """Get statistics for a histogram metric."""
        values = self._histograms.get(name, [])
        if not values:
            return None
        sorted_vals = sorted(values)
        n = len(sorted_vals)
        return {
            "count": n,
            "min": min(sorted_vals),
            "max": max(sorted_vals),
            "mean": sum(sorted_vals) / n,
            "p50": sorted_vals[int(n * 0.50)],
            "p90": sorted_vals[int(n * 0.90)],
            "p99": sorted_vals[int(n * 0.99)],
        }

    def get_timing_stats(self, name: str) -> Optional[Dict[str, float]]:
        """Get statistics for a timing metric."""
        return self.get_histogram_stats(name)

    def get_recent_metrics(
        self,
        metric_name: Optional[str] = None,
        metric_type: Optional[str] = None,
        limit: int = 100,
    ) -> List[BrainMetric]:
        """Get recent metrics with optional filtering."""
        all_metrics: List[BrainMetric] = []
        for name, metrics in self._metrics.items():
            all_metrics.extend(metrics)

        if metric_name:
            all_metrics = [m for m in all_metrics if m.metric_name == metric_name]
        if metric_type:
            all_metrics = [m for m in all_metrics if m.metric_type == metric_type]

        all_metrics.sort(key=lambda m: m.timestamp, reverse=True)
        return all_metrics[:limit]

    # ════════════════════════════════════════════════════════════════════════
    #  Standard Metrics
    # ════════════════════════════════════════════════════════════════════════

    def record_decision_metric(
        self,
        decision_type: str,
        success: bool,
        confidence: float,
        duration_ms: float,
    ) -> None:
        """Record metrics for a decision."""
        labels = {"decision_type": decision_type}
        self.increment(f"decisions.{decision_type}.total", labels=labels)
        if success:
            self.increment(f"decisions.{decision_type}.success", labels=labels)
        else:
            self.increment(f"decisions.{decision_type}.failure", labels=labels)
        self.gauge(f"decisions.{decision_type}.confidence", confidence, labels=labels)
        self.timing(f"decisions.{decision_type}.duration_ms", duration_ms, labels=labels)

    def record_automation_rate(self, automated_count: int, total_count: int) -> None:
        """Record the automation rate."""
        rate = automated_count / total_count if total_count > 0 else 0.0
        self.gauge("automation_rate", rate)
        self.gauge("automated_actions", float(automated_count))
        self.gauge("total_actions", float(total_count))

    def record_resource_usage(self, resource: str, utilization: float) -> None:
        """Record resource utilization."""
        self.gauge(f"resource.{resource}.utilization", utilization)

    def record_llm_usage(self, calls: int, cost: float, tokens: int) -> None:
        """Record LLM usage metrics."""
        self.increment("llm.calls", float(calls))
        self.increment("llm.cost", cost)
        self.increment("llm.tokens", float(tokens))
        self.gauge("llm.calls_per_minute", float(calls))

    # ════════════════════════════════════════════════════════════════════════
    #  Report
    # ════════════════════════════════════════════════════════════════════════

    def get_all_metrics_snapshot(self) -> Dict[str, Any]:
        """Get a snapshot of all current metrics."""
        snapshot = {
            "counters": dict(self._counters),
            "gauges": dict(self._gauges),
            "histograms": {},
            "timings": {},
        }

        for name in self._histograms:
            stats = self.get_histogram_stats(name)
            if stats:
                snapshot["histograms"][name] = stats

        for name in self._timers:
            stats = self.get_timing_stats(name)
            if stats:
                snapshot["timings"][name] = stats

        return snapshot
