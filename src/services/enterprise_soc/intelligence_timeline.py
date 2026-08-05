"""
PhishGuard AI – Intelligence Timeline
=======================================
Part 12: Build chronological timelines of intelligence events.

Displays: IOC appearance, campaign evolution, infrastructure migration,
certificate rotation, risk evolution, case events, alert history.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional
from collections import defaultdict

from src.services.enterprise_soc.ioc_repository import IOCRepository, IOCType

logger = logging.getLogger(__name__)


@dataclass
class TimelineEvent:
    """A single event on the intelligence timeline."""
    id: str = ""
    timestamp: str = ""
    event_type: str = ""  # ioc_appearance, campaign_evolution, infrastructure_migration,
                          # certificate_rotation, risk_evolution, case_event, alert_history,
                          # domain_scan, reputation_change, infrastructure_change
    title: str = ""
    description: str = ""
    severity: str = "info"  # info, warning, major, critical
    source: str = ""
    domain: str = ""
    entity_type: str = ""
    entity_name: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "title": self.title,
            "description": self.description[:200],
            "severity": self.severity,
            "source": self.source,
            "domain": self.domain,
            "entity_type": self.entity_type,
            "entity_name": self.entity_name,
            "metadata": self.metadata,
        }


@dataclass
class TimelineSpan:
    """A time span in the timeline (for aggregated views)."""
    start: str = ""
    end: str = ""
    event_count: int = 0
    event_types: Dict[str, int] = field(default_factory=dict)
    severity_counts: Dict[str, int] = field(default_factory=dict)
    domains: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "start": self.start,
            "end": self.end,
            "event_count": self.event_count,
            "event_types": self.event_types,
            "severity_counts": self.severity_counts,
            "domains": self.domains[:10],
        }


@dataclass
class TimelineQuery:
    """Query parameters for the timeline."""
    domain: str = ""
    event_types: Optional[List[str]] = None
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    hours_back: Optional[int] = None
    min_severity: str = "info"
    page: int = 1
    page_size: int = 50
    include_spans: bool = False
    span_hours: int = 24


class IntelligenceTimelineEngine:
    """
    Intelligence Timeline Engine — builds chronological timelines.

    Aggregates events from IOC changes, campaigns, infrastructure,
    alerts, cases, and scan history into a unified timeline.
    """

    def __init__(self) -> None:
        self._events: Dict[str, TimelineEvent] = {}
        self._domain_events: Dict[str, List[str]] = defaultdict(list)
        self._type_index: Dict[str, List[str]] = defaultdict(list)
        self._spans: Dict[str, TimelineSpan] = {}

    def add_event(
        self,
        event_type: str,
        title: str,
        description: str = "",
        severity: str = "info",
        source: str = "",
        domain: str = "",
        entity_type: str = "",
        entity_name: str = "",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> TimelineEvent:
        """Add an event to the timeline."""
        event_id = f"{event_type}_{domain}_{datetime.now(timezone.utc).timestamp()}"
        event = TimelineEvent(
            id=event_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_type=event_type,
            title=title,
            description=description,
            severity=severity,
            source=source,
            domain=domain,
            entity_type=entity_type,
            entity_name=entity_name,
            metadata=metadata or {},
        )
        self._events[event_id] = event
        if domain:
            self._domain_events[domain].append(event_id)
        self._type_index[event_type].append(event_id)
        return event

    def query_events(self, query: TimelineQuery) -> List[TimelineEvent]:
        """Query timeline events with filters."""
        events = list(self._events.values())

        # Filter by domain
        if query.domain:
            ids = self._domain_events.get(query.domain, set())
            events = [e for e in events if e.id in ids]

        # Filter by event type
        if query.event_types:
            events = [e for e in events if e.event_type in query.event_types]

        # Filter by time range
        if query.hours_back:
            cutoff = datetime.now(timezone.utc) - timedelta(hours=query.hours_back)
            events = [e for e in events if datetime.fromisoformat(e.timestamp) >= cutoff]
        else:
            if query.start_time:
                events = [e for e in events if e.timestamp >= query.start_time]
            if query.end_time:
                events = [e for e in events if e.timestamp <= query.end_time]

        # Filter by severity
        sev_order = {"info": 0, "warning": 1, "major": 2, "critical": 3}
        min_level = sev_order.get(query.min_severity, 0)
        events = [e for e in events if sev_order.get(e.severity, 0) >= min_level]

        # Sort by timestamp (newest first)
        events.sort(key=lambda x: x.timestamp, reverse=True)

        # Paginate
        start = (query.page - 1) * query.page_size
        events = events[start:start + query.page_size]

        return events

    def get_domain_timeline(
        self, domain: str, hours_back: int = 168,
    ) -> List[TimelineEvent]:
        """Get timeline for a specific domain."""
        query = TimelineQuery(domain=domain, hours_back=hours_back)
        return self.query_events(query)

    def get_timeline_spans(
        self, hours_back: int = 168, span_hours: int = 24,
    ) -> List[TimelineSpan]:
        """Get aggregated timeline spans."""
        cutoff = datetime.now(timezone.utc) - timedelta(hours=hours_back)
        events = [e for e in self._events.values()
                  if datetime.fromisoformat(e.timestamp) >= cutoff]
        events.sort(key=lambda x: x.timestamp)

        spans: Dict[str, TimelineSpan] = {}
        for event in events:
            ts = datetime.fromisoformat(event.timestamp)
            span_key = ts.strftime("%Y-%m-%d")

            if span_key not in spans:
                spans[span_key] = TimelineSpan(
                    start=span_key,
                    end=(ts + timedelta(hours=span_hours)).isoformat(),
                )

            span = spans[span_key]
            span.event_count += 1
            span.event_types[event.event_type] = span.event_types.get(event.event_type, 0) + 1
            span.severity_counts[event.severity] = span.severity_counts.get(event.severity, 0) + 1
            if event.domain and event.domain not in span.domains:
                span.domains.append(event.domain)

        return sorted(spans.values(), key=lambda x: x.start, reverse=True)

    def get_timeline_stats(self) -> Dict[str, Any]:
        """Get timeline statistics."""
        now = datetime.now(timezone.utc)
        return {
            "total_events": len(self._events),
            "unique_domains": len(self._domain_events),
            "unique_types": len(self._type_index),
            "events_by_type": {k: len(v) for k, v in self._type_index.items()},
            "events_24h": sum(
                1 for e in self._events.values()
                if (now - datetime.fromisoformat(e.timestamp)).total_seconds() < 86400
            ),
            "events_7d": sum(
                1 for e in self._events.values()
                if (now - datetime.fromisoformat(e.timestamp)).total_seconds() < 604800
            ),
            "top_domains": sorted(
                self._domain_events, key=lambda d: len(self._domain_events[d]), reverse=True
            )[:10],
        }
