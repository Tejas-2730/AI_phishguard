"""
PhishGuard AI – Alert Correlation
===================================
Part 7: Merge duplicate alerts, cluster related alerts,
suppress noise, track alert lifecycle.

Generates: Incident Groups, Alert Chains, Correlation Confidence.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Set, Tuple
from collections import defaultdict

from src.services.enterprise_soc.alert_engine import (
    AlertEngine,
    Alert,
    AlertPriority,
    AlertSeverity,
    AlertSource,
)

logger = logging.getLogger(__name__)


@dataclass
class CorrelationRule:
    """A rule for correlating alerts."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = ""
    description: str = ""
    group_by: str = ""  # domain, source, actor, campaign, infrastructure
    merge_window_minutes: int = 60
    max_distance: int = 3  # For chain detection
    suppress_threshold: int = 10
    enabled: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "group_by": self.group_by,
            "merge_window_minutes": self.merge_window_minutes,
            "suppress_threshold": self.suppress_threshold,
            "enabled": self.enabled,
        }


@dataclass
class AlertGroup:
    """A group of correlated alerts."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = ""
    alert_ids: List[str] = field(default_factory=list)
    correlation_rule: str = ""
    correlation_confidence: float = 0.5
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    last_updated: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    resolved: bool = False
    incident_case_id: Optional[str] = None

    # Summary
    total_alerts: int = 0
    max_priority: AlertPriority = AlertPriority.LOW
    unique_domains: List[str] = field(default_factory=list)
    unique_sources: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "alert_count": len(self.alert_ids),
            "correlation_rule": self.correlation_rule,
            "correlation_confidence": round(self.correlation_confidence, 3),
            "created_at": self.created_at,
            "last_updated": self.last_updated,
            "resolved": self.resolved,
            "incident_case_id": self.incident_case_id,
            "total_alerts": self.total_alerts,
            "max_priority": self.max_priority.value,
            "unique_domains": self.unique_domains[:10],
            "unique_sources": self.unique_sources,
            "tags": self.tags,
        }


@dataclass
class AlertChain:
    """A chronological chain of related alerts."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    alert_ids: List[str] = field(default_factory=list)
    chain_type: str = ""  # escalation, evolution, cascade
    confidence: float = 0.5
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    last_alert_at: str = ""
    total_alerts: int = 0
    duration_hours: float = 0.0
    is_active: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "alert_count": len(self.alert_ids),
            "chain_type": self.chain_type,
            "confidence": round(self.confidence, 3),
            "started_at": self.started_at,
            "last_alert_at": self.last_alert_at,
            "total_alerts": self.total_alerts,
            "duration_hours": round(self.duration_hours, 1),
            "is_active": self.is_active,
        }


class AlertCorrelationEngine:
    """
    Alert Correlation Engine — merges duplicates, clusters related alerts,
    suppresses noise, and tracks alert chains.

    Uses configurable rules for grouping by domain, source, actor,
    campaign, or infrastructure overlap.
    """

    def __init__(self, alert_engine: AlertEngine) -> None:
        self.alert_engine = alert_engine
        self._groups: Dict[str, AlertGroup] = {}
        self._chains: Dict[str, AlertChain] = {}

        # Default correlation rules
        self._rules: Dict[str, CorrelationRule] = {
            "by_domain": CorrelationRule(
                name="Same Domain", group_by="domain",
                merge_window_minutes=60, suppress_threshold=10,
                description="Group alerts for the same domain within 60 minutes",
            ),
            "by_source": CorrelationRule(
                name="Same Source", group_by="source",
                merge_window_minutes=120, suppress_threshold=20,
                description="Group alerts from the same detection source",
            ),
            "by_ioc": CorrelationRule(
                name="Shared IOCs", group_by="ioc",
                merge_window_minutes=240, suppress_threshold=5,
                description="Group alerts sharing common IOCs",
            ),
            "by_infrastructure": CorrelationRule(
                name="Shared Infrastructure", group_by="infrastructure",
                merge_window_minutes=480, suppress_threshold=3,
                description="Group alerts sharing infrastructure",
            ),
        }

        # Indexes
        self._domain_groups: Dict[str, Set[str]] = defaultdict(set)
        self._alert_to_group: Dict[str, str] = {}
        self._alert_to_chain: Dict[str, str] = {}
        self._suppressed_domains: Set[str] = set()
        self._noise_domains: Dict[str, int] = defaultdict(int)

    # ── Correlation ────────────────────────────────────────────────

    def correlate_alert(self, alert: Alert) -> Dict[str, Any]:
        """
        Correlate a new alert with existing groups and chains.

        Returns:
            dict with keys: "merged_into_group", "chain_added", "is_noise", "action"
        """
        result: Dict[str, Any] = {
            "merged_into_group": None,
            "chain_added": None,
            "is_noise": False,
            "action": "new_alert",
        }

        # Noise suppression check
        if self._check_noise(alert):
            result["is_noise"] = True
            result["action"] = "suppressed"
            return result

        # Try to merge into existing group
        group_id = self._merge_into_group(alert)
        if group_id:
            result["merged_into_group"] = group_id
            result["action"] = "merged"

        # Add to or create alert chain
        chain_id = self._add_to_chain(alert)
        if chain_id:
            result["chain_added"] = chain_id

        return result

    def get_alert_group(self, group_id: str) -> Optional[AlertGroup]:
        return self._groups.get(group_id)

    def get_alert_chain(self, chain_id: str) -> Optional[AlertChain]:
        return self._chains.get(chain_id)

    def get_grouped_alerts(self, group_id: str) -> List[Alert]:
        group = self._groups.get(group_id)
        if not group:
            return []
        return [a for a_id in group.alert_ids
                if (a := self.alert_engine.get_alert(a_id)) is not None]

    def get_alert_groups(
        self, resolved: Optional[bool] = None, min_priority: Optional[AlertPriority] = None,
    ) -> List[AlertGroup]:
        groups = list(self._groups.values())
        if resolved is not None:
            groups = [g for g in groups if g.resolved == resolved]
        if min_priority:
            prio_order = ["low", "medium", "high", "critical"]
            groups = [
                g for g in groups
                if prio_order.index(g.max_priority.value) >= prio_order.index(min_priority.value)
            ]
        return sorted(groups, key=lambda x: x.last_updated, reverse=True)

    def get_active_chains(self) -> List[AlertChain]:
        return [c for c in self._chains.values() if c.is_active]

    def resolve_group(self, group_id: str, case_id: Optional[str] = None) -> bool:
        group = self._groups.get(group_id)
        if not group:
            return False
        group.resolved = True
        group.incident_case_id = case_id
        group.last_updated = datetime.now(timezone.utc).isoformat()
        return True

    # ── Rules Management ───────────────────────────────────────────

    def add_rule(self, rule: CorrelationRule) -> None:
        self._rules[rule.id] = rule

    def get_rules(self) -> List[CorrelationRule]:
        return list(self._rules.values())

    def enable_rule(self, rule_id: str) -> bool:
        rule = self._rules.get(rule_id)
        if not rule:
            return False
        rule.enabled = True
        return True

    def disable_rule(self, rule_id: str) -> bool:
        rule = self._rules.get(rule_id)
        if not rule:
            return False
        rule.enabled = False
        return True

    def suppress_domain(self, domain: str) -> None:
        self._suppressed_domains.add(domain)

    def unsuppress_domain(self, domain: str) -> None:
        self._suppressed_domains.discard(domain)
        self._noise_domains.pop(domain, None)

    # ── Internal Correlation Logic ─────────────────────────────────

    def _merge_into_group(self, alert: Alert) -> Optional[str]:
        """Try to merge an alert into an existing group."""
        for group in self._groups.values():
            if group.resolved:
                continue

            # Check domain-based grouping
            if alert.domain and self._rules.get("by_domain", None) and self._rules["by_domain"].enabled:
                if alert.domain in group.unique_domains:
                    time_diff = (
                        datetime.fromisoformat(alert.created_at) -
                        datetime.fromisoformat(group.last_updated)
                    ).total_seconds() / 60

                    if time_diff <= self._rules["by_domain"].merge_window_minutes:
                        return self._add_to_group(group, alert)

            # Check source-based grouping
            if alert.source and self._rules.get("by_source", None) and self._rules["by_source"].enabled:
                if alert.source.value in group.unique_sources:
                    return self._add_to_group(group, alert)

        return None

    def _add_to_group(self, group: AlertGroup, alert: Alert) -> str:
        """Add alert to an existing group."""
        group.alert_ids.append(alert.id)
        group.last_updated = alert.created_at
        group.total_alerts += 1

        # Update priority
        prio_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        if prio_order.get(alert.priority.value, 0) > prio_order.get(group.max_priority.value, 0):
            group.max_priority = alert.priority

        # Update domains
        if alert.domain and alert.domain not in group.unique_domains:
            group.unique_domains.append(alert.domain)

        # Update sources
        if alert.source.value not in group.unique_sources:
            group.unique_sources.append(alert.source.value)

        # Update confidence
        group.correlation_confidence = min(
            group.correlation_confidence + 0.05, 1.0
        )

        self._alert_to_group[alert.id] = group.id
        return group.id

    def _add_to_chain(self, alert: Alert) -> Optional[str]:
        """Add alert to or create an alert chain."""
        # Find chains for the same domain
        if not alert.domain:
            return None

        for chain in self._chains.values():
            if not chain.is_active:
                continue

            # Check if this alert's domain is already in the chain
            chain_alerts = [
                a for a_id in chain.alert_ids
                if (a := self.alert_engine.get_alert(a_id)) is not None
            ]
            chain_domains = {a.domain for a in chain_alerts if a.domain}

            if alert.domain in chain_domains:
                time_diff = (
                    datetime.fromisoformat(alert.created_at) -
                    datetime.fromisoformat(chain.last_alert_at)
                ).total_seconds() / 3600

                if time_diff <= 24:  # Chain window: 24 hours
                    chain.alert_ids.append(alert.id)
                    chain.last_alert_at = alert.created_at
                    chain.total_alerts += 1
                    chain.duration_hours = (
                        datetime.fromisoformat(alert.created_at) -
                        datetime.fromisoformat(chain.started_at)
                    ).total_seconds() / 3600
                    self._alert_to_chain[alert.id] = chain.id
                    return chain.id

        # Create new chain
        chain = AlertChain(
            alert_ids=[alert.id],
            chain_type="cascade" if alert.priority in (AlertPriority.HIGH, AlertPriority.CRITICAL) else "evolution",
            confidence=0.5,
            last_alert_at=alert.created_at,
            total_alerts=1,
        )
        self._chains[chain.id] = chain
        self._alert_to_chain[alert.id] = chain.id
        return chain.id

    def _check_noise(self, alert: Alert) -> bool:
        """Check if an alert should be suppressed as noise."""
        if alert.domain in self._suppressed_domains:
            return True

        # Count recent alerts for this domain
        recent = [
            a for a in self.alert_engine.get_alerts_for_domain(alert.domain)
            if a.status in ("new", "acknowledged")
        ]
        self._noise_domains[alert.domain] = len(recent)

        # Suppress if too many recent alerts
        rule = self._rules.get("by_domain")
        if rule and len(recent) >= rule.suppress_threshold:
            return True

        return False
