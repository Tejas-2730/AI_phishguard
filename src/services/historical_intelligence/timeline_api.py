"""
PhishGuard AI – Timeline API
==============================
Part 10: Service logic for timeline queries.

Exposes:
  - Timeline
  - Trust History
  - Evidence History
  - Infrastructure History
  - Campaign History
  - Change Events
  - Frontend-ready JSON
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Tuple

from src.services.historical_intelligence.historical_db import (
    ScanRecord,
    HistoricalScanStore,
)
from src.services.historical_intelligence.change_detection import (
    ChangeDetectionEngine,
    ChangeEvent,
    ChangeType,
)

logger = logging.getLogger(__name__)


@dataclass
class TimelineEntry:
    """A single entry in a timeline."""
    id: str = ""
    timestamp: str = ""
    event_type: str = ""
    title: str = ""
    description: str = ""
    severity: str = "info"
    data: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "data": self.data,
        }


@dataclass
class TrustHistoryPoint:
    """A single point in trust history."""
    timestamp: str = ""
    trust_score: float = 0.0
    confidence: float = 0.0
    risk_score: float = 0.0
    verdict: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "trust_score": round(self.trust_score, 1),
            "confidence": round(self.confidence, 3),
            "risk_score": round(self.risk_score, 1),
            "verdict": self.verdict,
        }


@dataclass
class EvidenceHistoryPoint:
    """A single point in evidence history."""
    timestamp: str = ""
    evidence_count: int = 0
    positive_count: int = 0
    negative_count: int = 0
    contradiction_count: int = 0
    collector_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "evidence_count": self.evidence_count,
            "positive_count": self.positive_count,
            "negative_count": self.negative_count,
            "contradiction_count": self.contradiction_count,
            "collector_count": self.collector_count,
        }


class TimelineService:
    """
    Service for building frontend-ready timeline data
    from historical scan records.
    """

    def __init__(
        self,
        scan_store: Optional[HistoricalScanStore] = None,
        change_detector: Optional[ChangeDetectionEngine] = None,
    ) -> None:
        self.scan_store = scan_store
        self.change_detector = change_detector or ChangeDetectionEngine()

    def get_timeline(
        self,
        domain: str,
        limit: int = 20,
    ) -> List[TimelineEntry]:
        """Get a complete timeline of all events for a domain."""
        if not self.scan_store:
            return []

        scans = self.scan_store.get_scans_for_domain(domain, limit=limit)
        scans = sorted(scans, key=lambda s: s.scan_timestamp)

        if not scans:
            return []

        entries: List[TimelineEntry] = []

        # Add scan events
        for scan in scans:
            entries.append(self._scan_to_timeline_entry(scan))

        # Add change events between scans
        for i in range(1, len(scans)):
            changes = self.change_detector.detect_changes(scans[i - 1], scans[i])
            for change in changes:
                severity_map = {
                    "low": "info",
                    "medium": "warning",
                    "high": "error",
                    "critical": "critical",
                }
                entries.append(TimelineEntry(
                    id=change.id,
                    timestamp=change.timestamp or scans[i].scan_timestamp.isoformat(),
                    event_type="change",
                    title=change.change_type.value.replace("_", " ").title(),
                    description=change.description,
                    severity=severity_map.get(change.severity.value, "info"),
                    data=change.to_dict(),
                ))

        return sorted(entries, key=lambda e: e.timestamp)

    def get_trust_history(
        self,
        domain: str,
        limit: int = 50,
    ) -> List[TrustHistoryPoint]:
        """Get trust score history for a domain."""
        if not self.scan_store:
            return []

        scans = self.scan_store.get_scans_for_domain(domain, limit=limit)
        scans = sorted(scans, key=lambda s: s.scan_timestamp)

        return [
            TrustHistoryPoint(
                timestamp=s.scan_timestamp.isoformat(),
                trust_score=s.trust_score,
                confidence=s.confidence,
                risk_score=s.risk_score,
                verdict=s.final_verdict,
            )
            for s in scans
        ]

    def get_evidence_history(
        self,
        domain: str,
        limit: int = 50,
    ) -> List[EvidenceHistoryPoint]:
        """Get evidence count history for a domain."""
        if not self.scan_store:
            return []

        scans = self.scan_store.get_scans_for_domain(domain, limit=limit)
        scans = sorted(scans, key=lambda s: s.scan_timestamp)

        history: List[EvidenceHistoryPoint] = []
        for scan in scans:
            eg = scan.evidence_graph
            nodes = eg.get("nodes", []) if isinstance(eg, dict) else []
            edges = eg.get("edges", []) if isinstance(eg, dict) else []

            history.append(EvidenceHistoryPoint(
                timestamp=scan.scan_timestamp.isoformat(),
                evidence_count=len(nodes),
                positive_count=sum(
                    1 for n in nodes if isinstance(n, dict) and n.get("severity") == "positive"
                ),
                negative_count=sum(
                    1 for n in nodes if isinstance(n, dict) and n.get("severity") == "negative"
                ),
                contradiction_count=sum(
                    1 for e in edges if isinstance(e, dict) and e.get("relationship") == "contradicts"
                ),
                collector_count=len(
                    set(
                        n.get("collector", "") for n in nodes if isinstance(n, dict)
                    )
                ),
            ))

        return history

    def get_infrastructure_history(
        self,
        domain: str,
    ) -> Dict[str, List[Dict[str, Any]]]:
        """Get infrastructure change history for a domain."""
        if not self.scan_store:
            return {}

        scans = self.scan_store.get_scans_for_domain(domain, limit=50)
        scans = sorted(scans, key=lambda s: s.scan_timestamp)

        history: Dict[str, List[Dict[str, Any]]] = {
            "registrar": [],
            "ip_addresses": [],
            "certificate_issuer": [],
            "hosting_provider": [],
            "name_servers": [],
        }

        for scan in scans:
            collector = scan.collector_results
            whois = collector.get("whois", {})
            ip_info = collector.get("ip_information", {})
            ssl = collector.get("ssl_certificate", {})

            ts = scan.scan_timestamp.isoformat()

            if whois.get("registrar"):
                history["registrar"].append({
                    "timestamp": ts,
                    "value": whois["registrar"],
                })

            ips = ip_info.get("ipv4", []) + ip_info.get("ipv6", [])
            if ips:
                history["ip_addresses"].append({
                    "timestamp": ts,
                    "value": ips,
                })

            if ssl.get("certificate_issuer"):
                history["certificate_issuer"].append({
                    "timestamp": ts,
                    "value": ssl["certificate_issuer"],
                })

            hosting = collector.get("hosting_intelligence", {})
            if isinstance(hosting, dict) and hosting.get("hosting_provider"):
                history["hosting_provider"].append({
                    "timestamp": ts,
                    "value": hosting["hosting_provider"],
                })

            dns = collector.get("dns_records", {})
            ns = dns.get("ns", [])
            if ns:
                history["name_servers"].append({
                    "timestamp": ts,
                    "value": ns,
                })

        return {k: v for k, v in history.items() if v}

    def get_domain_summary(
        self,
        domain: str,
    ) -> Dict[str, Any]:
        """Get a consolidated summary of a domain's history."""
        if not self.scan_store:
            return {}

        scans = self.scan_store.get_scans_for_domain(domain, limit=50)
        if not scans:
            return {}

        scans = sorted(scans, key=lambda s: s.scan_timestamp)
        latest = scans[-1]

        trust_scores = [s.trust_score for s in scans]
        risk_scores = [s.risk_score for s in scans]

        return {
            "domain": domain,
            "total_scans": len(scans),
            "first_scan": scans[0].scan_timestamp.isoformat(),
            "last_scan": latest.scan_timestamp.isoformat(),
            "current_trust": latest.trust_score,
            "current_risk": latest.risk_score,
            "current_verdict": latest.final_verdict,
            "current_confidence": latest.confidence,
            "trust_range": {
                "min": min(trust_scores),
                "max": max(trust_scores),
                "avg": round(sum(trust_scores) / len(trust_scores), 1),
            },
            "risk_range": {
                "min": min(risk_scores),
                "max": max(risk_scores),
                "avg": round(sum(risk_scores) / len(risk_scores), 1),
            },
        }

    def _scan_to_timeline_entry(self, scan: ScanRecord) -> TimelineEntry:
        """Convert a scan record to a timeline entry."""
        import uuid
        return TimelineEntry(
            id=scan.id,
            timestamp=scan.scan_timestamp.isoformat(),
            event_type="scan",
            title=f"Scan: {scan.final_verdict}",
            description=f"Trust: {scan.trust_score:.1f}, Risk: {scan.risk_score:.1f}, Confidence: {scan.confidence:.2f}",
            severity="success" if scan.final_verdict in ("legitimate", "safe") else "error",
            data=scan.to_dict(),
        )
