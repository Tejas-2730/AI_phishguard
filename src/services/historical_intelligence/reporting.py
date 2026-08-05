"""
PhishGuard AI – Reporting
===========================
Part 15: Generate structured reports.

Generates:
  - Historical Report
  - Timeline Report
  - Infrastructure Report
  - Campaign Report
  - Trust Evolution Report
  - Knowledge Graph Summary
  - Change Summary
  - Risk Evolution Report
"""

from __future__ import annotations

import json
import logging
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional

from src.services.historical_intelligence.historical_db import (
    ScanRecord,
    HistoricalScanStore,
)
from src.services.historical_intelligence.knowledge_graph import KnowledgeGraphEngine
from src.services.historical_intelligence.change_detection import ChangeEvent, ChangeDetectionEngine
from src.services.historical_intelligence.reputation_evolution import (
    ReputationEvolutionEngine,
    ReputationSnapshot,
)
from src.services.historical_intelligence.campaign_detection import CampaignCluster

logger = logging.getLogger(__name__)


@dataclass
class HistoricalReport:
    """Comprehensive historical report for a domain."""
    domain: str = ""
    report_type: str = "historical"
    generated_at: str = ""
    total_scans: int = 0
    scan_period: Dict[str, str] = field(default_factory=dict)
    verdict_summary: Dict[str, int] = field(default_factory=dict)
    trust_summary: Dict[str, float] = field(default_factory=dict)
    risk_summary: Dict[str, float] = field(default_factory=dict)
    change_summary: Dict[str, int] = field(default_factory=dict)
    reputation_snapshot: Optional[ReputationSnapshot] = None
    sections: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        if self.reputation_snapshot:
            d["reputation_snapshot"] = asdict(self.reputation_snapshot)
        return d


@dataclass
class TimelineReport:
    """Report focused on timeline events."""
    domain: str = ""
    report_type: str = "timeline"
    generated_at: str = ""
    event_count: int = 0
    events_by_type: Dict[str, int] = field(default_factory=dict)
    critical_events: List[Dict[str, Any]] = field(default_factory=list)
    timeline_summary: str = ""


@dataclass
class InfrastructureReport:
    """Report about infrastructure changes."""
    domain: str = ""
    report_type: str = "infrastructure"
    generated_at: str = ""
    infrastructure_items: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)
    changes_detected: int = 0
    current_infrastructure: Dict[str, str] = field(default_factory=dict)


@dataclass
class CampaignReport:
    """Report about detected campaigns."""
    report_type: str = "campaign"
    generated_at: str = ""
    total_campaigns: int = 0
    high_confidence_campaigns: int = 0
    affected_domain_count: int = 0
    campaigns: List[Dict[str, Any]] = field(default_factory=list)
    shared_infrastructure_summary: Dict[str, int] = field(default_factory=dict)


@dataclass
class TrustEvolutionReport:
    """Report about trust evolution over time."""
    domain: str = ""
    report_type: str = "trust_evolution"
    generated_at: str = ""
    trust_scores: List[float] = field(default_factory=list)
    score_range: Dict[str, float] = field(default_factory=dict)
    volatility: float = 0.0
    trend: str = "stable"
    significant_changes: int = 0
    narrative: str = ""


@dataclass
class KnowledgeGraphSummary:
    """Summary of the knowledge graph."""
    report_type: str = "knowledge_graph"
    generated_at: str = ""
    entity_count: int = 0
    relation_count: int = 0
    entity_type_counts: Dict[str, int] = field(default_factory=dict)
    relation_type_counts: Dict[str, int] = field(default_factory=dict)
    top_connected_entities: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class ChangeSummary:
    """Summary of changes detected."""
    report_type: str = "changes"
    generated_at: str = ""
    total_changes: int = 0
    critical_changes: int = 0
    high_changes: int = 0
    medium_changes: int = 0
    low_changes: int = 0
    changes_by_type: Dict[str, int] = field(default_factory=dict)
    latest_changes: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class RiskEvolutionReport:
    """Report about risk evolution."""
    domain: str = ""
    report_type: str = "risk_evolution"
    generated_at: str = ""
    risk_scores: List[float] = field(default_factory=list)
    peak_risk: float = 0.0
    current_risk: float = 0.0
    risk_trend: str = "stable"
    risk_factors_summary: List[str] = field(default_factory=list)
    narrative: str = ""


class HistoricalReportingEngine:
    """
    Generates structured historical reports for all aspects of
    the Historical Intelligence system.
    """

    def __init__(
        self,
        scan_store: Optional[HistoricalScanStore] = None,
        reputation_engine: Optional[ReputationEvolutionEngine] = None,
        change_detector: Optional[ChangeDetectionEngine] = None,
    ) -> None:
        self.scan_store = scan_store
        self.reputation_engine = reputation_engine
        self.change_detector = change_detector or ChangeDetectionEngine()

    def generate_historical_report(
        self,
        domain: str,
    ) -> HistoricalReport:
        """Generate a comprehensive historical report for a domain."""
        if not self.scan_store:
            return HistoricalReport(domain=domain)

        scans = self.scan_store.get_scans_for_domain(domain, limit=1000)
        scans_sorted = sorted(scans, key=lambda s: s.scan_timestamp)

        now = datetime.now(timezone.utc).isoformat()

        # Verdict summary
        verdicts: Dict[str, int] = {}
        for s in scans_sorted:
            v = s.final_verdict.lower()
            verdicts[v] = verdicts.get(v, 0) + 1

        # Trust summary
        trust_scores = [s.trust_score for s in scans_sorted]
        risk_scores = [s.risk_score for s in scans_sorted]

        # Change summary
        change_types: Dict[str, int] = {}
        for i in range(1, len(scans_sorted)):
            changes = self.change_detector.detect_changes(scans_sorted[i - 1], scans_sorted[i])
            for c in changes:
                ct = c.change_type.value
                change_types[ct] = change_types.get(ct, 0) + 1

        # Reputation snapshot
        reputation = None
        if self.reputation_engine:
            reputation = self.reputation_engine.analyze_domain_reputation(domain, scans_sorted)

        return HistoricalReport(
            domain=domain,
            generated_at=now,
            total_scans=len(scans_sorted),
            scan_period={
                "first": scans_sorted[0].scan_timestamp.isoformat() if scans_sorted else "",
                "last": scans_sorted[-1].scan_timestamp.isoformat() if scans_sorted else "",
            },
            verdict_summary=verdicts,
            trust_summary={
                "min": min(trust_scores) if trust_scores else 0,
                "max": max(trust_scores) if trust_scores else 0,
                "avg": round(sum(trust_scores) / max(len(trust_scores), 1), 1),
                "current": trust_scores[-1] if trust_scores else 0,
            },
            risk_summary={
                "min": min(risk_scores) if risk_scores else 0,
                "max": max(risk_scores) if risk_scores else 0,
                "avg": round(sum(risk_scores) / max(len(risk_scores), 1), 1),
                "current": risk_scores[-1] if risk_scores else 0,
            },
            change_summary=change_types,
            reputation_snapshot=reputation,
        )

    def generate_timeline_report(
        self,
        domain: str,
        limit: int = 100,
    ) -> TimelineReport:
        """Generate a timeline report for a domain."""
        if not self.scan_store:
            return TimelineReport(domain=domain)

        scans = self.scan_store.get_scans_for_domain(domain, limit=limit)
        scans = sorted(scans, key=lambda s: s.scan_timestamp)
        now = datetime.now(timezone.utc).isoformat()

        events_by_type: Dict[str, int] = {"scan": len(scans)}
        critical_events: List[Dict[str, Any]] = []

        for i in range(1, len(scans)):
            changes = self.change_detector.detect_changes(scans[i - 1], scans[i])
            for c in changes:
                ct = c.change_type.value
                events_by_type[ct] = events_by_type.get(ct, 0) + 1
                if c.severity.value in ("high", "critical"):
                    critical_events.append(c.to_dict())

        return TimelineReport(
            domain=domain,
            generated_at=now,
            event_count=sum(events_by_type.values()),
            events_by_type=events_by_type,
            critical_events=critical_events[:10],
            timeline_summary=f"Domain {domain} has {len(scans)} scans with {sum(events_by_type.values()) - len(scans)} change events.",
        )

    def generate_infrastructure_report(
        self,
        domain: str,
    ) -> InfrastructureReport:
        """Generate an infrastructure report for a domain."""
        if not self.scan_store:
            return InfrastructureReport(domain=domain)

        scans = self.scan_store.get_scans_for_domain(domain, limit=50)
        scans = sorted(scans, key=lambda s: s.scan_timestamp)
        now = datetime.now(timezone.utc).isoformat()

        infra_items: Dict[str, List[Dict[str, Any]]] = {}
        changes_detected = 0

        for scan in scans:
            collector = scan.collector_results
            ts = scan.scan_timestamp.isoformat()

            # Who/What
            whois = collector.get("whois", {})
            if whois.get("registrar"):
                if "registrar" not in infra_items:
                    infra_items["registrar"] = []
                infra_items["registrar"].append({"timestamp": ts, "value": whois["registrar"]})

            ip_info = collector.get("ip_information", {})
            for ip_type in ("ipv4", "ipv6"):
                ips = ip_info.get(ip_type, [])
                if ips:
                    if ip_type not in infra_items:
                        infra_items[ip_type] = []
                    infra_items[ip_type].append({"timestamp": ts, "value": ips})

            ssl = collector.get("ssl_certificate", {})
            if ssl.get("certificate_issuer"):
                if "certificate_issuer" not in infra_items:
                    infra_items["certificate_issuer"] = []
                infra_items["certificate_issuer"].append({"timestamp": ts, "value": ssl["certificate_issuer"]})

            geo = collector.get("geographic_location", {})
            if geo.get("asn"):
                if "asn" not in infra_items:
                    infra_items["asn"] = []
                infra_items["asn"].append({"timestamp": ts, "value": geo["asn"]})

            dns = collector.get("dns_records", {})
            if dns.get("ns"):
                if "name_servers" not in infra_items:
                    infra_items["name_servers"] = []
                infra_items["name_servers"].append({"timestamp": ts, "value": dns["ns"]})

        # Count changes (items with different values across timestamps)
        for key, items in infra_items.items():
            unique_values = set()
            for item in items:
                val = item.get("value")
                if isinstance(val, list):
                    unique_values.add(tuple(val))
                else:
                    unique_values.add(str(val))
            if len(unique_values) > 1:
                changes_detected += len(unique_values) - 1

        # Current infrastructure (from latest scan)
        latest_collector = scans[-1].collector_results if scans else {}
        current = {
            "registrar": latest_collector.get("whois", {}).get("registrar", "N/A"),
            "ip_addresses": str(latest_collector.get("ip_information", {}).get("ipv4", [])),
            "certificate_issuer": latest_collector.get("ssl_certificate", {}).get("certificate_issuer", "N/A"),
            "asn": latest_collector.get("geographic_location", {}).get("asn", "N/A"),
        }

        return InfrastructureReport(
            domain=domain,
            generated_at=now,
            infrastructure_items=infra_items,
            changes_detected=changes_detected,
            current_infrastructure=current,
        )

    def generate_campaign_report(
        self,
        campaigns: List[CampaignCluster],
    ) -> CampaignReport:
        """Generate a campaign report."""
        now = datetime.now(timezone.utc).isoformat()

        high_confidence = [c for c in campaigns if c.confidence >= 0.7]
        all_domains = set()
        for c in campaigns:
            all_domains.update(c.domains)

        infra_summary: Dict[str, int] = {}
        for c in campaigns:
            for etype, entities in c.shared_infrastructure.items():
                infra_summary[etype] = infra_summary.get(etype, 0) + len(entities)

        return CampaignReport(
            generated_at=now,
            total_campaigns=len(campaigns),
            high_confidence_campaigns=len(high_confidence),
            affected_domain_count=len(all_domains),
            campaigns=[c.to_dict() for c in campaigns],
            shared_infrastructure_summary=infra_summary,
        )

    def generate_trust_evolution_report(
        self,
        domain: str,
    ) -> TrustEvolutionReport:
        """Generate a trust evolution report for a domain."""
        if not self.scan_store:
            return TrustEvolutionReport(domain=domain)

        scans = self.scan_store.get_scans_for_domain(domain, limit=100)
        scans_sorted = sorted(scans, key=lambda s: s.scan_timestamp)
        now = datetime.now(timezone.utc).isoformat()

        trust_scores = [s.trust_score for s in scans_sorted]

        if len(trust_scores) < 2:
            return TrustEvolutionReport(
                domain=domain,
                generated_at=now,
                trust_scores=trust_scores,
                narrative=f"Insufficient data for {domain}.",
            )

        # Trend analysis
        first_half = trust_scores[:len(trust_scores)//2]
        second_half = trust_scores[len(trust_scores)//2:]
        avg_first = sum(first_half) / max(len(first_half), 1)
        avg_second = sum(second_half) / max(len(second_half), 1)

        if avg_second > avg_first + 5:
            trend = "improving"
        elif avg_second < avg_first - 5:
            trend = "declining"
        else:
            trend = "stable"

        # Significant changes
        sig_changes = sum(1 for i in range(1, len(trust_scores)) if abs(trust_scores[i] - trust_scores[i-1]) > 10)

        # Volatility
        volatility = 0.0
        if len(trust_scores) > 2:
            import statistics
            try:
                volatility = statistics.stdev(trust_scores)
            except statistics.StatisticsError:
                pass

        # Narrative
        if trend == "improving":
            narrative = f"Trust in {domain} has been improving, rising from {trust_scores[0]:.1f} to {trust_scores[-1]:.1f}."
        elif trend == "declining":
            narrative = f"Trust in {domain} has been declining, dropping from {trust_scores[0]:.1f} to {trust_scores[-1]:.1f}."
        else:
            narrative = f"Trust in {domain} has remained stable around {sum(trust_scores)/len(trust_scores):.1f}."

        if sig_changes > 0:
            narrative += f" {sig_changes} significant change(s) detected."
        if volatility > 10:
            narrative += " Trust scores show high volatility."

        return TrustEvolutionReport(
            domain=domain,
            generated_at=now,
            trust_scores=trust_scores,
            score_range={"min": min(trust_scores), "max": max(trust_scores)},
            volatility=round(volatility, 2),
            trend=trend,
            significant_changes=sig_changes,
            narrative=narrative,
        )

    def generate_risk_evolution_report(
        self,
        domain: str,
    ) -> RiskEvolutionReport:
        """Generate a risk evolution report for a domain."""
        if not self.scan_store:
            return RiskEvolutionReport(domain=domain)

        scans = self.scan_store.get_scans_for_domain(domain, limit=100)
        scans_sorted = sorted(scans, key=lambda s: s.scan_timestamp)
        now = datetime.now(timezone.utc).isoformat()

        risk_scores = [s.risk_score for s in scans_sorted]

        if len(risk_scores) < 2:
            return RiskEvolutionReport(
                domain=domain,
                generated_at=now,
                risk_scores=risk_scores,
                narrative=f"Insufficient risk data for {domain}.",
            )

        trend = "stable"
        if risk_scores[-1] > risk_scores[0] + 10:
            trend = "increasing"
        elif risk_scores[-1] < risk_scores[0] - 10:
            trend = "decreasing"

        risk_factors: List[str] = []
        latest = scans_sorted[-1]
        collector = latest.collector_results

        ti = collector.get("threat_intel", {})
        if ti.get("virustotal_malicious", 0):
            risk_factors.append(f"Flagged by {ti['virustotal_malicious']} VirusTotal engines")
        if ti.get("gsb_unsafe"):
            risk_factors.append("Flagged by Google Safe Browsing")
        if ti.get("abuseipdb_confidence", 0) >= 50:
            risk_factors.append(f"AbuseIPDB confidence: {ti['abuseipdb_confidence']}%")

        whois = collector.get("whois", {})
        age = whois.get("domain_age_days", 0)
        if age and age < 90:
            risk_factors.append(f"Young domain ({age} days)")

        if trend == "increasing":
            narrative = f"Risk profile for {domain} is increasing, reaching {risk_scores[-1]:.1f}."
        elif trend == "decreasing":
            narrative = f"Risk profile for {domain} is decreasing, now at {risk_scores[-1]:.1f}."
        else:
            narrative = f"Risk profile for {domain} is stable around {sum(risk_scores)/len(risk_scores):.1f}."

        if risk_factors:
            narrative += " Current risk factors: " + "; ".join(risk_factors)

        return RiskEvolutionReport(
            domain=domain,
            generated_at=now,
            risk_scores=risk_scores,
            peak_risk=max(risk_scores),
            current_risk=risk_scores[-1],
            risk_trend=trend,
            risk_factors_summary=risk_factors,
            narrative=narrative,
        )

    def generate_knowledge_graph_summary(
        self,
        graph: KnowledgeGraphEngine,
    ) -> KnowledgeGraphSummary:
        """Generate a summary of the knowledge graph."""
        now = datetime.now(timezone.utc).isoformat()

        entities = graph.get_all_entities()
        relations = graph.get_all_relations()

        # Entity type counts
        entity_types: Dict[str, int] = {}
        for e in entities:
            et = e.entity_type.value
            entity_types[et] = entity_types.get(et, 0) + 1

        # Relation type counts
        relation_types: Dict[str, int] = {}
        for r in relations:
            rt = r.relation_type.value
            relation_types[rt] = relation_types.get(rt, 0) + 1

        # Top connected entities (by relation count)
        connection_counts: Dict[str, int] = {}
        for r in relations:
            connection_counts[r.source_id] = connection_counts.get(r.source_id, 0) + 1
            connection_counts[r.target_id] = connection_counts.get(r.target_id, 0) + 1

        top_entities = sorted(
            [(eid, count) for eid, count in connection_counts.items()],
            key=lambda x: x[1],
            reverse=True,
        )[:10]

        top_connected = []
        for eid, count in top_entities:
            entity = graph.get_entity(eid)
            if entity:
                top_connected.append({
                    "id": eid,
                    "name": entity.name[:40],
                    "type": entity.entity_type.value,
                    "connections": count,
                })

        return KnowledgeGraphSummary(
            generated_at=now,
            entity_count=len(entities),
            relation_count=len(relations),
            entity_type_counts=entity_types,
            relation_type_counts=relation_types,
            top_connected_entities=top_connected,
        )

    def generate_change_summary(
        self,
        changes: List[ChangeEvent],
    ) -> ChangeSummary:
        """Generate a summary of detected changes."""
        now = datetime.now(timezone.utc).isoformat()

        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        type_counts: Dict[str, int] = {}

        for c in changes:
            sev = c.severity.value
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

            ct = c.change_type.value
            type_counts[ct] = type_counts.get(ct, 0) + 1

        return ChangeSummary(
            generated_at=now,
            total_changes=len(changes),
            critical_changes=severity_counts.get("critical", 0),
            high_changes=severity_counts.get("high", 0),
            medium_changes=severity_counts.get("medium", 0),
            low_changes=severity_counts.get("low", 0),
            changes_by_type=type_counts,
            latest_changes=[c.to_dict() for c in changes[:20]],
        )
