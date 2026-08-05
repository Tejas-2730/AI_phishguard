"""
PhishGuard AI – SOC Reporting
===============================
Part 13: Generate enterprise-ready reports.

Reports: SOC Daily, IOC, Incident, Threat Hunting, Case,
Executive Summary, Technical, Campaign Intel, Actor Intel,
MITRE ATT&CK Coverage.

Export: JSON, CSV.
"""

from __future__ import annotations

import csv
import io
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.ioc_repository import IOCRepository, IOCType, IOCSeverity
from src.services.enterprise_soc.case_management import CaseManagementEngine, CaseStatus
from src.services.enterprise_soc.alert_engine import AlertEngine, AlertPriority

logger = logging.getLogger(__name__)


class ExportFormat(str, Enum):
    JSON = "json"
    CSV = "csv"
    DICT = "dict"
    PLAIN = "plain"


@dataclass
class SOCDailyReport:
    """SOC Daily Report — summary of operations over the last 24 hours."""
    generated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    period: str = "24h"
    new_alerts: int = 0
    resolved_alerts: int = 0
    new_cases: int = 0
    active_cases: int = 0
    resolved_cases: int = 0
    new_iocs: int = 0
    total_iocs: int = 0
    top_priority_alerts: List[Dict[str, Any]] = field(default_factory=list)
    critical_domains: List[str] = field(default_factory=list)
    key_findings: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "report_type": "SOC Daily Report",
            "generated_at": self.generated_at,
            "period": self.period,
            "summary": {
                "new_alerts": self.new_alerts,
                "resolved_alerts": self.resolved_alerts,
                "new_cases": self.new_cases,
                "active_cases": self.active_cases,
                "resolved_cases": self.resolved_cases,
                "new_iocs": self.new_iocs,
                "total_iocs": self.total_iocs,
            },
            "top_priority_alerts": self.top_priority_alerts[:10],
            "critical_domains": self.critical_domains[:20],
            "key_findings": self.key_findings,
            "recommendations": self.recommendations,
        }


@dataclass
class IOCReport:
    """IOC Intelligence Report."""
    generated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    total_iocs: int = 0
    by_type: Dict[str, int] = field(default_factory=dict)
    by_severity: Dict[str, int] = field(default_factory=dict)
    critical_iocs: List[Dict[str, Any]] = field(default_factory=list)
    recent_iocs: List[Dict[str, Any]] = field(default_factory=list)
    top_campaigns: List[str] = field(default_factory=list)
    top_actors: List[str] = field(default_factory=list)
    confidence_distribution: Dict[str, int] = field(default_factory=dict)
    freshness_summary: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "report_type": "IOC Intelligence Report",
            "generated_at": self.generated_at,
            "total_iocs": self.total_iocs,
            "by_type": self.by_type,
            "by_severity": self.by_severity,
            "critical_iocs": self.critical_iocs[:20],
            "recent_iocs": self.recent_iocs[:20],
            "top_campaigns": self.top_campaigns[:10],
            "top_actors": self.top_actors[:10],
            "confidence_distribution": self.confidence_distribution,
            "freshness_summary": self.freshness_summary,
        }


@dataclass
class IncidentReport:
    """Incident Investigation Report."""
    generated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    incident_id: str = ""
    title: str = ""
    severity: str = ""
    status: str = ""
    domains_affected: List[str] = field(default_factory=list)
    iocs_involved: List[str] = field(default_factory=list)
    threat_actors: List[str] = field(default_factory=list)
    campaigns: List[str] = field(default_factory=list)
    timeline: List[Dict[str, Any]] = field(default_factory=list)
    evidence_summary: List[str] = field(default_factory=list)
    actions_taken: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "report_type": "Incident Report",
            "generated_at": self.generated_at,
            "incident_id": self.incident_id,
            "title": self.title,
            "severity": self.severity,
            "status": self.status,
            "domains_affected": self.domains_affected,
            "iocs_involved": self.iocs_involved[:20],
            "threat_actors": self.threat_actors,
            "campaigns": self.campaigns,
            "timeline": self.timeline[:20],
            "evidence_summary": self.evidence_summary,
            "actions_taken": self.actions_taken,
            "recommendations": self.recommendations,
        }


@dataclass
class ThreatHuntingReport:
    """Threat Hunting Activity Report."""
    generated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    total_hunts: int = 0
    active_hunts: int = 0
    recent_findings: List[Dict[str, Any]] = field(default_factory=list)
    top_hunt_types: Dict[str, int] = field(default_factory=dict)
    iocs_discovered: int = 0
    campaigns_discovered: int = 0
    coverage_gaps: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "report_type": "Threat Hunting Report",
            "generated_at": self.generated_at,
            "total_hunts": self.total_hunts,
            "active_hunts": self.active_hunts,
            "recent_findings": self.recent_findings[:20],
            "top_hunt_types": self.top_hunt_types,
            "iocs_discovered": self.iocs_discovered,
            "campaigns_discovered": self.campaigns_discovered,
            "coverage_gaps": self.coverage_gaps,
        }


@dataclass
class CaseReport:
    """Case Investigation Report."""
    generated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    total_cases: int = 0
    open_cases: int = 0
    avg_resolution_time_hours: float = 0.0
    cases_by_priority: Dict[str, int] = field(default_factory=dict)
    cases_by_analyst: Dict[str, int] = field(default_factory=dict)
    recent_cases: List[Dict[str, Any]] = field(default_factory=list)
    aging_cases: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "report_type": "Case Investigation Report",
            "generated_at": self.generated_at,
            "total_cases": self.total_cases,
            "open_cases": self.open_cases,
            "avg_resolution_time_hours": round(self.avg_resolution_time_hours, 1),
            "cases_by_priority": self.cases_by_priority,
            "cases_by_analyst": self.cases_by_analyst,
            "recent_cases": self.recent_cases[:20],
            "aging_cases": self.aging_cases[:10],
        }


@dataclass
class ExecutiveSummary:
    """Executive-level threat intelligence summary."""
    generated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    overall_risk_level: str = "low"
    active_threat_actors: int = 0
    active_campaigns: int = 0
    critical_domains: List[Dict[str, Any]] = field(default_factory=list)
    key_findings: List[str] = field(default_factory=list)
    trends: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    metrics_summary: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "report_type": "Executive Summary",
            "generated_at": self.generated_at,
            "overall_risk_level": self.overall_risk_level,
            "active_threat_actors": self.active_threat_actors,
            "active_campaigns": self.active_campaigns,
            "critical_domains": self.critical_domains[:10],
            "key_findings": self.key_findings,
            "trends": self.trends,
            "recommendations": self.recommendations,
            "metrics_summary": self.metrics_summary,
        }


@dataclass
class TechnicalReport:
    """Technical threat intelligence report."""
    generated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    domain: str = ""
    findings: List[Dict[str, Any]] = field(default_factory=list)
    raw_evidence: List[Dict[str, Any]] = field(default_factory=list)
    technical_indicators: List[str] = field(default_factory=list)
    infrastructure_details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "report_type": "Technical Report",
            "generated_at": self.generated_at,
            "domain": self.domain,
            "findings": self.findings,
            "technical_indicators": self.technical_indicators[:30],
        }


@dataclass
class CampaignIntelReport:
    """Campaign Intelligence Report."""
    generated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    campaign_id: str = ""
    campaign_name: str = ""
    confidence: float = 0.0
    domains_affected: List[str] = field(default_factory=list)
    infrastructure: List[Dict[str, Any]] = field(default_factory=list)
    iocs: List[str] = field(default_factory=list)
    threat_actors: List[str] = field(default_factory=list)
    timeline: List[Dict[str, Any]] = field(default_factory=list)
    attack_techniques: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "report_type": "Campaign Intelligence Report",
            "generated_at": self.generated_at,
            "campaign_id": self.campaign_id,
            "campaign_name": self.campaign_name,
            "confidence": round(self.confidence, 3),
            "domains_affected": self.domains_affected[:20],
            "iocs": self.iocs[:30],
            "threat_actors": self.threat_actors,
            "attack_techniques": self.attack_techniques,
        }


@dataclass
class ActorIntelReport:
    """Threat Actor Intelligence Report."""
    generated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    actor_id: str = ""
    actor_name: str = ""
    confidence: float = 0.0
    risk_rating: str = ""
    aliases: List[str] = field(default_factory=list)
    motivation: str = ""
    known_campaigns: List[str] = field(default_factory=list)
    known_infrastructure: List[Dict[str, Any]] = field(default_factory=list)
    observed_domains: List[str] = field(default_factory=list)
    techniques: List[str] = field(default_factory=list)
    timeline: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "report_type": "Threat Actor Intelligence Report",
            "generated_at": self.generated_at,
            "actor_id": self.actor_id,
            "actor_name": self.actor_name,
            "confidence": round(self.confidence, 3),
            "risk_rating": self.risk_rating,
            "aliases": self.aliases,
            "known_campaigns": self.known_campaigns,
            "known_infrastructure": self.known_infrastructure[:10],
            "observed_domains": self.observed_domains[:20],
            "techniques": self.techniques,
        }


@dataclass
class MITRECoverageReport:
    """MITRE ATT&CK Coverage Report."""
    generated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    total_techniques: int = 0
    observed_techniques: int = 0
    coverage_percent: float = 0.0
    by_tactic: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    coverage_gaps: List[str] = field(default_factory=list)
    top_techniques: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "report_type": "MITRE ATT&CK Coverage Report",
            "generated_at": self.generated_at,
            "total_techniques": self.total_techniques,
            "observed_techniques": self.observed_techniques,
            "coverage_percent": round(self.coverage_percent, 1),
            "by_tactic": self.by_tactic,
            "coverage_gaps": self.coverage_gaps,
            "top_techniques": self.top_techniques[:15],
        }


class SOCReportingEngine:
    """
    SOC Reporting Engine — generates enterprise-ready reports.

    Supports JSON and CSV export formats for all report types.
    """

    def __init__(self) -> None:
        self._report_history: List[str] = []

    # ── Report Generation ──────────────────────────────────────────

    def generate_daily_report(
        self,
        alert_engine: Optional[AlertEngine] = None,
        case_engine: Optional[CaseManagementEngine] = None,
        ioc_repo: Optional[IOCRepository] = None,
    ) -> SOCDailyReport:
        """Generate SOC Daily Report."""
        report = SOCDailyReport()
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(hours=24)

        if alert_engine:
            recent = alert_engine.get_recent_alerts(24)
            report.new_alerts = len(recent)
            from src.services.enterprise_soc.alert_engine import AlertSource, AlertPriority
            if hasattr(alert_engine, '_alerts'):
                all_alerts = list(alert_engine._alerts.values())
                report.resolved_alerts = sum(
                    1 for a in all_alerts
                    if a.status in ("resolved", "dismissed")
                    and a.resolved_at
                    and datetime.fromisoformat(a.resolved_at) >= cutoff
                )
            report.top_priority_alerts = [
                {"id": a.id, "title": a.title, "priority": a.priority.value, "domain": a.domain}
                for a in recent if a.priority in (AlertPriority.HIGH, AlertPriority.CRITICAL)
            ][:10]

        if case_engine:
            cases = case_engine.list_cases()
            report.new_cases = sum(1 for c in cases if datetime.fromisoformat(c.created_at) >= cutoff)
            report.active_cases = sum(1 for c in cases if c.status not in (CaseStatus.CLOSED, CaseStatus.ARCHIVED))
            report.resolved_cases = sum(1 for c in cases if c.status == CaseStatus.CLOSED
                                         and c.closed_at and datetime.fromisoformat(c.closed_at) >= cutoff)
            report.critical_domains = list(set(d for c in cases if c.priority.value == "critical" for d in c.domains))[:20]

        if ioc_repo:
            report.total_iocs = len(ioc_repo.get_all_iocs())
            report.new_iocs = len(ioc_repo.get_recent_iocs(24))

        self._report_history.append("SOC Daily Report")
        return report

    def generate_ioc_report(self, ioc_repo: IOCRepository) -> IOCReport:
        report = IOCReport(
            total_iocs=len(ioc_repo.get_all_iocs()),
            by_type=ioc_repo.get_ioc_count(),
            by_severity=ioc_repo.get_severity_counts(),
            critical_iocs=[ioc.to_dict() for ioc in ioc_repo.get_all_iocs()
                           if ioc.severity == IOCSeverity.CRITICAL][:20],
            recent_iocs=[ioc.to_dict() for ioc in ioc_repo.get_recent_iocs(24)][:20],
            confidence_distribution={
                "0.0-0.3": sum(1 for i in ioc_repo.get_all_iocs() if i.confidence < 0.3),
                "0.3-0.6": sum(1 for i in ioc_repo.get_all_iocs() if 0.3 <= i.confidence < 0.6),
                "0.6-0.8": sum(1 for i in ioc_repo.get_all_iocs() if 0.6 <= i.confidence < 0.8),
                "0.8-1.0": sum(1 for i in ioc_repo.get_all_iocs() if i.confidence >= 0.8),
            },
            freshness_summary={
                "<24h": len(ioc_repo.get_recent_iocs(24)),
                "24-72h": len(ioc_repo.get_recent_iocs(72)) - len(ioc_repo.get_recent_iocs(24)),
                ">72h": len(ioc_repo.get_all_iocs()) - len(ioc_repo.get_recent_iocs(72)),
            },
        )
        self._report_history.append("IOC Report")
        return report

    def generate_executive_summary(self, **kwargs) -> ExecutiveSummary:
        return ExecutiveSummary(**kwargs)

    # ── Export ─────────────────────────────────────────────────────

    def export_report(self, report: Any, format: ExportFormat = ExportFormat.JSON) -> str:
        """Export a report in the specified format."""
        if isinstance(report, SOCDailyReport):
            data = report.to_dict()
        elif hasattr(report, 'to_dict'):
            data = report.to_dict()
        else:
            data = {"error": "Unknown report type"}

        if format == ExportFormat.JSON:
            return json.dumps(data, indent=2, default=str)

        elif format == ExportFormat.CSV:
            output = io.StringIO()
            writer = csv.writer(output)
            self._flatten_to_csv(data, writer)
            return output.getvalue()

        elif format == ExportFormat.PLAIN:
            return self._to_plain_text(data)

        return json.dumps(data, default=str)

    def get_report_history(self) -> List[str]:
        return self._report_history

    # ── Internal ───────────────────────────────────────────────────

    def _flatten_to_csv(self, data: Dict[str, Any], writer: Any, prefix: str = "") -> None:
        """Flatten nested dict to CSV rows."""
        for key, value in data.items():
            full_key = f"{prefix}.{key}" if prefix else key
            if isinstance(value, dict):
                self._flatten_to_csv(value, writer, full_key)
            elif isinstance(value, list):
                writer.writerow([full_key, json.dumps(value, default=str)])
            else:
                writer.writerow([full_key, str(value)])

    def _to_plain_text(self, data: Dict[str, Any], indent: int = 0) -> str:
        """Convert report dict to plain text."""
        lines = []
        prefix = "  " * indent
        for key, value in data.items():
            if isinstance(value, dict):
                lines.append(f"{prefix}{key}:")
                lines.append(self._to_plain_text(value, indent + 1))
            elif isinstance(value, list):
                lines.append(f"{prefix}{key}:")
                for item in value[:5]:
                    if isinstance(item, dict):
                        lines.append(f"{prefix}  - {item.get('title', item.get('name', str(item)))}")
                    else:
                        lines.append(f"{prefix}  - {item}")
                if len(value) > 5:
                    lines.append(f"{prefix}  ... and {len(value) - 5} more")
            else:
                lines.append(f"{prefix}{key}: {value}")
        return "\n".join(lines)
