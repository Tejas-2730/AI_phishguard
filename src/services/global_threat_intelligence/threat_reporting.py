"""
PhishGuard AI – Threat Reporting
==================================
Part 15: Enterprise-grade threat intelligence reporting.

Generates:
  - Threat Intelligence Report
  - Campaign Report
  - Threat Actor Report
  - Infrastructure Report
  - Cluster Report
  - Attack Lifecycle Report
  - Executive Report
  - SOC Investigation Report
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.services.global_threat_intelligence.global_intelligence_graph import (
    GlobalIntelligenceGraph,
    GlobalEntityType,
)
from src.services.global_threat_intelligence.threat_actor_model import ThreatActor, ThreatActorEngine
from src.services.global_threat_intelligence.threat_clustering import ThreatCluster, ThreatClusteringEngine
from src.services.global_threat_intelligence.infrastructure_fingerprinting import (
    InfrastructureFingerprintEngine,
    InfrastructureFingerprint,
)
from src.services.global_threat_intelligence.attack_lifecycle import AttackLifecycleEngine, AttackLifecycle
from src.services.global_threat_intelligence.recommendation_engine import (
    IntelligenceRecommendationEngine,
    IntelligenceRecommendation,
    RecommendationAction,
    RecommendationPriority,
)

logger = logging.getLogger(__name__)


@dataclass
class ThreatIntelligenceReport:
    """Comprehensive threat intelligence report."""
    title: str = ""
    report_type: str = "threat_intelligence"
    generated_at: str = ""
    summary: str = ""
    key_findings: List[str] = field(default_factory=list)
    sections: Dict[str, Any] = field(default_factory=dict)
    recommendations: List[str] = field(default_factory=list)
    indicators: Dict[str, List[str]] = field(default_factory=dict)
    confidence: str = "medium"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ExecutiveReport:
    """Executive-level threat intelligence summary."""
    title: str = ""
    report_type: str = "executive"
    generated_at: str = ""
    threat_landscape: str = ""
    critical_findings: List[str] = field(default_factory=list)
    risk_summary: Dict[str, Any] = field(default_factory=dict)
    recommendations: List[str] = field(default_factory=list)
    metrics: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SOCInvestigationReport:
    """SOC-focused investigation report."""
    title: str = ""
    report_type: str = "soc_investigation"
    generated_at: str = ""
    priority: str = "low"
    description: str = ""
    iocs: Dict[str, List[str]] = field(default_factory=dict)
    ttps: List[str] = field(default_factory=list)
    kill_chain: Dict[str, Any] = field(default_factory=dict)
    recommended_actions: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class ThreatReportingEngine:
    """
    Generates enterprise-grade threat intelligence reports.

    Transforms all Phase 9 data into structured, human-readable
    and machine-parseable reports for different audiences.
    """

    def __init__(
        self,
        global_graph: Optional[GlobalIntelligenceGraph] = None,
        actor_engine: Optional[ThreatActorEngine] = None,
        cluster_engine: Optional[ThreatClusteringEngine] = None,
        fingerprint_engine: Optional[InfrastructureFingerprintEngine] = None,
        lifecycle_engine: Optional[AttackLifecycleEngine] = None,
        recommendation_engine: Optional[IntelligenceRecommendationEngine] = None,
    ) -> None:
        self.global_graph = global_graph or GlobalIntelligenceGraph()
        self.actor_engine = actor_engine or ThreatActorEngine(self.global_graph)
        self.cluster_engine = cluster_engine or ThreatClusteringEngine(self.global_graph)
        self.fingerprint_engine = fingerprint_engine or InfrastructureFingerprintEngine()
        self.lifecycle_engine = lifecycle_engine or AttackLifecycleEngine()
        self.recommendation_engine = recommendation_engine or IntelligenceRecommendationEngine()

    def generate_threat_intelligence_report(self) -> ThreatIntelligenceReport:
        """Generate a comprehensive threat intelligence report."""
        now = datetime.now(timezone.utc).isoformat()
        actors = self.actor_engine.get_all_actors()
        clusters = self.cluster_engine.get_all_clusters()
        fingerprints = self.fingerprint_engine.get_all_fingerprints()

        return ThreatIntelligenceReport(
            title="PhishGuard Threat Intelligence Report",
            generated_at=now,
            summary=f"Identified {len(actors)} threat actors, {len(clusters)} clusters, "
                    f"{len(fingerprints)} infrastructure fingerprints",
            key_findings=[
                f"{len(actors)} emergent threat actors identified",
                f"{len(clusters)} infrastructure clusters detected",
                f"{self.global_graph.size()} entities in global intelligence graph",
                f"{self.global_graph.relation_count()} relationships mapped",
            ],
            sections={
                "threat_actors": [a.to_dict() for a in actors[:10]],
                "clusters": [c.to_dict() for c in clusters[:10]],
                "infrastructure": {
                    "fingerprints": len(fingerprints),
                    "unique_ips": len(self.global_graph.get_entities_by_type(GlobalEntityType.IPV4)),
                    "registrars": len(self.global_graph.get_entities_by_type(GlobalEntityType.REGISTRAR)),
                },
            },
            recommendations=[
                f"Investigate {len(actors)} identified threat actors",
                f"Review {len([c for c in clusters if c.risk_score > 70])} high-risk clusters",
                "Update blocklists with new infrastructure indicators",
            ],
            indicators={
                "domains": [e.name for e in self.global_graph.get_entities_by_type(GlobalEntityType.DOMAIN)[:50]],
                "ips": [e.name for e in self.global_graph.get_entities_by_type(GlobalEntityType.IPV4)[:50]],
                "actors": [a.name for a in actors[:20]],
            },
            confidence="high" if len(actors) > 0 else "low",
        )

    def generate_campaign_report(self) -> ThreatIntelligenceReport:
        """Generate a campaign-focused report."""
        now = datetime.now(timezone.utc).isoformat()
        clusters = self.cluster_engine.get_all_clusters()
        high_risk = [c for c in clusters if c.risk_score > 50]

        return ThreatIntelligenceReport(
            title="Campaign Intelligence Report",
            report_type="campaign",
            generated_at=now,
            summary=f"{len(clusters)} campaigns detected, {len(high_risk)} high-risk",
            key_findings=[
                f"{len(high_risk)} high-risk campaigns require immediate attention",
                f"Most common cluster type: {self._most_common_cluster_type(clusters)}",
            ],
            sections={
                "high_risk_campaigns": [c.to_dict() for c in high_risk[:10]],
                "full_campaign_list": [c.to_dict() for c in clusters],
            },
            recommendations=[
                "Block all domains associated with high-risk clusters",
                "Monitor campaign evolution for infrastructure changes",
                "Share indicators with threat intelligence sharing groups",
            ],
        )

    def generate_threat_actor_report(self) -> ThreatIntelligenceReport:
        """Generate a threat actor-focused report."""
        now = datetime.now(timezone.utc).isoformat()
        actors = self.actor_engine.get_all_actors()
        return ThreatIntelligenceReport(
            title="Threat Actor Intelligence Report",
            report_type="threat_actor",
            generated_at=now,
            summary=f"{len(actors)} threat actors identified",
            key_findings=[
                f"Actors control {sum(len(a.observed_domains) for a in actors)} domains",
                f"{len([a for a in actors if a.risk_rating == 'critical'])} critical-risk actors",
            ],
            sections={"actors": [a.to_dict() for a in actors]},
            recommendations=["Monitor all identified threat actors for new infrastructure"],
        )

    def generate_infrastructure_report(self) -> ThreatIntelligenceReport:
        """Generate infrastructure-focused report."""
        now = datetime.now(timezone.utc).isoformat()
        ips = self.global_graph.get_entities_by_type(GlobalEntityType.IPV4)
        registrars = self.global_graph.get_entities_by_type(GlobalEntityType.REGISTRAR)
        certificates = self.global_graph.get_entities_by_type(GlobalEntityType.CERTIFICATE)
        fingerprints = self.fingerprint_engine.get_all_fingerprints()

        return ThreatIntelligenceReport(
            title="Infrastructure Intelligence Report",
            report_type="infrastructure",
            generated_at=now,
            summary=f"Tracking {len(ips)} IPs, {len(registrars)} registrars, "
                    f"{len(certificates)} certificates, {len(fingerprints)} fingerprints",
            key_findings=[
                f"{len(fingerprints)} unique infrastructure fingerprints",
                f"Fingerprint reuse count: {sum(f.reuse_count for f in fingerprints)}",
            ],
            sections={
                "ips": [i.to_dict() for i in ips[:50]],
                "registrars": [r.to_dict() for r in registrars[:20]],
                "fingerprints": [f.to_dict() for f in fingerprints[:20]],
            },
        )

    def generate_executive_report(self) -> ExecutiveReport:
        """Generate executive-level report."""
        now = datetime.now(timezone.utc).isoformat()
        actors = self.actor_engine.get_all_actors()
        clusters = self.cluster_engine.get_all_clusters()

        critical_actors = [a for a in actors if a.risk_rating == "critical"]
        high_risk_clusters = [c for c in clusters if c.risk_score > 70]

        return ExecutiveReport(
            title="PhishGuard Executive Threat Summary",
            generated_at=now,
            threat_landscape=f"Current threat landscape: {len(critical_actors)} critical actors, "
                            f"{len(high_risk_clusters)} high-risk clusters",
            critical_findings=[
                f"Active threat actors: {len(actors)}",
                f"High-risk campaigns: {len(high_risk_clusters)}",
                f"Infrastructure fingerprints: {self.fingerprint_engine.get_fingerprint_count()}",
                f"Entities in global graph: {self.global_graph.size()}",
            ],
            risk_summary={
                "actor_risk": {
                    "critical": len([a for a in actors if a.risk_rating == "critical"]),
                    "high": len([a for a in actors if a.risk_rating == "high"]),
                    "medium": len([a for a in actors if a.risk_rating == "medium"]),
                },
                "cluster_risk": {
                    "high": len(high_risk_clusters),
                    "total": len(clusters),
                },
            },
            recommendations=[
                "Prioritize response to critical-threat actors",
                "Investigate high-risk infrastructure clusters",
                "Update defense systems with new IOCs",
            ],
            metrics={
                "total_domains": len(self.global_graph.get_entities_by_type(GlobalEntityType.DOMAIN)),
                "total_ips": len(self.global_graph.get_entities_by_type(GlobalEntityType.IPV4)),
                "total_actors": len(actors),
                "total_clusters": len(clusters),
                "total_fingerprints": self.fingerprint_engine.get_fingerprint_count(),
            },
        )

    def generate_soc_report(self, domain: str) -> SOCInvestigationReport:
        """Generate SOC-focused investigation report for a domain."""
        now = datetime.now(timezone.utc).isoformat()
        actors = self.actor_engine.get_actors_for_domain(domain)
        clusters = self.cluster_engine.get_all_clusters()

        # Find relevant clusters
        domain_clusters = []
        for c in clusters:
            for m in c.members:
                if m.name == domain:
                    domain_clusters.append(c)
                    break

        lifecycle = self.lifecycle_engine.get_lifecycle(domain)
        recs = self.recommendation_engine.get_recommendations(domain)

        return SOCInvestigationReport(
            title=f"SOC Investigation: {domain}",
            priority="high" if actors or domain_clusters else "medium",
            generated_at=now,
            description=f"Investigation report for {domain}. "
                        f"Associated with {len(actors)} threat actor(s), "
                        f"{len(domain_clusters)} cluster(s).",
            iocs={
                "domains": [domain],
                "threat_actors": [a.name for a in actors],
                "clusters": [c.cluster_type for c in domain_clusters],
            },
            ttps=["Phishing (T1566)", "Infrastructure Acquisition (T1583)"] if lifecycle else [],
            kill_chain={
                "current_stage": lifecycle.current_stage.value if lifecycle else "unknown",
                "stage_count": lifecycle.stage_count if lifecycle else 0,
            },
            recommended_actions=[r.reason for r in recs[:5]] if recs else ["No action required"],
            references=[
                f"MITRE ATT&CK: T1566 - Phishing",
                f"CAPEC-98: Phishing",
            ],
        )

    @staticmethod
    def _most_common_cluster_type(clusters: List[ThreatCluster]) -> str:
        if not clusters:
            return "none"
        type_counts: Dict[str, int] = {}
        for c in clusters:
            type_counts[c.cluster_type] = type_counts.get(c.cluster_type, 0) + 1
        return max(type_counts, key=type_counts.get)
