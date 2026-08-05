"""
PhishGuard AI – Campaign Engine Models
========================================
Phase 14: Data models for the AI Threat Campaign & Correlation Engine.

Defines ThreatCampaign, CampaignIncident, InfrastructureCluster,
ThreatActorAttribution, and supporting types for campaign-centric analysis.

Reuses existing models: AnalystReport, InvestigationReport, IOCEntry.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class CampaignStatus(str, Enum):
    """Lifecycle status of a threat campaign."""
    IDENTIFIED = "identified"
    ACTIVE = "active"
    MONITORING = "monitoring"
    CONTAINED = "contained"
    CLOSED = "closed"


class CorrelationMethod(str, Enum):
    """Method used to correlate incidents into a campaign."""
    IOC_SHARED = "ioc_shared"
    INFRASTRUCTURE_SHARED = "infrastructure_shared"
    TTP_SHARED = "ttp_shared"
    VICTIM_SHARED = "victim_shared"
    ACTOR_ATTRIBUTED = "actor_attributed"
    TIMELINE_OVERLAP = "timeline_overlap"
    ML_CLUSTER = "ml_cluster"
    MANUAL = "manual"


class ClusterScore(str, Enum):
    """Confidence score for infrastructure clusters."""
    VERY_HIGH = "very_high"       # 0.9+
    HIGH = "high"                  # 0.7-0.9
    MEDIUM = "medium"              # 0.5-0.7
    LOW = "low"                    # 0.3-0.5
    VERY_LOW = "very_low"          # < 0.3


class AttributionConfidence(str, Enum):
    """Confidence level for threat actor attribution."""
    CONFIRMED = "confirmed"        # 0.95+
    HIGH = "high"                  # 0.8-0.95
    MODERATE = "moderate"          # 0.6-0.8
    LOW = "low"                    # 0.4-0.6
    SPECULATIVE = "speculative"    # < 0.4


# ── Campaign Incident Link ───────────────────────────────────────


@dataclass
class CampaignIncident:
    """
    A single incident linked to a campaign.

    Links an AnalystReport/InvestigationReport to a campaign
    with the correlation evidence and method.
    """
    incident_id: str = ""
    investigation_id: str = ""
    correlation_method: CorrelationMethod = CorrelationMethod.IOC_SHARED
    correlation_score: float = 0.0
    risk_score: float = 0.0
    root_cause: str = ""
    summary: str = ""
    created_at: str = ""
    ioc_overlap: List[str] = field(default_factory=list)
    ttp_overlap: List[str] = field(default_factory=list)
    victim_overlap: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "investigation_id": self.investigation_id,
            "correlation_method": self.correlation_method.value,
            "correlation_score": round(self.correlation_score, 3),
            "risk_score": round(self.risk_score, 1),
            "root_cause": self.root_cause,
            "summary": self.summary,
            "created_at": self.created_at,
            "ioc_overlap_count": len(self.ioc_overlap),
            "ttp_overlap_count": len(self.ttp_overlap),
            "victim_overlap_count": len(self.victim_overlap),
        }


# ── Infrastructure Cluster ───────────────────────────────────────


@dataclass
class InfrastructureCluster:
    """
    A cluster of shared infrastructure used across incidents.

    Groups shared IPs, ASNs, hosting providers, CDNs, SSL certs,
    DNS records, WHOIS data, and registrars.
    """
    cluster_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    label: str = ""
    description: str = ""

    shared_ips: List[str] = field(default_factory=list)
    shared_asns: List[str] = field(default_factory=list)
    shared_hosting: List[str] = field(default_factory=list)
    shared_cdns: List[str] = field(default_factory=list)
    shared_ssl_certs: List[str] = field(default_factory=list)
    shared_dns: List[str] = field(default_factory=list)
    shared_whois: Dict[str, Any] = field(default_factory=dict)
    shared_registrars: List[str] = field(default_factory=list)
    shared_cloud_accounts: List[str] = field(default_factory=list)

    incident_ids: List[str] = field(default_factory=list)
    total_iocs: int = 0
    cluster_score: ClusterScore = ClusterScore.MEDIUM
    confidence: float = 0.0
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    last_updated: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cluster_id": self.cluster_id,
            "label": self.label,
            "description": self.description,
            "shared_ip_count": len(self.shared_ips),
            "shared_asn_count": len(self.shared_asns),
            "shared_hosting_count": len(self.shared_hosting),
            "shared_cdn_count": len(self.shared_cdns),
            "shared_ssl_count": len(self.shared_ssl_certs),
            "shared_dns_count": len(self.shared_dns),
            "shared_registrar_count": len(self.shared_registrars),
            "shared_cloud_account_count": len(self.shared_cloud_accounts),
            "related_incidents": len(self.incident_ids),
            "total_iocs": self.total_iocs,
            "cluster_score": self.cluster_score.value,
            "confidence": round(self.confidence, 3),
            "created_at": self.created_at,
            "last_updated": self.last_updated,
        }


# ── Threat Actor Attribution ─────────────────────────────────────


@dataclass
class ThreatActorAttribution:
    """
    Threat actor attribution for a campaign.

    Includes estimated actor, malware family, toolset,
    and confidence levels for each attribution dimension.
    """
    actor_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    actor_name: str = ""
    actor_type: str = ""  # APT, cybercrime, hacktivist, insider, unknown
    campaign_family: str = ""
    malware_family: str = ""
    toolset: List[str] = field(default_factory=list)
    motivation: str = ""

    # Evidence dimensions
    infrastructure_reuse_score: float = 0.0
    behavior_similarity_score: float = 0.0
    ttp_similarity_score: float = 0.0
    geographic_indicators: List[str] = field(default_factory=list)
    language_indicators: List[str] = field(default_factory=list)
    historical_campaign_matches: List[str] = field(default_factory=list)

    overall_confidence: AttributionConfidence = AttributionConfidence.SPECULATIVE
    confidence_score: float = 0.0
    reasoning: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "actor_id": self.actor_id,
            "actor_name": self.actor_name,
            "actor_type": self.actor_type,
            "campaign_family": self.campaign_family,
            "malware_family": self.malware_family,
            "toolset": self.toolset,
            "motivation": self.motivation,
            "infrastructure_reuse_score": round(self.infrastructure_reuse_score, 3),
            "behavior_similarity_score": round(self.behavior_similarity_score, 3),
            "ttp_similarity_score": round(self.ttp_similarity_score, 3),
            "geographic_indicators": self.geographic_indicators,
            "language_indicators": self.language_indicators,
            "historical_matches": len(self.historical_campaign_matches),
            "overall_confidence": self.overall_confidence.value,
            "confidence_score": round(self.confidence_score, 3),
            "reasoning": self.reasoning,
        }


# ── Campaign Risk ────────────────────────────────────────────────


@dataclass
class CampaignRisk:
    """
    Risk assessment for a threat campaign.

    Multi-dimensional scoring across severity, confidence,
    reach, business, operational, financial, regulatory,
    and reputation risk.
    """
    campaign_id: str = ""
    severity: str = "medium"         # critical, high, medium, low
    confidence: float = 0.0
    reach_score: float = 0.0          # 0-100 — how far the campaign has spread
    business_risk: str = "medium"
    operational_risk: str = "medium"
    financial_risk: Dict[str, Any] = field(default_factory=lambda: {
        "estimated_loss_low": 0, "estimated_loss_high": 0, "currency": "USD",
    })
    regulatory_risk: List[str] = field(default_factory=list)
    reputation_risk: str = "low"
    likelihood: str = "medium"
    priority: str = "medium"
    overall_score: float = 0.0        # 0-100 composite
    reasoning: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "campaign_id": self.campaign_id,
            "severity": self.severity,
            "confidence": round(self.confidence, 3),
            "reach_score": round(self.reach_score, 1),
            "business_risk": self.business_risk,
            "operational_risk": self.operational_risk,
            "financial_risk": self.financial_risk,
            "regulatory_risk": self.regulatory_risk,
            "reputation_risk": self.reputation_risk,
            "likelihood": self.likelihood,
            "priority": self.priority,
            "overall_score": round(self.overall_score, 1),
            "reasoning": self.reasoning,
        }


# ── Campaign Timeline Event ──────────────────────────────────────


@dataclass
class CampaignTimelineEvent:
    """
    A single event in the campaign's chronological timeline.
    """
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    campaign_id: str = ""
    timestamp: str = ""
    event_type: str = ""   # infrastructure_registration, initial_access, execution,
                           # persistence, privilege_escalation, credential_theft,
                           # lateral_movement, collection, exfiltration, impact,
                           # soars_response, campaign_created, incident_added
    title: str = ""
    description: str = ""
    confidence: float = 0.0
    related_incident_id: str = ""
    mitre_technique: str = ""
    source: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "campaign_id": self.campaign_id,
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "title": self.title,
            "description": self.description,
            "confidence": round(self.confidence, 3),
            "related_incident_id": self.related_incident_id,
            "mitre_technique": self.mitre_technique,
            "source": self.source,
        }


# ── Proactive Hunt Suggestion ────────────────────────────────────


@dataclass
class CampaignHuntSuggestion:
    """
    A proactive threat hunting suggestion generated from a campaign.
    """
    hunt_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    campaign_id: str = ""
    title: str = ""
    description: str = ""
    query_type: str = ""       # ioc_search, vpn_logs, cloudtrail, azure_signins,
                               # firewall_logs, edr_search
    ioc_value: str = ""
    ioc_type: str = ""
    target_source: str = ""
    confidence: float = 0.0
    expected_findings: str = ""
    priority: str = "medium"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "hunt_id": self.hunt_id,
            "campaign_id": self.campaign_id,
            "title": self.title,
            "description": self.description,
            "query_type": self.query_type,
            "ioc_value": self.ioc_value,
            "ioc_type": self.ioc_type,
            "target_source": self.target_source,
            "confidence": round(self.confidence, 3),
            "expected_findings": self.expected_findings,
            "priority": self.priority,
        }


# ── Master Campaign ──────────────────────────────────────────────


@dataclass
class ThreatCampaign:
    """
    Complete threat campaign — the central entity for Phase 14.

    Correlates multiple incidents into a unified campaign with
    shared infrastructure, victims, TTPs, threat actor attribution,
    risk assessment, timeline, and proactive hunt suggestions.

    Reuses existing systems:
      - IOCRepository for indicator tracking
      - GraphExplorerEngine for graph visualization
      - IntelligenceTimelineEngine for timeline events
      - CaseManagementEngine for case integration
      - AIAnalystAgent for per-incident analysis
    """
    campaign_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = ""
    description: str = ""
    status: CampaignStatus = CampaignStatus.IDENTIFIED

    # Core data
    incidents: List[CampaignIncident] = field(default_factory=list)
    infrastructure_clusters: List[InfrastructureCluster] = field(default_factory=list)
    victim_overlap: Dict[str, Any] = field(default_factory=dict)
    threat_actor: Optional[ThreatActorAttribution] = None

    # Analysis
    shared_ttps: List[Dict[str, Any]] = field(default_factory=list)
    shared_iocs: List[Dict[str, Any]] = field(default_factory=list)
    timeline: List[CampaignTimelineEvent] = field(default_factory=list)
    risk: Optional[CampaignRisk] = None
    hunt_suggestions: List[CampaignHuntSuggestion] = field(default_factory=list)

    # Correlation metadata
    correlation_methods: List[str] = field(default_factory=list)
    incident_count: int = 0
    total_iocs: int = 0
    first_seen: str = ""
    last_seen: str = ""
    active_duration_days: float = 0.0

    # Confidence
    overall_confidence: float = 0.0
    correlation_confidence: float = 0.0

    # Learning
    learning_tags: List[str] = field(default_factory=list)
    false_positive: bool = False

    # Metadata
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "campaign_id": self.campaign_id,
            "name": self.name,
            "description": self.description,
            "status": self.status.value,
            "incidents": [i.to_dict() for i in self.incidents],
            "infrastructure_clusters": [c.to_dict() for c in self.infrastructure_clusters],
            "victim_overlap": self.victim_overlap,
            "threat_actor": self.threat_actor.to_dict() if self.threat_actor else None,
            "shared_ttps": self.shared_ttps,
            "shared_iocs": self.shared_iocs[:20],
            "timeline": [t.to_dict() for t in self.timeline],
            "risk": self.risk.to_dict() if self.risk else None,
            "hunt_suggestions": [h.to_dict() for h in self.hunt_suggestions],
            "correlation_methods": [m for m in self.correlation_methods],
            "incident_count": self.incident_count,
            "total_iocs": self.total_iocs,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "active_duration_days": round(self.active_duration_days, 1),
            "overall_confidence": round(self.overall_confidence, 3),
            "correlation_confidence": round(self.correlation_confidence, 3),
            "learning_tags": self.learning_tags,
            "false_positive": self.false_positive,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }
