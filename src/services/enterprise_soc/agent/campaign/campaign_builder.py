"""
PhishGuard AI – Campaign Builder
==================================
Phase 14: Assembles campaigns from AnalystReports by correlating
shared IOCs, infrastructure, victims, and TTPs.

Pipeline:
  Receive reports → Correlate IOCs → Cluster infrastructure →
  Correlate victims → Classify TTPs → Attribute actor →
  Build timeline → Assess risk → Generate hunts → Assemble campaign
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.campaign.campaign_models import (
    ThreatCampaign,
    CampaignIncident,
    CampaignHuntSuggestion,
    CampaignStatus,
    CorrelationMethod,
    InfrastructureCluster,
)
from src.services.enterprise_soc.agent.campaign.ioc_correlation import (
    CampaignIOCCorrelation,
)
from src.services.enterprise_soc.agent.campaign.infrastructure_clustering import (
    InfrastructureClusteringEngine,
)
from src.services.enterprise_soc.agent.campaign.victim_correlation import (
    VictimCorrelationEngine,
)
from src.services.enterprise_soc.agent.campaign.campaign_classifier import (
    CampaignClassifier,
)
from src.services.enterprise_soc.agent.campaign.actor_attribution import (
    ActorAttributionEngine,
)
from src.services.enterprise_soc.agent.campaign.campaign_risk import (
    CampaignRiskEngine,
)
from src.services.enterprise_soc.agent.campaign.campaign_timeline import (
    CampaignTimelineBuilder,
)
from src.services.enterprise_soc.agent.campaign.campaign_graph import (
    CampaignGraphBuilder,
)

logger = logging.getLogger(__name__)


class CampaignBuilder:
    """
    Campaign Builder — assembles ThreatCampaign objects from AnalystReports.

    Orchestrates all sub-engines:
      - CampaignIOCCorrelation
      - InfrastructureClusteringEngine
      - VictimCorrelationEngine
      - CampaignClassifier
      - ActorAttributionEngine
      - CampaignRiskEngine
      - CampaignTimelineBuilder
      - CampaignGraphBuilder
    """

    def __init__(
        self,
        ioc_correlation: Optional[CampaignIOCCorrelation] = None,
        infrastructure_clustering: Optional[InfrastructureClusteringEngine] = None,
        victim_correlation: Optional[VictimCorrelationEngine] = None,
        classifier: Optional[CampaignClassifier] = None,
        actor_attribution: Optional[ActorAttributionEngine] = None,
        risk_engine: Optional[CampaignRiskEngine] = None,
        timeline_builder: Optional[CampaignTimelineBuilder] = None,
        graph_builder: Optional[CampaignGraphBuilder] = None,
    ) -> None:
        self._ioc_corr = ioc_correlation or CampaignIOCCorrelation()
        self._infra_cluster = infrastructure_clustering or InfrastructureClusteringEngine()
        self._victim_corr = victim_correlation or VictimCorrelationEngine()
        self._classifier = classifier or CampaignClassifier()
        self._actor_attr = actor_attribution or ActorAttributionEngine()
        self._risk = risk_engine or CampaignRiskEngine()
        self._timeline = timeline_builder or CampaignTimelineBuilder()
        self._graph = graph_builder or CampaignGraphBuilder()
        logger.info("CampaignBuilder initialized")

    def build_campaign(
        self,
        reports: List[Any],
        name: str = "",
        description: str = "",
    ) -> ThreatCampaign:
        """
        Build a complete ThreatCampaign from a list of AnalystReports.

        The full pipeline:
          1. IOC correlation → shared IOCs
          2. Infrastructure clustering → shared infrastructure
          3. Victim correlation → shared victims
          4. TTP classification → shared attack patterns
          5. Actor attribution → estimated threat actor
          6. Risk assessment → campaign risk score
          7. Timeline building → chronological events
          8. Hunt suggestion generation → proactive hunts
          9. Campaign assembly → final ThreatCampaign

        Args:
            reports: List of AnalystReport objects
            name: Optional campaign name
            description: Optional campaign description

        Returns:
            Completed ThreatCampaign with all analysis
        """
        if not reports:
            logger.warning("Cannot build campaign: no reports provided")
            return ThreatCampaign(name=name or "Empty Campaign")

        logger.info("Building campaign from %d reports", len(reports))

        # Step 1: IOC correlation
        ioc_result = self._ioc_corr.correlate_reports(reports)
        shared_iocs = ioc_result.get("shared_iocs", [])
        logger.info("Found %d shared IOCs across %d reports",
                     ioc_result.get("total_shared", 0), len(reports))

        # Step 2: Infrastructure clustering
        infra_clusters = self._infra_cluster.cluster_reports(reports)
        logger.info("Found %d infrastructure clusters", len(infra_clusters))

        # Step 3: Victim correlation
        victim_result = self._victim_corr.correlate(reports)
        logger.info("Victim correlation complete")

        # Step 4: TTP classification
        ttp_result = self._classifier.classify_reports(reports)
        logger.info("TTP classification complete: %d shared techniques",
                     len(ttp_result.get("shared_techniques", [])))

        # Step 5: Assemble incident links
        now = datetime.now(timezone.utc).isoformat()
        campaign_incidents = []
        correlation_methods = set()

        for i, report in enumerate(reports):
            rid = self._get_report_id(report)

            # Determine correlation method
            method = CorrelationMethod.IOC_SHARED
            if ioc_result.get("overlap_matrix", {}).get(rid, {}):
                method = CorrelationMethod.IOC_SHARED

            inc = CampaignIncident(
                incident_id=getattr(report, 'incident_id', rid),
                investigation_id=getattr(report, 'investigation_id', ''),
                correlation_method=method,
                correlation_score=0.5,
                risk_score=getattr(report, 'risk_score', 50),
                root_cause=getattr(report, 'root_cause_summary', ''),
                summary=getattr(report, 'executive_summary', '')[:200],
                created_at=getattr(report, 'created_at', now),
            )
            campaign_incidents.append(inc)
            correlation_methods.add(method.value)

        # Step 6: Build campaign object (partial — for attribution & risk)
        campaign = ThreatCampaign(
            name=name or f"Campaign from {len(reports)} incidents",
            description=description or f"Automatically correlated campaign with {len(reports)} incidents",
            incidents=campaign_incidents,
            infrastructure_clusters=infra_clusters,
            victim_overlap=victim_result,
            shared_ttps=ttp_result.get("shared_techniques", []),
            shared_iocs=shared_iocs,
            correlation_methods=list(correlation_methods),
            incident_count=len(campaign_incidents),
            total_iocs=sum(s.get("incident_count", 1) for s in shared_iocs),
            first_seen=min((getattr(r, 'created_at', now) for r in reports), default=now),
            last_seen=max((getattr(r, 'created_at', now) for r in reports), default=now),
            correlation_confidence=min(
                (ioc_result.get("total_shared", 0) + len(infra_clusters)) / max(len(reports) * 3, 1),
                1.0,
            ),
        )

        # Step 6: Threat actor attribution
        actor = self._actor_attr.attribute(campaign, reports)
        campaign.threat_actor = actor
        logger.info("Actor attribution: %s (%.0f%%)", actor.actor_name, actor.confidence_score * 100)

        # Step 7: Risk assessment
        risk = self._risk.assess(campaign)
        campaign.risk = risk
        logger.info("Campaign risk: %s (score: %.0f)", risk.severity, risk.overall_score)

        # Step 8: Timeline
        timeline = self._timeline.build_timeline(campaign)
        campaign.timeline = timeline

        # Step 9: Hunt suggestions
        hunt_suggestions = self._generate_hunt_suggestions(campaign, shared_iocs)
        campaign.hunt_suggestions = hunt_suggestions

        # Step 10: Metadata
        campaign.overall_confidence = risk.confidence
        if campaign.first_seen and campaign.last_seen:
            try:
                fs = datetime.fromisoformat(campaign.first_seen)
                ls = datetime.fromisoformat(campaign.last_seen)
                campaign.active_duration_days = (ls - fs).total_seconds() / 86400
            except (ValueError, TypeError):
                campaign.active_duration_days = 0.0

        campaign.updated_at = now
        logger.info(
            "Campaign built: %s (%d incidents, %d clusters, risk=%s)",
            campaign.campaign_id[:8], campaign.incident_count,
            len(infra_clusters), risk.severity,
        )

        return campaign

    def _generate_hunt_suggestions(
        self,
        campaign: ThreatCampaign,
        shared_iocs: List[Dict[str, Any]],
    ) -> List[CampaignHuntSuggestion]:
        """Generate proactive threat hunting suggestions."""
        suggestions: List[CampaignHuntSuggestion] = []
        campaign_id = campaign.campaign_id

        # Hunt by shared IOCs
        for ioc in shared_iocs[:5]:
            value = ioc.get("value", "")
            if "domain:" in value:
                domain = value.replace("domain:", "")
                suggestions.append(CampaignHuntSuggestion(
                    campaign_id=campaign_id,
                    title=f"Search for domain {domain} across all endpoints",
                    description=f"Search all endpoints for connections to {domain}",
                    query_type="ioc_search",
                    ioc_value=domain,
                    ioc_type="domain",
                    target_source="All endpoints",
                    confidence=0.7,
                    expected_findings=f"Expected to find additional compromised hosts communicating with {domain}",
                    priority="high",
                ))
            elif "ip:" in value:
                ip = value.replace("ip:", "")
                suggestions.append(CampaignHuntSuggestion(
                    campaign_id=campaign_id,
                    title=f"Search VPN logs for IP {ip}",
                    description=f"Check VPN authentication logs for connections from {ip}",
                    query_type="vpn_logs",
                    ioc_value=ip,
                    ioc_type="ip",
                    target_source="VPN Gateway",
                    confidence=0.6,
                    expected_findings=f"Expected to identify user accounts associated with {ip}",
                    priority="medium",
                ))

        # Hunt by infrastructure clusters
        for cluster in campaign.infrastructure_clusters[:3]:
            for ip in cluster.shared_ips[:2]:
                suggestions.append(CampaignHuntSuggestion(
                    campaign_id=campaign_id,
                    title=f"Scan firewall logs for IP {ip}",
                    description=f"Check firewall logs for connections involving {ip}",
                    query_type="firewall_logs",
                    ioc_value=ip,
                    ioc_type="ip",
                    target_source="Firewall",
                    confidence=0.5,
                    expected_findings=f"Expected to identify additional infrastructure sharing IP {ip}",
                    priority="medium",
                ))

        return suggestions

    @staticmethod
    def _get_report_id(report: Any) -> str:
        for attr in ['report_id', 'investigation_id', 'incident_id', 'event_id']:
            val = getattr(report, attr, None)
            if val:
                return val
        return str(id(report))
