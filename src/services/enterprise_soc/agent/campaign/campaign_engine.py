"""
PhishGuard AI – Campaign Engine
=================================
Phase 14: Main orchestrator for the AI Threat Campaign & Correlation Engine.

Transforms incident-centric analysis into campaign-centric analysis.

Pipeline:
  Receive AnalystReports → Correlate IOCs → Cluster Infrastructure →
  Correlate Victims → Classify TTPs → Attribute Actor →
  Build Timeline → Assess Risk → Generate Hunts → Generate Reports

Reuses existing systems:
  - AIAnalystAgent for per-incident analysis output
  - IOCRepository for indicator tracking
  - GraphExplorerEngine for graph visualization
  - IntelligenceTimelineEngine for timeline events
  - CaseManagementEngine for case integration
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.campaign.campaign_models import (
    ThreatCampaign,
    CampaignStatus,
    CorrelationMethod,
)
from src.services.enterprise_soc.agent.campaign.campaign_builder import (
    CampaignBuilder,
)
from src.services.enterprise_soc.agent.campaign.campaign_memory import (
    CampaignMemory,
)
from src.services.enterprise_soc.agent.campaign.campaign_graph import (
    CampaignGraphBuilder,
)
from src.services.enterprise_soc.agent.campaign.campaign_timeline import (
    CampaignTimelineBuilder,
)
from src.services.enterprise_soc.agent.campaign.campaign_report_generator import (
    CampaignReportGenerator,
)
from src.services.enterprise_soc.agent.campaign.campaign_learning import (
    CampaignLearningEngine,
)
from src.services.enterprise_soc.agent.campaign.campaign_risk import (
    CampaignRiskEngine,
)

logger = logging.getLogger(__name__)


class CampaignEngine:
    """
    Campaign Engine — the main orchestrator for Phase 14.

    Transforms individual incident analysis into campaign-centric analysis.

    Public API:
      - build_campaign(reports, name, description) -> ThreatCampaign
      - get_campaign(campaign_id) -> ThreatCampaign
      - list_campaigns(status, sort_by, limit) -> list
      - update_campaign(campaign) -> bool
      - delete_campaign(campaign_id) -> bool
      - merge_campaigns(campaign_ids, name) -> ThreatCampaign
      - get_campaign_graph(campaign_id) -> dict
      - get_campaign_report(campaign_id, report_type, fmt) -> dict
      - get_campaign_statistics() -> dict
      - search_campaigns(query) -> list
    """

    def __init__(
        self,
        memory: Optional[CampaignMemory] = None,
        builder: Optional[CampaignBuilder] = None,
        graph_builder: Optional[CampaignGraphBuilder] = None,
        timeline_builder: Optional[CampaignTimelineBuilder] = None,
        report_generator: Optional[CampaignReportGenerator] = None,
        learning_engine: Optional[CampaignLearningEngine] = None,
        risk_engine: Optional[CampaignRiskEngine] = None,
        event_bus: Optional[Any] = None,
        graph_explorer: Optional[Any] = None,
        timeline_engine: Optional[Any] = None,
    ) -> None:
        self._memory = memory or CampaignMemory()
        self._graph = graph_builder or CampaignGraphBuilder(graph_explorer=graph_explorer)
        self._timeline = timeline_builder or CampaignTimelineBuilder(timeline_engine=timeline_engine)
        self._reports_gen = report_generator or CampaignReportGenerator()
        self._learning = learning_engine or CampaignLearningEngine(memory=self._memory)
        self._risk = risk_engine or CampaignRiskEngine()
        self._event_bus = event_bus
        self._graph_explorer = graph_explorer

        # Builder with all sub-engines
        self._builder = builder or CampaignBuilder(
            risk_engine=self._risk,
            timeline_builder=self._timeline,
            graph_builder=self._graph,
        )

        logger.info("CampaignEngine initialized")

    # ══════════════════════════════════════════════════════════════
    #  PUBLIC API
    # ══════════════════════════════════════════════════════════════

    def build_campaign(
        self,
        reports: List[Any],
        name: str = "",
        description: str = "",
    ) -> ThreatCampaign:
        """
        Build a complete ThreatCampaign from a list of AnalystReports.

        Full pipeline execution with learning extraction and event publishing.

        Args:
            reports: List of AnalystReport objects
            name: Optional campaign name
            description: Optional campaign description

        Returns:
            Completed ThreatCampaign
        """
        start_time = time.time()

        logger.info("CampaignEngine building campaign from %d reports", len(reports))

        # Build campaign using CampaignBuilder
        campaign = self._builder.build_campaign(reports, name, description)

        # Store in memory
        self._memory.store_campaign(campaign)

        # Extract learning patterns
        self._learning.learn_from_campaign(campaign)

        # Publish event
        self._publish_event("CAMPAIGN_BUILT", campaign)

        elapsed = (time.time() - start_time) * 1000
        logger.info(
            "Campaign built: %s (%d incidents, risk=%s, time=%.0fms)",
            campaign.campaign_id[:8], campaign.incident_count,
            campaign.risk.severity if campaign.risk else "unknown", elapsed,
        )

        return campaign

    def get_campaign(self, campaign_id: str) -> Optional[ThreatCampaign]:
        """Get a campaign by ID."""
        return self._memory.get_campaign(campaign_id)

    def list_campaigns(
        self,
        status: Optional[str] = None,
        sort_by: str = "updated_at",
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """List campaigns with optional filtering."""
        campaigns = self._memory.list_campaigns(status=status, sort_by=sort_by, limit=limit)
        return [c.to_dict() for c in campaigns]

    def update_campaign(self, campaign_id: str, updates: Dict[str, Any]) -> Optional[ThreatCampaign]:
        """Update a stored campaign with partial updates."""
        campaign = self._memory.get_campaign(campaign_id)
        if not campaign:
            return None

        # Apply safe updates
        for key, value in updates.items():
            if key in ('name', 'description', 'status', 'learning_tags', 'false_positive'):
                if key == 'status':
                    try:
                        value = CampaignStatus(value)
                    except ValueError:
                        logger.warning("Invalid campaign status: %s", value)
                        continue
                setattr(campaign, key, value)

        self._memory.update_campaign(campaign)
        return campaign

    def delete_campaign(self, campaign_id: str) -> bool:
        """Delete a campaign."""
        result = self._memory.delete_campaign(campaign_id)
        if result:
            self._publish_event("CAMPAIGN_DELETED", {"campaign_id": campaign_id})
        return result

    def merge_campaigns(
        self,
        campaign_ids: List[str],
        name: str = "",
    ) -> Optional[ThreatCampaign]:
        """Merge multiple campaigns into one."""
        campaigns = []
        all_reports: List[Any] = []

        for cid in campaign_ids:
            c = self._memory.get_campaign(cid)
            if c:
                campaigns.append(c)
                # Collect reports (proxy via incidents)
                for inc in c.incidents:
                    all_reports.append(inc)

        if not campaigns:
            return None

        # Build merged campaign
        merged = self._builder.build_campaign(
            all_reports,
            name=name or f"Merged: {' + '.join(c.name for c in campaigns[:3])}",
            description=f"Merged from {len(campaigns)} campaigns",
        )

        # Delete originals
        for cid in campaign_ids:
            self._memory.delete_campaign(cid)

        return merged

    def get_campaign_graph(
        self,
        campaign_id: str,
        max_nodes: int = 100,
    ) -> Optional[Dict[str, Any]]:
        """Get campaign graph visualization data."""
        campaign = self._memory.get_campaign(campaign_id)
        if not campaign:
            return None
        return self._graph.build_campaign_graph(campaign, max_nodes=max_nodes)

    def get_campaign_report(
        self,
        campaign_id: str,
        report_type: str = "summary",
        fmt: str = "structured",
    ) -> Any:
        """Get a campaign report."""
        campaign = self._memory.get_campaign(campaign_id)
        if not campaign:
            return {"error": f"Campaign {campaign_id} not found"}

        generators = {
            "summary": self._reports_gen.generate_campaign_summary,
            "executive": self._reports_gen.generate_executive_report,
            "threat_intel": self._reports_gen.generate_threat_intel_report,
            "actor": self._reports_gen.generate_actor_report,
            "infrastructure": self._reports_gen.generate_infrastructure_report,
            "timeline": self._reports_gen.generate_timeline_report,
        }

        generator = generators.get(report_type)
        if not generator:
            return {"error": f"Unknown report type: {report_type}"}

        return generator(campaign, fmt=fmt)

    def get_campaign_timeline(
        self,
        campaign_id: str,
    ) -> List[Dict[str, Any]]:
        """Get campaign timeline events."""
        campaign = self._memory.get_campaign(campaign_id)
        if not campaign:
            return []
        return [e.to_dict() for e in campaign.timeline]

    def get_campaign_infrastructure(
        self,
        campaign_id: str,
    ) -> List[Dict[str, Any]]:
        """Get campaign infrastructure clusters."""
        campaign = self._memory.get_campaign(campaign_id)
        if not campaign:
            return []
        return [c.to_dict() for c in campaign.infrastructure_clusters]

    def get_campaign_victims(
        self,
        campaign_id: str,
    ) -> Dict[str, Any]:
        """Get campaign victim overlap data."""
        campaign = self._memory.get_campaign(campaign_id)
        if not campaign:
            return {}
        return campaign.victim_overlap

    def get_campaign_hunts(
        self,
        campaign_id: str,
    ) -> List[Dict[str, Any]]:
        """Get campaign hunt suggestions."""
        campaign = self._memory.get_campaign(campaign_id)
        if not campaign:
            return []
        return [h.to_dict() for h in campaign.hunt_suggestions]

    def get_campaign_statistics(self) -> Dict[str, Any]:
        """Get campaign engine statistics."""
        return self._memory.get_statistics()

    def search_campaigns(self, query: str) -> List[Dict[str, Any]]:
        """Search campaigns by name, actor, or IOC."""
        results = []
        q = query.lower()

        for campaign in self._memory._campaigns.values():
            score = 0
            if q in campaign.name.lower():
                score += 10
            if campaign.threat_actor and q in campaign.threat_actor.actor_name.lower():
                score += 8
            if q in campaign.description.lower():
                score += 5
            for cluster in campaign.infrastructure_clusters:
                for ip in cluster.shared_ips:
                    if q in ip:
                        score += 3
                for dns in cluster.shared_dns:
                    if q in dns:
                        score += 3

            if score > 0:
                d = campaign.to_dict()
                d["_search_score"] = score
                results.append(d)

        results.sort(key=lambda x: x.get("_search_score", 0), reverse=True)
        return results[:20]

    # ══════════════════════════════════════════════════════════════
    #  INTERNAL
    # ══════════════════════════════════════════════════════════════

    def _publish_event(self, event_name: str, data: Any) -> None:
        """Publish a campaign event to the event bus."""
        if not self._event_bus:
            return
        try:
            self._event_bus.publish(
                event_name,
                source="campaign_engine",
                data={
                    "campaign_id": getattr(data, 'campaign_id', str(data.get('campaign_id', ''))),
                    "type": event_name,
                },
            )
        except Exception as e:
            logger.debug("Failed to publish campaign event: %s", e)
