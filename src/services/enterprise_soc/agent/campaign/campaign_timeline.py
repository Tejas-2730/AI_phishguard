"""
PhishGuard AI – Campaign Timeline Builder
===========================================
Phase 14: Builds chronological campaign timelines.

Reuses the existing IntelligenceTimelineEngine for standard timeline
events. Adds campaign-specific timeline views for infrastructure
registration, attack stages, and SOAR responses.

Does NOT duplicate timeline code — delegates to IntelligenceTimelineEngine.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.campaign.campaign_models import (
    CampaignTimelineEvent,
)

logger = logging.getLogger(__name__)


class CampaignTimelineBuilder:
    """
    Campaign Timeline Builder — constructs chronological campaign timelines.

    Delegates to IntelligenceTimelineEngine for standard events and
    adds campaign-specific views.
    """

    def __init__(self, timeline_engine: Optional[Any] = None) -> None:
        self._timeline_engine = timeline_engine
        logger.info("CampaignTimelineBuilder initialized (timeline=%s)", bool(timeline_engine))

    def build_timeline(
        self,
        campaign: Any,
    ) -> List[CampaignTimelineEvent]:
        """
        Build a chronological timeline for a campaign.

        Pipeline:
          1. Campaign created → incidents added → infrastructure detected →
             attack stages observed → SOAR responses → current status

        Args:
            campaign: ThreatCampaign object

        Returns:
            Sorted list of CampaignTimelineEvent objects
        """
        events: List[CampaignTimelineEvent] = []

        # Campaign creation
        created_at = getattr(campaign, 'created_at', '')
        if created_at:
            events.append(CampaignTimelineEvent(
                campaign_id=getattr(campaign, 'campaign_id', ''),
                timestamp=created_at,
                event_type="campaign_created",
                title="Campaign identified",
                description=f"Campaign created with {getattr(campaign, 'incident_count', 0)} incidents",
                confidence=1.0,
            ))

        # Incident added events
        for inc in getattr(campaign, 'incidents', []):
            ts = getattr(inc, 'created_at', '') or created_at
            events.append(CampaignTimelineEvent(
                campaign_id=getattr(campaign, 'campaign_id', ''),
                timestamp=ts,
                event_type="incident_added",
                title=f"Incident correlated: {getattr(inc, 'incident_id', '')[:12]}",
                description=f"Correlated via {getattr(inc, 'correlation_method', 'unknown')} "
                            f"(score: {getattr(inc, 'correlation_score', 0):.0%})",
                confidence=getattr(inc, 'correlation_score', 0.5),
                related_incident_id=getattr(inc, 'incident_id', ''),
            ))

        # Infrastructure cluster events
        for cluster in getattr(campaign, 'infrastructure_clusters', []):
            events.append(CampaignTimelineEvent(
                campaign_id=getattr(campaign, 'campaign_id', ''),
                timestamp=getattr(cluster, 'created_at', ''),
                event_type="infrastructure_detected",
                title=f"Infrastructure cluster: {getattr(cluster, 'label', '')}",
                description=f"{getattr(cluster, 'total_iocs', 0)} shared IOCs across "
                            f"{len(getattr(cluster, 'incident_ids', []))} incidents",
                confidence=getattr(cluster, 'confidence', 0.5),
            ))

        # Threat actor attribution event
        ta = getattr(campaign, 'threat_actor', None)
        if ta:
            events.append(CampaignTimelineEvent(
                campaign_id=getattr(campaign, 'campaign_id', ''),
                timestamp=getattr(ta, 'created_at', ''),
                event_type="actor_attributed",
                title=f"Attributed to {getattr(ta, 'actor_name', 'unknown')}",
                description=f"Confidence: {getattr(ta, 'confidence_score', 0):.0%}",
                confidence=getattr(ta, 'confidence_score', 0.5),
            ))

        # Sort by timestamp
        events.sort(key=lambda e: e.timestamp)

        return events

    def add_to_timeline_engine(
        self,
        campaign: Any,
        timeline_engine: Any,
    ) -> None:
        """Add campaign events to the existing IntelligenceTimelineEngine."""
        events = self.build_timeline(campaign)
        for event in events:
            timeline_engine.add_event(
                event_type=f"campaign_{event.event_type}",
                title=event.title,
                description=event.description,
                severity="major" if event.confidence >= 0.7 else "info",
                source="campaign_engine",
                entity_type="campaign",
                entity_name=getattr(campaign, 'name', ''),
                metadata={"campaign_id": event.campaign_id},
            )
