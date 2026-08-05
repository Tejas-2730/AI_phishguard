"""
PhishGuard AI – Hunt Planner
==============================
Phase 15: Generate threat hunting hypotheses and plans.

Generates hunts using:
- Active campaigns and their IOCs
- MITRE ATT&CK techniques and tactics
- Recent threat intelligence
- Historical incident patterns
- Threat memory
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

from src.services.enterprise_soc.agent.threat_hunting.knowledge_models import (
    SOCKnowledgeType,
    ThreatHuntRecommendation,
)

logger = logging.getLogger(__name__)


@dataclass
class HuntPlan:
    """A complete threat hunting plan."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = ""
    description: str = ""
    rationale: str = ""
    priority: str = "medium"

    # Recommendations to execute
    recommendations: List[ThreatHuntRecommendation] = field(default_factory=list)

    # Strategic context
    mitre_tactics: List[str] = field(default_factory=list)
    threat_actors: List[str] = field(default_factory=list)
    campaigns: List[str] = field(default_factory=list)

    # Schedule
    scheduled: bool = False
    interval_minutes: Optional[int] = None
    max_concurrent: int = 3

    # Timing
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    estimated_duration_minutes: int = 30

    # Status
    status: str = "draft"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "rationale": self.rationale,
            "priority": self.priority,
            "recommendation_count": len(self.recommendations),
            "mitre_tactics": self.mitre_tactics,
            "threat_actors": self.threat_actors,
            "campaigns": self.campaigns,
            "scheduled": self.scheduled,
            "interval_minutes": self.interval_minutes,
            "max_concurrent": self.max_concurrent,
            "created_at": self.created_at,
            "estimated_duration_minutes": self.estimated_duration_minutes,
            "status": self.status,
        }


class HuntPlanner:
    """
    Generates threat hunting plans from multiple data sources.

    Sources:
    - Active campaigns (from CampaignEngine)
    - Recent high-confidence IOCs (from IOCRepository)
    - MITRE ATT&CK gaps (unmonitored techniques)
    - Threat intelligence feeds
    - Historical memory patterns
    """

    def __init__(
        self,
        campaign_engine: Any = None,
        ioc_repository: Any = None,
        threat_intel: Any = None,
        threat_memory: Any = None,
        analyst_agent: Any = None,
    ) -> None:
        self.campaign_engine = campaign_engine
        self.ioc_repo = ioc_repository
        self.threat_intel = threat_intel
        self.threat_memory = threat_memory
        self.analyst_agent = analyst_agent

    def plan_from_campaigns(self, max_recommendations: int = 5) -> HuntPlan:
        """Generate hunt plan from active campaigns."""
        recommendations: List[ThreatHuntRecommendation] = []
        campaigns: List[str] = []
        threat_actors: List[str] = []

        if self.campaign_engine:
            try:
                active = self.campaign_engine.list_active_campaigns()
                for campaign in active[:3]:
                    campaign_id = (
                        campaign.get("campaign_id", campaign.get("id", ""))
                        if isinstance(campaign, dict) else str(campaign)
                    )
                    campaigns.append(campaign_id)

                    rec = ThreatHuntRecommendation(
                        title=f"Hunt: {campaign.get('name', campaign_id)} indicators",
                        description=f"Search for IOCs related to campaign {campaign_id}",
                        rationale="Active campaign requires investigation",
                        priority="high",
                        confidence=0.7,
                        hunt_type="ioc",
                        source="campaign",
                        source_id=campaign_id,
                        related_campaign_id=campaign_id,
                        connectors=self._get_connectors_for_campaign(campaign),
                    )
                    recommendations.append(rec)

                    # Infrastructure hunt
                    rec_infra = ThreatHuntRecommendation(
                        title=f"Hunt: {campaign_id} infrastructure reuse",
                        description=f"Search for infrastructure sharing attributes with {campaign_id}",
                        rationale="Threat actors often reuse infrastructure across campaigns",
                        priority="medium",
                        confidence=0.6,
                        hunt_type="infrastructure",
                        source="campaign",
                        source_id=campaign_id,
                        related_campaign_id=campaign_id,
                        connectors=["ioc_repository", "threat_intel"],
                    )
                    recommendations.append(rec_infra)

                    # Extract threat actors
                    if hasattr(campaign, 'threat_actors') and campaign.get('threat_actors'):
                        threat_actors.extend(campaign['threat_actors'])

            except Exception as e:
                logger.warning("Campaign planning error: %s", e)

        return HuntPlan(
            name="Campaign-Driven Hunt Plan",
            description="Automatically generated from active campaigns",
            rationale=f"Generated {len(recommendations)} hunt recommendations from {len(campaigns)} active campaigns",
            priority="high",
            recommendations=recommendations[:max_recommendations],
            campaigns=campaigns,
            threat_actors=threat_actors,
        )

    def plan_from_mitre_gaps(self, mitre_coverage: Optional[Dict[str, Any]] = None) -> HuntPlan:
        """Generate hunt plan from MITRE ATT&CK coverage gaps."""
        recommendations: List[ThreatHuntRecommendation] = []
        gaps = (mitre_coverage or {}).get("uncovered_techniques", [])

        for technique in gaps[:5]:
            rec = ThreatHuntRecommendation(
                title=f"Hunt: {technique}",
                description=f"Search for indicators of technique {technique}",
                rationale="Technique not covered by existing detection",
                priority="medium",
                confidence=0.5,
                hunt_type="ioc",
                mitre_techniques=[technique],
                mitre_tactics=[mitre_coverage.get("tactic", "")] if mitre_coverage else [],
                source="mitre_gap_analysis",
                connectors=["ioc_repository", "edr", "firewall"],
            )
            recommendations.append(rec)

        return HuntPlan(
            name="MITRE Coverage Gap Hunt Plan",
            description=f"Targeting {len(recommendations)} uncovered MITRE techniques",
            rationale="Closing detection gaps improves SOC coverage",
            priority="medium",
            recommendations=recommendations,
        )

    def plan_from_threat_memory(self) -> HuntPlan:
        """Generate hunt plan from threat memory patterns."""
        recommendations: List[ThreatHuntRecommendation] = []
        if not self.threat_memory:
            return HuntPlan(name="Threat Memory Hunt Plan (no memory available)")

        patterns = self.threat_memory.recall("actor_pattern", limit=10)
        for pattern in patterns:
            data = pattern.data
            rec = ThreatHuntRecommendation(
                title=f"Hunt: {pattern.title}",
                description=pattern.description,
                rationale=f"Pattern confidence: {pattern.confidence:.1%}",
                priority="medium" if pattern.confidence < 0.7 else "high",
                confidence=pattern.confidence,
                hunt_type="ioc",
                target_type=data.get("target_type", ""),
                target_values=data.get("target_values", []),
                source="threat_memory",
                source_id=pattern.id,
                connectors=["ioc_repository"],
            )
            recommendations.append(rec)

        return HuntPlan(
            name="Threat Memory-Driven Hunt Plan",
            description=f"Generated from {len(recommendations)} memory patterns",
            rationale="Leveraging learned threat patterns for proactive hunting",
            recommendations=recommendations,
        )

    def create_comprehensive_plan(self) -> HuntPlan:
        """Create a comprehensive hunt plan from all available sources."""
        plans = [
            self.plan_from_campaigns(),
            self.plan_from_threat_memory(),
        ]

        all_recommendations: List[ThreatHuntRecommendation] = []
        all_campaigns: List[str] = []
        all_actors: List[str] = []
        all_tactics: List[str] = []

        for plan in plans:
            all_recommendations.extend(plan.recommendations)
            all_campaigns.extend(plan.campaigns)
            all_actors.extend(plan.threat_actors)
            all_tactics.extend(plan.mitre_tactics)

        # Deduplicate by title
        seen_titles: Set[str] = set()
        unique_recs: List[ThreatHuntRecommendation] = []
        for rec in all_recommendations:
            if rec.title not in seen_titles:
                seen_titles.add(rec.title)
                unique_recs.append(rec)

        # Sort by priority
        priority_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        unique_recs.sort(key=lambda r: priority_order.get(r.priority, 99))

        return HuntPlan(
            name="Comprehensive Autonomous Hunt Plan",
            description=f"Generated {len(unique_recs)} hunt recommendations from all available sources",
            rationale="Proactive threat hunting across campaigns, memory, and intelligence gaps",
            priority="high",
            recommendations=unique_recs[:20],
            campaigns=list(set(all_campaigns)),
            threat_actors=list(set(all_actors)),
            mitre_tactics=list(set(all_tactics)),
            scheduled=True,
            interval_minutes=240,
            estimated_duration_minutes=60,
            status="active",
        )

    @staticmethod
    def _get_connectors_for_campaign(campaign: Any) -> List[str]:
        """Determine which connectors to use for a campaign hunt."""
        connectors = ["ioc_repository"]
        if isinstance(campaign, dict):
            hashes = campaign.get("hashes", campaign.get("iocs", []))
            if hashes:
                connectors.append("virustotal")
            domains = campaign.get("domains", [])
            if domains:
                connectors.append("cloudflare")
            ips = campaign.get("ips", [])
            if ips:
                connectors.append("crowdstrike")
        return list(set(connectors))
