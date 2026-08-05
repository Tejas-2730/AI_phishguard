"""
PhishGuard AI – Hunt Recommendation Engine
=============================================
Phase 15: Generate threat hunt recommendations from multiple sources.

Analyzes campaigns, threat intelligence, memory, and the knowledge graph
to generate prioritized hunt recommendations with expected findings.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.threat_hunting.knowledge_models import (
    ThreatHuntRecommendation,
)

logger = logging.getLogger(__name__)


class HuntRecommendationEngine:
    """
    Generates prioritized hunt recommendations.

    Sources:
    - Campaign engine active campaigns
    - Threat memory patterns
    - IOC repository (high-confidence, unreviewed)
    - MITRE technique gaps
    """

    def __init__(
        self,
        campaign_engine: Any = None,
        threat_memory: Any = None,
        ioc_repo: Any = None,
        knowledge_graph: Any = None,
    ) -> None:
        self.campaign_engine = campaign_engine
        self.threat_memory = threat_memory
        self.ioc_repo = ioc_repo
        self.knowledge_graph = knowledge_graph

    def generate_recommendations(self, max_recs: int = 10) -> List[ThreatHuntRecommendation]:
        """Generate prioritized hunt recommendations."""
        recommendations: List[ThreatHuntRecommendation] = []

        recommendations.extend(self._from_campaigns())
        recommendations.extend(self._from_high_confidence_iocs())
        recommendations.extend(self._from_infrastructure_gaps())

        # Sort by priority
        priority_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        recommendations.sort(key=lambda r: (
            priority_order.get(r.priority, 99),
            -r.confidence,
        ))

        return recommendations[:max_recs]

    def _from_campaigns(self) -> List[ThreatHuntRecommendation]:
        """Generate recommendations from active campaigns."""
        recs: List[ThreatHuntRecommendation] = []
        if not self.campaign_engine:
            return recs

        try:
            active = self.campaign_engine.list_active_campaigns()
            for campaign in active[:5]:
                cid = (
                    campaign.get("campaign_id", campaign.get("id", ""))
                    if isinstance(campaign, dict) else str(campaign)
                )
                recs.append(ThreatHuntRecommendation(
                    title=f"Campaign IOC Sweep: {cid}",
                    description="Search all connectors for campaign-related IOCs",
                    rationale="Active campaign needs comprehensive IOC sweep",
                    priority="high",
                    confidence=0.8,
                    hunt_type="ioc",
                    source="campaign",
                    source_id=cid,
                    related_campaign_id=cid,
                    connectors=self._recommend_connectors(),
                ))
        except Exception:
            pass
        return recs

    def _from_high_confidence_iocs(self) -> List[ThreatHuntRecommendation]:
        """Generate recommendations from high-confidence unreviewed IOCs."""
        recs: List[ThreatHuntRecommendation] = []
        if not self.ioc_repo:
            return recs

        try:
            all_iocs = self.ioc_repo.get_all_iocs() if hasattr(self.ioc_repo, 'get_all_iocs') else []
            high_conf = [i for i in all_iocs
                         if getattr(i, 'confidence', 0) >= 0.8 and
                         getattr(i, 'times_observed', 1) <= 2]
            if high_conf:
                recs.append(ThreatHuntRecommendation(
                    title=f"Hunt: {len(high_conf)} high-confidence IOCs",
                    description=f"Investigate {len(high_conf)} high-confidence IOCs with limited observation",
                    rationale="Early detection of high-confidence indicators",
                    priority="high",
                    confidence=0.9,
                    hunt_type="ioc",
                    target_values=[getattr(i, 'value', '') for i in high_conf[:10]],
                    source="ioc_repository",
                    connectors=self._recommend_connectors(),
                    estimated_success_probability=0.7,
                ))
        except Exception:
            pass
        return recs

    def _from_infrastructure_gaps(self) -> List[ThreatHuntRecommendation]:
        """Generate recommendations from infrastructure gaps."""
        recs: List[ThreatHuntRecommendation] = []
        if not self.knowledge_graph:
            return recs

        try:
            nodes = self.knowledge_graph.get_all_nodes()
            high_risk = [n for n in nodes if n.risk_score >= 7.0 and n.times_observed <= 3]
            if high_risk:
                recs.append(ThreatHuntRecommendation(
                    title=f"Hunt: {len(high_risk)} high-risk entities",
                    description=f"Entities with risk score >= 7.0 and limited observation history",
                    rationale="High-risk entities warrant immediate investigation",
                    priority="high",
                    confidence=0.75,
                    hunt_type="anomaly",
                    target_values=[n.name for n in high_risk[:10]],
                    source="knowledge_graph",
                    connectors=self._recommend_connectors(),
                ))
        except Exception:
            pass
        return recs

    @staticmethod
    def _recommend_connectors() -> List[str]:
        return ["ioc_repository", "threat_intel"]
