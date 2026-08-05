"""
PhishGuard AI – Campaign Learning Engine
===========================================
Phase 14: Stores anonymized learning patterns for campaign analysis.

Stores:
  - Infrastructure reuse patterns
  - Threat actor patterns
  - Successful hunts
  - Campaign evolution
  - Historical attribution
  - IOC reuse clusters

Never stores secrets, passwords, tokens, or PII.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.campaign.campaign_memory import (
    CampaignMemory,
)

logger = logging.getLogger(__name__)


class CampaignLearningEngine:
    """
    Campaign Learning Engine — extracts and stores learning patterns
    from campaigns for improved future correlation.
    """

    def __init__(self, memory: Optional[CampaignMemory] = None) -> None:
        self._memory = memory or CampaignMemory()
        logger.info("CampaignLearningEngine initialized")

    def learn_from_campaign(self, campaign: Any) -> None:
        """
        Extract learning patterns from a campaign.

        Args:
            campaign: ThreatCampaign object
        """
        self._memory.store_campaign(campaign)
        logger.info("Learning extracted from campaign %s", getattr(campaign, 'campaign_id', '')[:8])

    def find_similar_campaigns(
        self,
        ioc_value: str = "",
        actor_name: str = "",
        min_confidence: float = 0.3,
        limit: int = 10,
    ) -> List[Dict[str, Any]]:
        """Find similar campaigns based on IOCs or actor attribution."""
        results = []

        if ioc_value:
            infra_results = self._memory.find_reused_infrastructure(
                ip=ioc_value, domain=ioc_value,
            )
            results.extend(infra_results)

        if actor_name:
            actor_results = self._memory.find_historical_attribution(
                actor_name=actor_name,
            )
            results.extend(actor_results)

        return results[:limit]

    def get_learning_statistics(self) -> Dict[str, Any]:
        """Get statistics about learned patterns."""
        stats = self._memory.get_statistics()
        return {
            "total_patterns": sum(stats.get("learning_patterns", {}).values()),
            "pattern_breakdown": stats.get("learning_patterns", {}),
            "total_campaigns": stats.get("total_campaigns", 0),
        }
