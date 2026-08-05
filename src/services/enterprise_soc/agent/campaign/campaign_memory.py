"""
PhishGuard AI – Campaign Memory
=================================
Phase 14: Stores campaign data and learning patterns.

Stores:
  - ThreatCampaign objects
  - Infrastructure reuse patterns
  - Threat actor patterns
  - Successful hunts
  - Campaign evolution
  - Historical attribution
  - IOC reuse

Never stores:
  - Secrets, passwords, tokens, PII
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.campaign.campaign_models import (
    ThreatCampaign,
    InfrastructureCluster,
)

logger = logging.getLogger(__name__)


class CampaignMemory:
    """
    Campaign Memory — stores and retrieves campaign data and learning.

    In-memory storage with pattern extraction for learning.
    """

    def __init__(self) -> None:
        self._campaigns: Dict[str, ThreatCampaign] = {}
        self._learning: Dict[str, List[Dict[str, Any]]] = {
            "infrastructure_reuse": [],
            "actor_patterns": [],
            "successful_hunts": [],
            "campaign_evolution": [],
            "historical_attribution": [],
            "ioc_reuse": [],
        }
        logger.info("CampaignMemory initialized")

    # ── Campaign Storage ──────────────────────────────────────────

    def store_campaign(self, campaign: ThreatCampaign) -> None:
        """Store a campaign."""
        cid = campaign.campaign_id
        self._campaigns[cid] = campaign
        self._extract_patterns(campaign)

    def get_campaign(self, campaign_id: str) -> Optional[ThreatCampaign]:
        """Get a campaign by ID."""
        return self._campaigns.get(campaign_id)

    def list_campaigns(
        self,
        status: Optional[str] = None,
        sort_by: str = "updated_at",
        limit: int = 50,
    ) -> List[ThreatCampaign]:
        """List campaigns with optional filtering."""
        campaigns = list(self._campaigns.values())

        if status:
            campaigns = [c for c in campaigns if c.status.value == status]

        if sort_by == "risk":
            campaigns.sort(
                key=lambda c: c.risk.overall_score if c.risk else 0,
                reverse=True,
            )
        elif sort_by == "updated_at":
            campaigns.sort(key=lambda c: c.updated_at, reverse=True)
        elif sort_by == "created_at":
            campaigns.sort(key=lambda c: c.created_at, reverse=True)

        return campaigns[:limit]

    def update_campaign(self, campaign: ThreatCampaign) -> bool:
        """Update a stored campaign."""
        if campaign.campaign_id in self._campaigns:
            campaign.updated_at = datetime.now(timezone.utc).isoformat()
            self._campaigns[campaign.campaign_id] = campaign
            return True
        return False

    def delete_campaign(self, campaign_id: str) -> bool:
        """Delete a campaign."""
        return self._campaigns.pop(campaign_id, None) is not None

    # ── Learning ─────────────────────────────────────────────────

    def store_learning_pattern(self, pattern_type: str, data: Dict[str, Any]) -> None:
        """Store a learning pattern."""
        if pattern_type in self._learning:
            self._learning[pattern_type].append({
                **data,
                "_stored_at": datetime.now(timezone.utc).isoformat(),
            })
            max_items = 1000
            if len(self._learning[pattern_type]) > max_items:
                self._learning[pattern_type] = self._learning[pattern_type][-max_items:]

    def find_reused_infrastructure(
        self,
        ip: str = "",
        domain: str = "",
        asn: str = "",
        limit: int = 10,
    ) -> List[Dict[str, Any]]:
        """Find infrastructure reuse patterns from past campaigns."""
        results = []
        for pattern in self._learning["infrastructure_reuse"]:
            if ip and pattern.get("shared_ip") == ip:
                results.append(pattern)
            elif domain and pattern.get("shared_domain") == domain:
                results.append(pattern)
            elif asn and pattern.get("shared_asn") == asn:
                results.append(pattern)
        return results[:limit]

    def find_historical_attribution(
        self,
        actor_name: str = "",
        limit: int = 10,
    ) -> List[Dict[str, Any]]:
        """Find historical attributions for an actor."""
        results = []
        for pattern in self._learning["historical_attribution"]:
            if actor_name.lower() in pattern.get("actor_name", "").lower():
                results.append(pattern)
        return results[:limit]

    def get_statistics(self) -> Dict[str, Any]:
        """Get campaign statistics."""
        active = sum(1 for c in self._campaigns.values()
                     if c.status.value in ("active", "monitoring"))
        return {
            "total_campaigns": len(self._campaigns),
            "active_campaigns": active,
            "total_incidents": sum(c.incident_count for c in self._campaigns.values()),
            "learning_patterns": {
                k: len(v) for k, v in self._learning.items()
            },
            "attributed_campaigns": sum(
                1 for c in self._campaigns.values()
                if c.threat_actor and c.threat_actor.actor_name != "Unknown"
            ),
            "high_risk": sum(
                1 for c in self._campaigns.values()
                if c.risk and c.risk.severity in ("high", "critical")
            ),
        }

    # ── Internal ─────────────────────────────────────────────────

    def _extract_patterns(self, campaign: ThreatCampaign) -> None:
        """Extract anonymized learning patterns from a campaign."""
        # Infrastructure reuse
        for cluster in campaign.infrastructure_clusters:
            for ip in cluster.shared_ips:
                self._learning["infrastructure_reuse"].append({
                    "shared_ip": ip,
                    "campaign_id": campaign.campaign_id,
                    "incident_count": len(cluster.incident_ids),
                    "confidence": cluster.confidence,
                    "_anonymized": True,
                })

        # Threat actor attribution
        if campaign.threat_actor and campaign.threat_actor.actor_name != "Unknown":
            self._learning["historical_attribution"].append({
                "actor_name": campaign.threat_actor.actor_name,
                "campaign_id": campaign.campaign_id,
                "confidence": campaign.threat_actor.confidence_score,
                "campaign_family": campaign.threat_actor.campaign_family,
                "_anonymized": True,
            })

        # Campaign evolution
        self._learning["campaign_evolution"].append({
            "campaign_id": campaign.campaign_id,
            "incident_count": campaign.incident_count,
            "duration_days": campaign.active_duration_days,
            "risk_score": campaign.risk.overall_score if campaign.risk else 0,
            "has_actor": campaign.threat_actor is not None,
            "_anonymized": True,
        })
