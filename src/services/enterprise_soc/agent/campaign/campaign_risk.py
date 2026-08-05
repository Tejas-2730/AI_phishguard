"""
PhishGuard AI – Campaign Risk Engine
======================================
Phase 14: Estimates campaign risk across multiple dimensions.

Dimensions: severity, confidence, reach, business, operational,
financial, regulatory, reputation, likelihood, and priority.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List

from src.services.enterprise_soc.agent.campaign.campaign_models import CampaignRisk

logger = logging.getLogger(__name__)


class CampaignRiskEngine:
    """
    Campaign Risk Engine — computes multi-dimensional risk for campaigns.

    Reuses business impact data from AI Analyst reports when available.
    """

    def __init__(self) -> None:
        logger.info("CampaignRiskEngine initialized")

    def assess(
        self,
        campaign: Any,
    ) -> CampaignRisk:
        """
        Assess risk for a campaign.

        Args:
            campaign: ThreatCampaign object

        Returns:
            CampaignRisk with multi-dimensional scores
        """
        incidents = getattr(campaign, 'incidents', [])
        infra_clusters = getattr(campaign, 'infrastructure_clusters', [])

        # 1. Severity — based on highest-risk incident
        max_risk = max((getattr(i, 'risk_score', 0) for i in incidents), default=0)
        if max_risk >= 90:
            severity = "critical"
        elif max_risk >= 70:
            severity = "high"
        elif max_risk >= 40:
            severity = "medium"
        else:
            severity = "low"

        # 2. Reach — how widespread
        victim_count = len(getattr(campaign, 'victim_overlap', {}).get("shared_domains", []))
        incident_count = len(incidents)
        reach_score = min(incident_count * 12 + victim_count * 8, 100)

        # 3. Confidence — based on correlation quality
        correlation_confidence = getattr(campaign, 'correlation_confidence', 0.0)
        infrastructure_boost = min(len(infra_clusters) * 0.1, 0.3)
        confidence = min(correlation_confidence + infrastructure_boost, 1.0)

        # 4. Business risk
        if severity == "critical":
            business_risk = "critical"
            operational_risk = "high"
            reputation_risk = "high"
        elif severity == "high":
            business_risk = "high"
            operational_risk = "medium"
            reputation_risk = "medium"
        else:
            business_risk = "medium"
            operational_risk = "low"
            reputation_risk = "low"

        # 5. Financial risk — aggregate from incidents
        total_loss_low = 0
        total_loss_high = 0
        for inc in incidents:
            bi = getattr(inc, 'business_impact_data', None)
            if bi:
                fin = getattr(bi, 'financial_impact', {})
                total_loss_low += fin.get("estimated_loss_low", 0)
                total_loss_high += fin.get("estimated_loss_high", 0)

        if total_loss_high == 0:
            # Estimate from severity
            if severity == "critical":
                total_loss_low, total_loss_high = 500000, 5000000
            elif severity == "high":
                total_loss_low, total_loss_high = 100000, 1000000
            elif severity == "medium":
                total_loss_low, total_loss_high = 50000, 500000
            else:
                total_loss_low, total_loss_high = 10000, 100000

        # 6. Regulatory risk
        regulatory_risk = []
        for inc in incidents:
            br = getattr(inc, 'blast_radius_data', None)
            if br and hasattr(br, 'regulatory_exposure'):
                regulatory_risk.extend(getattr(br, 'regulatory_exposure', []))
        regulatory_risk = list(set(regulatory_risk))

        # 7. Likelihood
        if incident_count >= 3 and confidence >= 0.7:
            likelihood = "high"
        elif incident_count >= 2:
            likelihood = "medium"
        else:
            likelihood = "low"

        # 8. Priority
        priority_map = {
            ("critical", "high"): "critical",
            ("critical", "medium"): "high",
            ("high", "high"): "high",
            ("high", "medium"): "high",
            ("medium", "medium"): "medium",
            ("low", "low"): "low",
        }
        priority = priority_map.get((severity, likelihood), "medium")

        # 9. Overall composite score
        severity_scores = {"critical": 90, "high": 70, "medium": 50, "low": 30}
        overall_score = (
            severity_scores.get(severity, 50) * 0.3 +
            reach_score * 0.2 +
            confidence * 100 * 0.2 +
            (total_loss_low / 10000) * 0.15 +
            (1.0 if regulatory_risk else 0.0) * 50 * 0.15
        )
        overall_score = min(max(overall_score, 0), 100)

        # Reasoning
        reasoning_parts = [
            f"Campaign spans {incident_count} incidents across {len(infra_clusters)} infrastructure clusters",
        ]
        if victim_count > 0:
            reasoning_parts.append(f"{victim_count} shared victim domains identified")
        if regulatory_risk:
            reasoning_parts.append(f"Regulatory exposure: {', '.join(regulatory_risk[:3])}")

        return CampaignRisk(
            campaign_id=getattr(campaign, 'campaign_id', ''),
            severity=severity,
            confidence=confidence,
            reach_score=reach_score,
            business_risk=business_risk,
            operational_risk=operational_risk,
            financial_risk={
                "estimated_loss_low": total_loss_low,
                "estimated_loss_high": total_loss_high,
                "currency": "USD",
            },
            regulatory_risk=regulatory_risk,
            reputation_risk=reputation_risk,
            likelihood=likelihood,
            priority=priority,
            overall_score=overall_score,
            reasoning="; ".join(reasoning_parts),
        )
