"""
PhishGuard AI – SOC Brain Priority Engine
===========================================
Phase 16: Calculate multi-dimensional priorities.

Calculates:
  - Incident Priority
  - Campaign Priority
  - Business Priority
  - Threat Priority
  - Executive Priority
  - Response Priority
  - Global Priority

Considers:
  - CVSS scores
  - MITRE ATT&CK techniques
  - Business criticality
  - Identity sensitivity
  - Threat actor confidence
  - Historical success
  - Business impact
  - Blast radius
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Set

from src.services.enterprise_soc.brain.brain_models import PriorityScores

logger = logging.getLogger(__name__)


class PriorityEngine:
    """
    Global Priority Engine.

    Calculates multi-dimensional priority scores for every decision.
    Each dimension is weighted and combined into a global priority score.
    """

    def __init__(self) -> None:
        self._dimension_weights = {
            "incident_priority": 0.20,
            "campaign_priority": 0.15,
            "business_priority": 0.20,
            "threat_priority": 0.20,
            "executive_priority": 0.10,
            "response_priority": 0.15,
        }
        logger.info("PriorityEngine initialized")

    def calculate(self, context: Dict[str, Any]) -> PriorityScores:
        """
        Calculate all priority dimensions from the given context.

        Args:
            context: Full context dict with all available data

        Returns:
            PriorityScores with all dimension scores (0-1)
        """
        scores = PriorityScores()

        scores.incident_priority = self._calc_incident_priority(context)
        scores.campaign_priority = self._calc_campaign_priority(context)
        scores.business_priority = self._calc_business_priority(context)
        scores.threat_priority = self._calc_threat_priority(context)
        scores.executive_priority = self._calc_executive_priority(context)
        scores.response_priority = self._calc_response_priority(context)

        # Calculate global priority as weighted average
        scores.global_priority = self._calc_global_priority(scores)

        logger.debug(
            "Priority calculated: incident=%.3f campaign=%.3f business=%.3f "
            "threat=%.3f executive=%.3f response=%.3f global=%.3f",
            scores.incident_priority, scores.campaign_priority,
            scores.business_priority, scores.threat_priority,
            scores.executive_priority, scores.response_priority,
            scores.global_priority,
        )

        return scores

    def _calc_incident_priority(self, context: Dict[str, Any]) -> float:
        """
        Calculate incident priority based on:
          - Risk score
          - CVSS score
          - Severity
          - Number of affected entities
          - Attack complexity
          - Whether attack is active
        """
        risk_score = context.get("risk_score", 0.0) / 100.0
        cvss_score = context.get("cvss_score", 0.0) / 10.0
        severity_map = {"info": 0.1, "low": 0.2, "medium": 0.4, "high": 0.7, "critical": 1.0}
        severity = severity_map.get(context.get("severity", "low"), 0.2)
        is_active = 1.0 if context.get("is_active_attack", False) else 0.3
        entity_count = min(context.get("affected_entities", 0) / 100, 1.0)
        attack_complexity = context.get("attack_complexity", 0.5)

        # Weighted combination
        score = (
            risk_score * 0.25 +
            cvss_score * 0.20 +
            severity * 0.20 +
            is_active * 0.15 +
            entity_count * 0.10 +
            attack_complexity * 0.10
        )

        return min(score, 1.0)

    def _calc_campaign_priority(self, context: Dict[str, Any]) -> float:
        """
        Calculate campaign priority based on:
          - Campaign confidence
          - Number of campaign incidents
          - Campaign duration
          - Campaign risk score
          - Threat actor attribution confidence
        """
        campaign_conf = context.get("campaign_confidence", 0.0)
        campaign_incidents = min(context.get("campaign_incident_count", 0) / 10, 1.0)
        campaign_risk = context.get("campaign_risk_score", 0.0) / 100.0
        actor_conf = context.get("actor_attribution_confidence", 0.0)

        # Campaign age impact (older campaigns that are still active are higher priority)
        campaign_age_days = context.get("campaign_age_days", 0)
        age_factor = min(campaign_age_days / 90, 1.0) if campaign_age_days > 0 else 0.0

        if not context.get("has_campaign", False):
            campaign_conf *= 0.3  # Reduce if no campaign association

        score = (
            campaign_conf * 0.25 +
            campaign_incidents * 0.20 +
            campaign_risk * 0.25 +
            actor_conf * 0.15 +
            age_factor * 0.15
        )

        return min(score, 1.0)

    def _calc_business_priority(self, context: Dict[str, Any]) -> float:
        """
        Calculate business priority based on:
          - Business criticality
          - Business impact score
          - Identity sensitivity
          - Blast radius
          - Recovery complexity
          - Financial impact
        """
        business_criticality = context.get("business_criticality", 0.0)
        business_impact = context.get("business_impact", 0.0)
        identity_sensitivity = context.get("identity_sensitivity", 0.0)
        blast_radius = context.get("blast_radius", 0.0)
        recovery_complexity = context.get("recovery_complexity", 0.5)
        financial_impact = min(context.get("financial_impact", 0.0) / 1000000, 1.0)

        score = (
            business_criticality * 0.25 +
            business_impact * 0.20 +
            identity_sensitivity * 0.15 +
            blast_radius * 0.20 +
            recovery_complexity * 0.10 +
            financial_impact * 0.10
        )

        return min(score, 1.0)

    def _calc_threat_priority(self, context: Dict[str, Any]) -> float:
        """
        Calculate threat priority based on:
          - Threat actor confidence
          - Threat actor sophistication
          - MITRE ATT&CK technique severity
          - Number of MITRE techniques
          - Threat industry relevance
        """
        actor_conf = context.get("actor_confidence", 0.0)
        actor_sophistication = context.get("actor_sophistication", 0.5)
        mitre_severity = context.get("mitre_severity", 0.5)
        mitre_count = min(context.get("mitre_technique_count", 0) / 20, 1.0)
        industry_relevance = context.get("industry_relevance", 0.3)

        if not context.get("has_threat_actor", False):
            actor_conf *= 0.2

        score = (
            actor_conf * 0.20 +
            actor_sophistication * 0.15 +
            mitre_severity * 0.30 +
            mitre_count * 0.20 +
            industry_relevance * 0.15
        )

        return min(score, 1.0)

    def _calc_executive_priority(self, context: Dict[str, Any]) -> float:
        """
        Calculate executive priority based on:
          - Regulatory impact
          - Public exposure risk
          - Customer data involvement
          - Compliance violations
          - Executive attention level
        """
        regulatory_impact = context.get("regulatory_impact", 0.0)
        public_exposure = context.get("public_exposure_risk", 0.0)
        customer_data = 0.8 if context.get("has_customer_data", False) else 0.2
        compliance_risk = context.get("compliance_risk", 0.0)
        executive_attention = context.get("executive_attention", 0.2)

        score = (
            regulatory_impact * 0.25 +
            public_exposure * 0.20 +
            customer_data * 0.20 +
            compliance_risk * 0.20 +
            executive_attention * 0.15
        )

        return min(score, 1.0)

    def _calc_response_priority(self, context: Dict[str, Any]) -> float:
        """
        Calculate response priority based on:
          - Urgency (time-sensitive)
          - Available response tools
          - Historical response success
          - Automation capability
          - Required approval level
        """
        urgency = context.get("urgency", 0.5)
        tools_available = min(context.get("response_tools_available", 0) / 10, 1.0)
        historical_success = context.get("historical_response_success", 0.5)
        automation_ready = 1.0 if context.get("can_automate", False) else 0.3
        approval_needed = 0.3 if context.get("requires_executive_approval", False) else 0.8

        score = (
            urgency * 0.25 +
            tools_available * 0.20 +
            historical_success * 0.20 +
            automation_ready * 0.20 +
            approval_needed * 0.15
        )

        return min(score, 1.0)

    def _calc_global_priority(self, scores: PriorityScores) -> float:
        """
        Calculate global priority as a weighted combination of all dimensions.
        Uses the configured dimension weights.
        """
        weighted_sum = (
            scores.incident_priority * self._dimension_weights["incident_priority"] +
            scores.campaign_priority * self._dimension_weights["campaign_priority"] +
            scores.business_priority * self._dimension_weights["business_priority"] +
            scores.threat_priority * self._dimension_weights["threat_priority"] +
            scores.executive_priority * self._dimension_weights["executive_priority"] +
            scores.response_priority * self._dimension_weights["response_priority"]
        )

        return min(weighted_sum, 1.0)

    def get_dimension_weights(self) -> Dict[str, float]:
        """Get the current dimension weights."""
        return dict(self._dimension_weights)

    def set_dimension_weights(self, weights: Dict[str, float]) -> bool:
        """
        Set custom dimension weights.
        All weights must sum to approximately 1.0.
        """
        total = sum(weights.values())
        if abs(total - 1.0) > 0.01:
            logger.warning("Dimension weights sum to %.3f, expected 1.0", total)
            return False

        valid_keys = set(self._dimension_weights.keys())
        for key in weights:
            if key not in valid_keys:
                logger.warning("Unknown dimension: %s", key)
                return False

        self._dimension_weights.update(weights)
        logger.info("Dimension weights updated: %s", weights)
        return True
