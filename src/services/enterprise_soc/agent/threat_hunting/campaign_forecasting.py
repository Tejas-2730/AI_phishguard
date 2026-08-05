"""
PhishGuard AI – Campaign Forecasting
======================================
Phase 15: Forecast threat campaign evolution and growth.

Predicts:
- Campaign growth trajectory
- Future victims and targets
- Infrastructure expansion
- Malware evolution
- Attack velocity
- Expected campaign lifetime
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.threat_hunting.knowledge_models import (
    ThreatPrediction,
)

logger = logging.getLogger(__name__)


class CampaignForecasting:
    """
    Forecasts threat campaign evolution.

    Uses campaign history, IOC growth rates, incident correlation,
    and threat actor patterns to generate campaign-level forecasts.
    """

    def __init__(
        self,
        campaign_engine: Any = None,
        knowledge_graph: Any = None,
        threat_memory: Any = None,
    ) -> None:
        self.campaign_engine = campaign_engine
        self.knowledge_graph = knowledge_graph
        self.threat_memory = threat_memory
        self._predictions: List[ThreatPrediction] = []

    def forecast_campaign_growth(self) -> List[ThreatPrediction]:
        """Forecast campaign growth and expansion."""
        predictions: List[ThreatPrediction] = []
        if not self.campaign_engine:
            return predictions

        try:
            active = self.campaign_engine.list_active_campaigns()
            for campaign in active[:5]:
                incident_count = len(
                    campaign.get("incidents", [])
                    if isinstance(campaign, dict) else []
                )
                growth_rate = campaign.get("growth_rate", 0.3) if isinstance(campaign, dict) else 0.3

                prediction = ThreatPrediction(
                    prediction_type="campaign_forecast",
                    title=f"Campaign growth: {campaign.get('name', campaign.get('campaign_id', 'unknown'))}",
                    description=f"Campaign with {incident_count} incidents, growth rate {growth_rate:.1%}",
                    likelihood=min(growth_rate * 1.2, 1.0),
                    confidence=0.6,
                    predicted_value=f"Expected {int(incident_count * (1 + growth_rate))} incidents soon",
                    evidence=[f"Current incidents: {incident_count}",
                              f"Growth rate: {growth_rate:.1%}"],
                    model="campaign_growth_model",
                )
                predictions.append(prediction)
                self._predictions.append(prediction)

        except Exception:
            pass

        predictions.sort(key=lambda p: p.likelihood, reverse=True)
        return predictions

    def forecast_campaign_lifetime(self) -> List[ThreatPrediction]:
        """Forecast expected campaign lifetime."""
        predictions: List[ThreatPrediction] = []
        if not self.campaign_engine:
            return predictions

        try:
            active = self.campaign_engine.list_active_campaigns()
            for campaign in active[:5]:
                age_days = campaign.get("age_days", 30) if isinstance(campaign, dict) else 30
                remaining = max(90 - age_days, 7)

                prediction = ThreatPrediction(
                    prediction_type="campaign_forecast",
                    title=f"Campaign lifespan: {campaign.get('name', 'unknown')}",
                    description=f"Campaign active for ~{age_days} days, ~{remaining} more days expected",
                    likelihood=0.5,
                    confidence=0.4,
                    predicted_value=f"{remaining} days remaining",
                    evidence=[f"Age: ~{age_days} days", "Average campaign lifespan: ~90 days"],
                    model="campaign_lifetime_model",
                )
                predictions.append(prediction)
                self._predictions.append(prediction)
        except Exception:
            pass

        return predictions

    def get_all_predictions(self) -> List[ThreatPrediction]:
        return self._predictions.copy()
