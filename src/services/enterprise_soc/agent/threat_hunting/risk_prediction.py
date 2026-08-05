"""
PhishGuard AI – Risk Prediction
=================================
Phase 15: Predict future security risks across assets and identities.

Estimates:
- Most vulnerable assets
- High-risk identities
- Critical endpoint exposure
- Cloud resource exposure
- Business unit / supply chain exposure
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.threat_hunting.knowledge_models import (
    SOCKnowledgeType,
    ThreatPrediction,
)

logger = logging.getLogger(__name__)


class RiskPredictionEngine:
    """
    Predicts future security risks across the organization.

    Uses knowledge graph entity risk scores, historical incident patterns,
    and exposure analysis to forecast risk evolution.
    """

    def __init__(self, knowledge_graph: Any = None, campaign_engine: Any = None) -> None:
        self.knowledge_graph = knowledge_graph
        self.campaign_engine = campaign_engine
        self._predictions: List[ThreatPrediction] = []

    def predict_vulnerable_assets(
        self, min_risk_threshold: float = 6.0,
    ) -> List[ThreatPrediction]:
        """Predict the most vulnerable assets."""
        predictions: List[ThreatPrediction] = []
        if not self.knowledge_graph:
            return predictions

        endpoint_types = {
            SOCKnowledgeType.ENDPOINT, SOCKnowledgeType.SERVER,
            SOCKnowledgeType.WORKSTATION, SOCKnowledgeType.CLOUD_INSTANCE,
            SOCKnowledgeType.CONTAINER,
        }

        for node in self.knowledge_graph.get_all_nodes():
            if node.entity_type in endpoint_types and node.risk_score >= min_risk_threshold:
                prediction = ThreatPrediction(
                    prediction_type="risk",
                    title=f"High-risk asset: {node.name}",
                    description=f"Asset has risk score {node.risk_score}/10",
                    likelihood=min(node.risk_score / 10, 1.0),
                    confidence=0.6,
                    target_type=node.entity_type.value,
                    target_name=node.name,
                    target_id=node.id,
                    predicted_value=f"Risk score {node.risk_score:.1f}",
                    evidence=[f"Risk score: {node.risk_score}", f"Severity: {node.severity}"],
                    model="asset_risk_model",
                )
                predictions.append(prediction)
                self._predictions.append(prediction)

        predictions.sort(key=lambda p: p.likelihood, reverse=True)
        return predictions[:20]

    def predict_high_risk_identities(
        self, min_risk_threshold: float = 5.0,
    ) -> List[ThreatPrediction]:
        """Predict high-risk identities."""
        predictions: List[ThreatPrediction] = []
        if not self.knowledge_graph:
            return predictions

        identity_types = {
            SOCKnowledgeType.USER, SOCKnowledgeType.SERVICE_ACCOUNT,
            SOCKnowledgeType.CLOUD_ACCOUNT,
        }

        for node in self.knowledge_graph.get_all_nodes():
            if node.entity_type in identity_types and node.risk_score >= min_risk_threshold:
                prediction = ThreatPrediction(
                    prediction_type="risk",
                    title=f"High-risk identity: {node.name}",
                    description=f"Identity at risk ({node.risk_score:.1f}/10)",
                    likelihood=node.risk_score / 10,
                    confidence=0.55,
                    target_type=node.entity_type.value,
                    target_name=node.name,
                    target_id=node.id,
                    predicted_value=f"Identity risk score {node.risk_score}",
                    evidence=[f"Entity risk: {node.risk_score}", f"Confidence: {node.confidence}"],
                    model="identity_risk_model",
                )
                predictions.append(prediction)
                self._predictions.append(prediction)

        predictions.sort(key=lambda p: p.likelihood, reverse=True)
        return predictions[:20]

    def get_all_predictions(self) -> List[ThreatPrediction]:
        return self._predictions.copy()
