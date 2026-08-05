"""
PhishGuard AI – Identity Prediction
=====================================
Phase 15: Predict identity-based attacks and credential threats.

Predicts:
- Compromised credentials
- Privilege escalation attempts
- Unauthorized access patterns
- Account takeover risks
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.threat_hunting.knowledge_models import (
    SOCKnowledgeType,
    ThreatPrediction,
)

logger = logging.getLogger(__name__)


class IdentityPrediction:
    """
    Predicts identity-based threats.

    Analyzes user/service account entities in the knowledge graph
    and their connections to compromised infrastructure, phishing
    campaigns, and credential theft indicators.
    """

    def __init__(self, knowledge_graph: Any = None) -> None:
        self.knowledge_graph = knowledge_graph
        self._predictions: List[ThreatPrediction] = []

    def predict_compromised_identities(self) -> List[ThreatPrediction]:
        """Predict identities that may be compromised."""
        predictions: List[ThreatPrediction] = []
        if not self.knowledge_graph:
            return predictions

        identity_types = {
            SOCKnowledgeType.USER, SOCKnowledgeType.SERVICE_ACCOUNT,
            SOCKnowledgeType.CLOUD_ACCOUNT,
        }

        for node in self.knowledge_graph.get_all_nodes():
            if node.entity_type not in identity_types:
                continue

            risk_factors = self._assess_identity_risk(node.id)
            if risk_factors["risk_score"] >= 0.4:
                prediction = ThreatPrediction(
                    prediction_type="identity",
                    title=f"Identity risk: {node.name}",
                    description=f"Identity shows {len(risk_factors['factors'])} risk indicators",
                    likelihood=risk_factors["risk_score"],
                    confidence=0.5,
                    target_type=node.entity_type.value,
                    target_name=node.name,
                    target_id=node.id,
                    predicted_value=f"Risk score: {risk_factors['risk_score']:.2f}",
                    evidence=risk_factors["factors"],
                    model="identity_risk_model",
                )
                predictions.append(prediction)
                self._predictions.append(prediction)

        predictions.sort(key=lambda p: p.likelihood, reverse=True)
        return predictions[:20]

    def predict_privilege_escalation(self) -> List[ThreatPrediction]:
        """Predict privilege escalation attempts."""
        predictions: List[ThreatPrediction] = []
        if not self.knowledge_graph:
            return predictions

        privileged_types = {
            SOCKnowledgeType.SERVICE_ACCOUNT, SOCKnowledgeType.CLOUD_ACCOUNT,
        }

        for node in self.knowledge_graph.get_all_nodes():
            if node.entity_type not in privileged_types:
                continue
            if node.risk_score >= 5.0:
                prediction = ThreatPrediction(
                    prediction_type="identity",
                    title=f"Privilege escalation risk: {node.name}",
                    description="Privileged account with elevated risk score",
                    likelihood=node.risk_score / 10,
                    confidence=0.5,
                    target_type=node.entity_type.value,
                    target_name=node.name,
                    target_id=node.id,
                    predicted_value="Privilege escalation likely",
                    evidence=[f"Risk score: {node.risk_score}",
                              "Privileged account type",
                              "Elevated risk indicators"],
                    model="privilege_escalation_model",
                )
                predictions.append(prediction)
                self._predictions.append(prediction)

        return predictions[:10]

    def _assess_identity_risk(self, node_id: str) -> Dict[str, Any]:
        """Assess identity risk factors."""
        factors: List[str] = []
        risk_score = 0.0
        if not self.knowledge_graph:
            return {"risk_score": 0.0, "factors": factors}

        node = self.knowledge_graph.get_node(node_id)
        if not node:
            return {"risk_score": 0.0, "factors": factors}

        risk_score = node.risk_score / 10
        if node.risk_score >= 7.0:
            factors.append("High entity risk score")

        neighbors = self.knowledge_graph.get_neighbors(node_id)
        for neighbor, rel in neighbors:
            if neighbor.risk_score >= 7.0:
                factors.append(f"Connected to high-risk: {neighbor.name} ({rel.relation_type.value})")
                risk_score = min(risk_score + 0.2, 1.0)

        return {"risk_score": risk_score, "factors": factors}

    def get_all_predictions(self) -> List[ThreatPrediction]:
        return self._predictions.copy()
