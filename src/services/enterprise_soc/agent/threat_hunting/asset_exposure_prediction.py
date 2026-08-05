"""
PhishGuard AI – Asset Exposure Prediction
===========================================
Phase 15: Predict asset exposure to current threats.

Estimate which assets are most exposed based on:
- Knowledge graph connections to known malicious entities
- Incident history
- Vulnerability associations
- Network exposure
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.threat_hunting.knowledge_models import (
    SOCKnowledgeType,
    SOCKnowledgeRelation,
    ThreatPrediction,
)

logger = logging.getLogger(__name__)


class AssetExposurePrediction:
    """
    Predicts asset exposure to ongoing threats.

    Analyzes the knowledge graph for connections between assets
    and known malicious entities, campaigns, or infrastructure.
    """

    def __init__(self, knowledge_graph: Any = None) -> None:
        self.knowledge_graph = knowledge_graph
        self._predictions: List[ThreatPrediction] = []

    def predict_exposed_assets(self) -> List[ThreatPrediction]:
        """Predict assets exposed to known threats."""
        predictions: List[ThreatPrediction] = []
        if not self.knowledge_graph:
            return predictions

        for node in self.knowledge_graph.get_all_nodes():
            if node.entity_type not in self._get_asset_types():
                continue

            malicious_connections = self._count_malicious_connections(node.id)
            if malicious_connections > 0:
                exposure_score = min(malicious_connections / 5.0, 1.0)
                prediction = ThreatPrediction(
                    prediction_type="asset_exposure",
                    title=f"Exposed asset: {node.name}",
                    description=f"Asset has {malicious_connections} connections to potentially malicious entities",
                    likelihood=exposure_score,
                    confidence=0.5 + (node.confidence * 0.3),
                    target_type=node.entity_type.value,
                    target_name=node.name,
                    target_id=node.id,
                    predicted_value=f"Exposure score: {exposure_score:.2f}",
                    evidence=[f"Malicious connections: {malicious_connections}",
                              f"Risk score: {node.risk_score}"],
                    model="exposure_model",
                )
                predictions.append(prediction)
                self._predictions.append(prediction)

        predictions.sort(key=lambda p: p.likelihood, reverse=True)
        return predictions[:30]

    def _count_malicious_connections(self, node_id: str) -> int:
        if not self.knowledge_graph:
            return 0
        count = 0
        neighbors = self.knowledge_graph.get_neighbors(node_id)
        for neighbor, _ in neighbors:
            if neighbor.risk_score >= 7.0 or neighbor.confidence >= 0.8:
                count += 1
        return count

    @staticmethod
    def _get_asset_types() -> set:
        return {
            SOCKnowledgeType.ENDPOINT, SOCKnowledgeType.SERVER,
            SOCKnowledgeType.WORKSTATION, SOCKnowledgeType.CLOUD_INSTANCE,
            SOCKnowledgeType.CONTAINER, SOCKnowledgeType.CLOUD_RESOURCE,
            SOCKnowledgeType.CLOUD_BUCKET, SOCKnowledgeType.DOMAIN,
        }

    def get_all_predictions(self) -> List[ThreatPrediction]:
        return self._predictions.copy()
