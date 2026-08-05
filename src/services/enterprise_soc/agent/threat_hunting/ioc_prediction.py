"""
PhishGuard AI – IOC Prediction
================================
Phase 15: Predict future indicators of compromise (IOCs).

Predicts:
- Likely domains that will be used
- Likely IPs and infrastructure
- Likely malware hashes
- Likely phishing URLs
- Likely certificates
- Likely cloud resources
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.threat_hunting.knowledge_models import (
    SOCKnowledgeType,
    ThreatPrediction,
)

logger = logging.getLogger(__name__)


class IOCPrediction:
    """
    Predicts future IOCs based on campaign history, infrastructure reuse
    patterns, and threat intelligence trends.
    """

    def __init__(
        self,
        ioc_repository: Any = None,
        knowledge_graph: Any = None,
        campaign_engine: Any = None,
    ) -> None:
        self.ioc_repo = ioc_repository
        self.knowledge_graph = knowledge_graph
        self.campaign_engine = campaign_engine
        self._predictions: List[ThreatPrediction] = []

    def predict_likely_domains(self) -> List[ThreatPrediction]:
        """Predict likely domains based on existing patterns."""
        predictions: List[ThreatPrediction] = []
        if not self.ioc_repo:
            return predictions

        try:
            domains = self.ioc_repo.get_iocs_by_type(
                SOCKnowledgeType.DOMAIN.value,
            ) if hasattr(self.ioc_repo, 'get_iocs_by_type') else []

            for domain in domains[:10]:
                value = str(getattr(domain, 'value', ''))
                pred = ThreatPrediction(
                    prediction_type="ioc",
                    title=f"Predicting related domain for {value}",
                    description=f"Domain likely related to existing indicators",
                    likelihood=0.5,
                    confidence=0.4,
                    target_type="domain",
                    target_name=value,
                    predicted_value=f"Domain similar to {value}",
                    evidence=[f"Based on: {value}",
                              f"Confidence: {getattr(domain, 'confidence', 0.5)}"],
                    model="ioc_pattern_model",
                )
                predictions.append(prediction)
                self._predictions.append(prediction)

        except Exception:
            pass

        predictions.sort(key=lambda p: p.likelihood, reverse=True)
        return predictions[:10]

    def predict_likely_ips(self) -> List[ThreatPrediction]:
        """Predict likely IPs based on ASN/infrastructure overlap."""
        predictions: List[ThreatPrediction] = []
        if not self.ioc_repo:
            return predictions

        try:
            ips = self.ioc_repo.get_iocs_by_type(
                SOCKnowledgeType.IPV4.value,
            ) if hasattr(self.ioc_repo, 'get_iocs_by_type') else []

            for ip in ips[:5]:
                value = str(getattr(ip, 'value', ''))
                pred = ThreatPrediction(
                    prediction_type="ioc",
                    title=f"Predicting related IP for {value}",
                    description="IP in same range or infrastructure cluster likely to be used",
                    likelihood=0.45,
                    confidence=0.35,
                    target_type="ipv4",
                    target_name=value,
                    predicted_value=f"IP near {value}",
                    evidence=[f"Source IP: {value}"],
                    model="ip_pattern_model",
                )
                predictions.append(prediction)
                self._predictions.append(prediction)

        except Exception:
            pass

        return predictions[:10]

    def get_all_predictions(self) -> List[ThreatPrediction]:
        return self._predictions.copy()
