import logging
from typing import Any, Dict

logger = logging.getLogger(__name__)

class TrustConfidenceService:
    def calculate_confidence(
        self,
        has_whois: bool,
        has_ssl: bool,
        has_reviews: bool,
        has_business: bool,
        predictors_count: int,
        matching_predictions: int
    ) -> Dict[str, Any]:
        """
        Determines the Trust, Model, Evidence, and Data Completeness confidence layers (High, Medium, Low).
        """
        # 1. Trust Confidence
        # Derived from core trust rating reliability
        trust_confidence = "Low"
        if has_ssl and has_whois:
            trust_confidence = "High" if has_business else "Medium"

        # 2. Model Confidence
        # Ratio of consensus between ensemble estimators
        model_ratio = (matching_predictions / max(1, predictors_count))
        if model_ratio >= 0.85:
            model_confidence = "High"
        elif model_ratio >= 0.50:
            model_confidence = "Medium"
        else:
            model_confidence = "Low"

        # 3. Evidence Confidence
        evidence_points = 0
        if has_whois: evidence_points += 1
        if has_ssl: evidence_points += 1
        if has_reviews: evidence_points += 1
        if has_business: evidence_points += 1

        if evidence_points >= 3:
            evidence_confidence = "High"
        elif evidence_points == 2:
            evidence_confidence = "Medium"
        else:
            evidence_confidence = "Low"

        # 4. Data Completeness
        completeness_ratio = (evidence_points / 4.0) * 100
        if completeness_ratio >= 75.0:
            completeness = "High"
        elif completeness_ratio >= 50.0:
            completeness = "Medium"
        else:
            completeness = "Low"

        return {
            "trust_confidence": trust_confidence,
            "model_confidence": model_confidence,
            "evidence_confidence": evidence_confidence,
            "data_completeness": completeness
        }
