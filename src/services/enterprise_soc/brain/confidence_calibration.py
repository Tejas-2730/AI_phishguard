"""
PhishGuard AI – SOC Brain Confidence Calibration
===================================================
Phase 16: Combine confidence from all subsystems into a single calibrated score.

Combines confidence from:
  - Detection
  - Reasoning
  - AI Analyst
  - Campaign Engine
  - Prediction Engine
  - Threat Hunt
  - Knowledge Graph

Returns overall confidence and explains the calibration mathematically.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.brain.brain_models import ConfidenceBreakdown

logger = logging.getLogger(__name__)


class ConfidenceCalibrator:
    """
    Confidence Calibrator.

    Combines confidence scores from all subsystems using weighted averaging
    with decay factors, recency weighting, and agreement scoring.
    """

    def __init__(self) -> None:
        # Default weights for each subsystem's confidence score
        self._weights = {
            "detection_confidence": 0.10,
            "reasoning_confidence": 0.20,
            "analyst_confidence": 0.20,
            "campaign_confidence": 0.15,
            "prediction_confidence": 0.10,
            "threat_hunt_confidence": 0.15,
            "knowledge_graph_confidence": 0.10,
        }
        # Recency half-life in hours (confidence from older sources decays)
        self._recency_hl_hours = 24.0
        logger.info("ConfidenceCalibrator initialized")

    def calibrate(self, context: Dict[str, Any]) -> ConfidenceBreakdown:
        """
        Calibrate confidence from all available subsystems.

        Args:
            context: Full context dict with confidence values from subsystems

        Returns:
            ConfidenceBreakdown with individual and overall scores
        """
        breakdown = ConfidenceBreakdown()

        # Extract confidence from each subsystem
        breakdown.detection_confidence = self._get_confidence(
            context, "detection_confidence", "detection", 0.5,
        )
        breakdown.reasoning_confidence = self._get_confidence(
            context, "reasoning_confidence", "reasoning", 0.5,
        )
        breakdown.analyst_confidence = self._get_confidence(
            context, "analyst_confidence", "analyst", 0.5,
        )
        breakdown.campaign_confidence = self._get_confidence(
            context, "campaign_confidence", "campaign", 0.5,
        )
        breakdown.prediction_confidence = self._get_confidence(
            context, "prediction_confidence", "prediction", 0.3,
        )
        breakdown.threat_hunt_confidence = self._get_confidence(
            context, "threat_hunt_confidence", "threat_hunt", 0.5,
        )
        breakdown.knowledge_graph_confidence = self._get_confidence(
            context, "knowledge_graph_confidence", "knowledge_graph", 0.4,
        )

        # Apply recency decay
        breakdown = self._apply_recency_decay(breakdown, context)

        # Calculate overall confidence as weighted average with agreement boost
        breakdown.overall_confidence = self._calculate_overall(breakdown, context)

        return breakdown

    def _get_confidence(
        self,
        context: Dict[str, Any],
        primary_key: str,
        fallback_prefix: str,
        default: float,
    ) -> float:
        """Get confidence from context with multiple fallback paths."""
        # Direct key
        if primary_key in context:
            return max(0.0, min(1.0, float(context[primary_key])))

        # Nested under confidence
        if "confidence" in context and isinstance(context["confidence"], dict):
            if primary_key in context["confidence"]:
                return max(0.0, min(1.0, float(context["confidence"][primary_key])))

        # Nested under the subsystem name
        if fallback_prefix in context:
            sub = context[fallback_prefix]
            if isinstance(sub, dict):
                if "confidence" in sub:
                    return max(0.0, min(1.0, float(sub["confidence"])))
                if "score" in sub:
                    return max(0.0, min(1.0, float(sub["score"])))

        # Last resort: extract from context
        for key in context:
            if fallback_prefix in key.lower() and "confidence" in key.lower():
                try:
                    return max(0.0, min(1.0, float(context[key])))
                except (ValueError, TypeError):
                    continue

        return default

    def _apply_recency_decay(
        self,
        breakdown: ConfidenceBreakdown,
        context: Dict[str, Any],
    ) -> ConfidenceBreakdown:
        """Apply recency decay to confidence scores based on data age."""
        age_hours = context.get("data_age_hours", 0)
        if age_hours <= 0:
            return breakdown

        decay = 1.0 / (1.0 + (age_hours / self._recency_hl_hours))

        # Apply decay to all confidence components
        for field in ["detection_confidence", "reasoning_confidence",
                       "analyst_confidence", "campaign_confidence",
                       "prediction_confidence", "threat_hunt_confidence",
                       "knowledge_graph_confidence"]:
            current = getattr(breakdown, field)
            setattr(breakdown, field, current * decay)

        return breakdown

    def _calculate_overall(
        self,
        breakdown: ConfidenceBreakdown,
        context: Dict[str, Any],
    ) -> float:
        """
        Calculate overall confidence as a weighted combination with agreement boost.

        Mathematical approach:
          1. Weighted average of all available confidence scores
          2. Agreement boost when multiple subsystems agree
          3. Penalty for missing confidence sources
          4. Cap at 1.0
        """
        # Gather available confidence scores with their weights
        weighted_sum = 0.0
        total_weight = 0.0
        values: List[float] = []

        for field, weight in self._weights.items():
            value = getattr(breakdown, field, 0.0)
            if value > 0.0:
                weighted_sum += value * weight
                total_weight += weight
                values.append(value)

        if total_weight == 0.0:
            return 0.0

        # Weighted average
        base_score = weighted_sum / total_weight

        # Agreement boost: when top-3 values are close, boost confidence
        if len(values) >= 3:
            sorted_vals = sorted(values, reverse=True)
            top3_avg = sum(sorted_vals[:3]) / 3
            spread = max(sorted_vals[:3]) - min(sorted_vals[:3])
            if spread < 0.2:
                agreement_boost = 0.05 * (1.0 - spread / 0.2)
                base_score = min(base_score + agreement_boost, 1.0)

        # Penalty for missing sources
        available_sources = sum(1 for v in values if v > 0.0)
        total_sources = len(self._weights)
        source_ratio = available_sources / total_sources
        if source_ratio < 0.5:
            # Penalty proportional to missing sources
            base_score *= (0.5 + source_ratio / 2)

        return max(0.0, min(1.0, base_score))

    def get_additional_factors(self, context: Dict[str, Any]) -> Dict[str, float]:
        """Get additional factors that affect confidence calibration."""
        return {
            "data_age_hours": context.get("data_age_hours", 0),
            "recency_decay_factor": 1.0 / (1.0 + context.get("data_age_hours", 0) / self._recency_hl_hours),
            "source_count": sum(
                1 for k in context if "confidence" in k.lower()
            ),
            "historical_accuracy": context.get("historical_accuracy", 0.5),
            "noise_level": context.get("noise_level", 0.0),
        }
