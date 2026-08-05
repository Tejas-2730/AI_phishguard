"""
PhishGuard AI – Predictive Analytics
======================================
Part 13: Forecasting and probability estimates.

Estimates:
  - Expected Trust
  - Expected Risk
  - Expected Confidence
  - Expected Reputation
  - Probability of infrastructure change
  - Probability of certificate rotation
  - Probability of blacklist appearance

These are forecasts only. Does NOT fabricate certainty.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Tuple

from src.services.historical_intelligence.historical_db import ScanRecord, HistoricalScanStore

logger = logging.getLogger(__name__)


@dataclass
class Forecast:
    """A forecast for a specific metric."""
    metric: str = ""
    current_value: float = 0.0
    predicted_value: float = 0.0
    lower_bound: float = 0.0
    upper_bound: float = 0.0
    confidence_interval: float = 0.95
    prediction_horizon_days: int = 30
    trend_direction: str = "stable"
    data_points: int = 0
    reliability: str = "low"
    explanation: str = ""


@dataclass
class TrendForecast:
    """Complete trend forecast for a domain."""
    domain: str = ""
    trust: Forecast = field(default_factory=lambda: Forecast(metric="trust"))
    risk: Forecast = field(default_factory=lambda: Forecast(metric="risk"))
    confidence: Forecast = field(default_factory=lambda: Forecast(metric="confidence"))
    reputation: Forecast = field(default_factory=lambda: Forecast(metric="reputation"))
    generated_at: str = ""


@dataclass
class ProbabilityEstimate:
    """A probability estimate for a specific event."""
    event: str = ""
    probability: float = 0.0
    time_horizon_days: int = 30
    confidence: float = 0.5
    basis: str = ""
    explanation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event": self.event,
            "probability": round(self.probability, 3),
            "time_horizon_days": self.time_horizon_days,
            "confidence": round(self.confidence, 3),
            "basis": self.basis,
            "explanation": self.explanation,
        }


class PredictiveAnalyticsEngine:
    """
    Generates forecasts and probability estimates based on
    historical scan data.

    Uses simple statistical methods (linear regression, trend analysis)
    to estimate future values. All forecasts include confidence bounds
    and reliability assessments.
    """

    def __init__(self, scan_store: Optional[HistoricalScanStore] = None) -> None:
        self.scan_store = scan_store

    def forecast_domain(
        self,
        domain: str,
        horizon_days: int = 30,
    ) -> TrendForecast:
        """
        Generate a complete forecast for a domain.

        Args:
            domain: The domain to forecast.
            horizon_days: Prediction horizon in days.

        Returns:
            A TrendForecast with trust, risk, confidence, and reputation forecasts.
        """
        if not self.scan_store:
            return TrendForecast(domain=domain)

        scans = self.scan_store.get_scans_for_domain(domain, limit=50)
        scans = sorted(scans, key=lambda s: s.scan_timestamp)

        if len(scans) < 2:
            return TrendForecast(
                domain=domain,
                generated_at=datetime.now(timezone.utc).isoformat(),
            )

        trust_scores = [s.trust_score for s in scans]
        risk_scores = [s.risk_score for s in scans]
        confidence_scores = [s.confidence for s in scans]

        now = datetime.now(timezone.utc).isoformat()

        trust_forecast = self._forecast_metric(
            metric="trust",
            scores=trust_scores,
            horizon_days=horizon_days,
            min_val=0, max_val=100,
        )

        risk_forecast = self._forecast_metric(
            metric="risk",
            scores=risk_scores,
            horizon_days=horizon_days,
            min_val=0, max_val=100,
        )

        confidence_forecast = self._forecast_metric(
            metric="confidence",
            scores=confidence_scores,
            horizon_days=horizon_days,
            min_val=0, max_val=1,
        )

        reputation_forecast = self._forecast_metric(
            metric="reputation",
            scores=trust_scores,
            horizon_days=horizon_days,
            min_val=0, max_val=100,
        )

        return TrendForecast(
            domain=domain,
            trust=trust_forecast,
            risk=risk_forecast,
            confidence=confidence_forecast,
            reputation=reputation_forecast,
            generated_at=now,
        )

    def estimate_probabilities(
        self,
        domain: str,
    ) -> List[ProbabilityEstimate]:
        """
        Estimate probabilities for various future events.

        Args:
            domain: The domain to analyze.

        Returns:
            List of probability estimates.
        """
        if not self.scan_store:
            return []

        scans = self.scan_store.get_scans_for_domain(domain, limit=50)
        scans = sorted(scans, key=lambda s: s.scan_timestamp)

        if len(scans) < 2:
            return [
                ProbabilityEstimate(
                    event="infrastructure_change",
                    probability=0.3,
                    confidence=0.2,
                    basis="Insufficient historical data",
                    explanation="Not enough scan history to make reliable probability estimates.",
                )
            ]

        estimates: List[ProbabilityEstimate] = []

        # 1. Probability of infrastructure change
        infra_prob = self._estimate_infrastructure_change_probability(scans)
        estimates.append(infra_prob)

        # 2. Probability of certificate rotation
        cert_prob = self._estimate_certificate_rotation_probability(scans)
        estimates.append(cert_prob)

        # 3. Probability of blacklist appearance
        blacklist_prob = self._estimate_blacklist_probability(scans)
        estimates.append(blacklist_prob)

        # 4. Probability of trust score change (>10 points)
        trust_change_prob = self._estimate_trust_change_probability(scans)
        estimates.append(trust_change_prob)

        # 5. Probability of verdict reversal
        verdict_prob = self._estimate_verdict_change_probability(scans)
        estimates.append(verdict_prob)

        return estimates

    # ── Internal Forecasting ────────────────────────────────────────

    def _forecast_metric(
        self,
        metric: str,
        scores: List[float],
        horizon_days: int = 30,
        min_val: float = 0,
        max_val: float = 100,
    ) -> Forecast:
        """Generate a forecast for a single metric using linear regression."""
        n = len(scores)
        if n < 2:
            return Forecast(
                metric=metric,
                current_value=scores[-1] if scores else 50,
                data_points=n,
                reliability="insufficient",
                explanation="Insufficient data for forecasting.",
            )

        # Simple linear regression
        x = list(range(n))
        x_mean = sum(x) / n
        y_mean = sum(scores) / n

        numerator = sum((xi - x_mean) * (yi - y_mean) for xi, yi in zip(x, scores))
        denominator = sum((xi - x_mean) ** 2 for xi in x)

        slope = numerator / denominator if denominator != 0 else 0.0
        intercept = y_mean - slope * x_mean

        # Project forward
        future_x = n + horizon_days  # Assume 1 data point per day (simplified)
        predicted = intercept + slope * future_x
        predicted = max(min_val, min(max_val, predicted))

        # Confidence bounds (wider for longer horizons)
        std_err = self._compute_standard_error(scores, [intercept + slope * xi for xi in x])
        bound_width = std_err * (1 + horizon_days * 0.02)
        lower = max(min_val, predicted - bound_width)
        upper = min(max_val, predicted + bound_width)

        # Trend direction
        norm_slope = slope / y_mean if y_mean != 0 else slope
        direction = "increasing" if norm_slope > 0.02 else ("decreasing" if norm_slope < -0.02 else "stable")

        # Reliability
        reliability = self._compute_forecast_reliability(n, std_err, direction)

        # Explanation
        explanation = self._forecast_explanation(metric, direction, predicted, reliability)

        return Forecast(
            metric=metric,
            current_value=scores[-1],
            predicted_value=round(predicted, 2),
            lower_bound=round(lower, 2),
            upper_bound=round(upper, 2),
            prediction_horizon_days=horizon_days,
            trend_direction=direction,
            data_points=n,
            reliability=reliability,
            explanation=explanation,
        )

    def _estimate_infrastructure_change_probability(
        self,
        scans: List[ScanRecord],
    ) -> ProbabilityEstimate:
        """Estimate probability of infrastructure change in the next 30 days."""
        # Count historical changes
        from src.services.historical_intelligence.change_detection import ChangeDetectionEngine
        detector = ChangeDetectionEngine()
        changes = 0
        total_pairs = 0

        for i in range(1, len(scans)):
            detected = detector.detect_changes(scans[i - 1], scans[i])
            infra_changes = [
                c for c in detected
                if c.change_type.value in ("hosting_changed", "ip_address_changed", "dns_changed")
            ]
            if infra_changes:
                changes += 1
            total_pairs += 1

        # Base rate + historical rate
        base_prob = 0.15
        historical_rate = changes / max(total_pairs, 1)
        probability = min(0.95, base_prob + historical_rate * 0.5)

        # More scans = more confidence
        confidence = min(0.8, len(scans) * 0.05)

        return ProbabilityEstimate(
            event="infrastructure_change",
            probability=round(probability, 3),
            confidence=round(confidence, 3),
            basis=f"Based on {total_pairs} scan pair(s) with {changes} past infrastructure change(s)",
            explanation=self._prob_explanation("Infrastructure changes", probability, confidence),
        )

    def _estimate_certificate_rotation_probability(
        self,
        scans: List[ScanRecord],
    ) -> ProbabilityEstimate:
        """Estimate probability of certificate rotation."""
        from src.services.historical_intelligence.change_detection import ChangeDetectionEngine
        detector = ChangeDetectionEngine()
        rotations = 0
        total_pairs = 0

        for i in range(1, len(scans)):
            detected = detector.detect_changes(scans[i - 1], scans[i])
            cert_changes = [c for c in detected if c.change_type == ChangeType.CERTIFICATE_CHANGED]
            if cert_changes:
                rotations += 1
            total_pairs += 1

        base_prob = 0.1
        historical_rate = rotations / max(total_pairs, 1)
        probability = min(0.9, base_prob + historical_rate * 0.6)
        confidence = min(0.7, len(scans) * 0.04)

        return ProbabilityEstimate(
            event="certificate_rotation",
            probability=round(probability, 3),
            confidence=round(confidence, 3),
            basis=f"Based on {total_pairs} scan pair(s) with {rotations} past rotation(s)",
            explanation=self._prob_explanation("Certificate rotation", probability, confidence),
        )

    def _estimate_blacklist_probability(
        self,
        scans: List[ScanRecord],
    ) -> ProbabilityEstimate:
        """Estimate probability of appearing on a blacklist."""
        blacklist_count = 0
        for scan in scans:
            ti = scan.collector_results.get("threat_intel", {})
            if ti.get("virustotal_malicious", 0) or ti.get("gsb_unsafe", False):
                blacklist_count += 1

        blacklist_rate = blacklist_count / max(len(scans), 1)

        # If already blacklisted, probability of remaining blacklisted
        if blacklist_count > 0:
            probability = min(0.9, blacklist_rate + 0.2)
        else:
            probability = 0.1  # Low base rate for clean domains

        confidence = min(0.7, len(scans) * 0.05)

        return ProbabilityEstimate(
            event="blacklist_appearance",
            probability=round(probability, 3),
            confidence=round(confidence, 3),
            basis=f"Domain was blacklisted in {blacklist_count} of {len(scans)} scans",
            explanation=self._prob_explanation("Blacklist appearance", probability, confidence),
        )

    def _estimate_trust_change_probability(
        self,
        scans: List[ScanRecord],
    ) -> ProbabilityEstimate:
        """Estimate probability of significant trust change (>10 points)."""
        large_changes = 0
        for i in range(1, len(scans)):
            delta = abs(scans[i].trust_score - scans[i - 1].trust_score)
            if delta > 10:
                large_changes += 1

        rate = large_changes / max(len(scans) - 1, 1)
        probability = min(0.9, rate + 0.05)
        confidence = min(0.8, len(scans) * 0.05)

        return ProbabilityEstimate(
            event="significant_trust_change",
            probability=round(probability, 3),
            confidence=round(confidence, 3),
            basis=f"Historical rate: {large_changes} changes in {len(scans) - 1} scan pairs",
            explanation=self._prob_explanation("A significant trust change", probability, confidence),
        )

    def _estimate_verdict_change_probability(
        self,
        scans: List[ScanRecord],
    ) -> ProbabilityEstimate:
        """Estimate probability of verdict reversal."""
        reversals = 0
        for i in range(1, len(scans)):
            if scans[i].final_verdict != scans[i - 1].final_verdict:
                reversals += 1

        rate = reversals / max(len(scans) - 1, 1)
        probability = min(0.8, rate + 0.02)
        confidence = min(0.7, len(scans) * 0.05)

        return ProbabilityEstimate(
            event="verdict_reversal",
            probability=round(probability, 3),
            confidence=round(confidence, 3),
            basis=f"{reversals} verdict reversal(s) in {len(scans)} scans",
            explanation=self._prob_explanation("A verdict reversal", probability, confidence),
        )

    # ── Utility ─────────────────────────────────────────────────────

    @staticmethod
    def _compute_standard_error(actual: List[float], predicted: List[float]) -> float:
        """Compute standard error of the estimate."""
        n = len(actual)
        if n < 2:
            return 5.0
        residuals = [a - p for a, p in zip(actual, predicted)]
        mse = sum(r ** 2 for r in residuals) / (n - 2)
        return mse ** 0.5 if mse >= 0 else 5.0

    @staticmethod
    def _compute_forecast_reliability(
        data_points: int,
        std_error: float,
        direction: str,
    ) -> str:
        """Assess forecast reliability."""
        if data_points < 3:
            return "very_low"
        elif data_points < 5:
            return "low"
        elif data_points < 10:
            return "medium"
        elif std_error > 20:
            return "low"
        elif std_error > 10:
            return "medium"
        return "high"

    @staticmethod
    def _forecast_explanation(
        metric: str,
        direction: str,
        predicted: float,
        reliability: str,
    ) -> str:
        """Generate forecast explanation."""
        if reliability == "very_low" or reliability == "insufficient":
            return f"Forecast for {metric} is not yet reliable — more data needed."

        metric_name = metric.replace("_", " ").title()

        if direction == "increasing":
            return (
                f"{metric_name} is projected to reach {predicted:.1f} within the forecast window. "
                f"Trend is upward with {reliability} reliability."
            )
        elif direction == "decreasing":
            return (
                f"{metric_name} may decline to {predicted:.1f}. "
                f"Trend is downward with {reliability} reliability."
            )
        return (
            f"{metric_name} is expected to remain near {predicted:.1f}. "
            f"Trend is stable with {reliability} reliability."
        )

    @staticmethod
    def _prob_explanation(event: str, probability: float, confidence: float) -> str:
        """Generate probability explanation."""
        level = "very likely" if probability >= 0.7 else (
            "likely" if probability >= 0.5 else (
                "possible" if probability >= 0.3 else "unlikely"
            )
        )
        conf_level = "high" if confidence >= 0.7 else (
            "moderate" if confidence >= 0.4 else "low"
        )
        return f"{event} are {level} (p={probability:.1%}) with {conf_level} confidence."
