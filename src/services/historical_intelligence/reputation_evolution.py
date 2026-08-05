"""
PhishGuard AI – Reputation Evolution Engine
=============================================
Part 5: Calculate how reputation evolves over time.

Calculates:
  - Trust Trend
  - Confidence Trend
  - Evidence Trend
  - Risk Trend
  - Reputation Velocity
  - Trust Stability
  - Historical Reputation Score
  - Explanations for every score
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Tuple
from collections import defaultdict

from src.services.historical_intelligence.historical_db import ScanRecord, HistoricalScanStore

logger = logging.getLogger(__name__)


@dataclass
class TrustTrend:
    """Trust score trend analysis."""
    current_score: float = 50.0
    previous_score: Optional[float] = None
    delta: float = 0.0
    direction: str = "stable"
    volatility: float = 0.0
    slope: float = 0.0
    min_score: float = 50.0
    max_score: float = 50.0
    trend_label: str = "Stable"
    explanation: str = ""


@dataclass
class ConfidenceTrend:
    """Confidence score trend analysis."""
    current_score: float = 0.5
    previous_score: Optional[float] = None
    delta: float = 0.0
    direction: str = "stable"
    volatility: float = 0.0
    trend_label: str = "Stable"
    explanation: str = ""


@dataclass
class RiskTrend:
    """Risk score trend analysis."""
    current_score: float = 0.0
    previous_score: Optional[float] = None
    delta: float = 0.0
    direction: str = "stable"
    peak_risk: float = 0.0
    volatility: float = 0.0
    trend_label: str = "Stable"
    explanation: str = ""


@dataclass
class ReputationSnapshot:
    """A complete reputation snapshot at a point in time."""
    domain: str
    timestamp: str
    trust: TrustTrend
    confidence: ConfidenceTrend
    risk: RiskTrend
    evidence_quality: str = "stable"
    reputation_velocity: float = 0.0
    trust_stability: float = 1.0
    historical_reputation_score: float = 50.0
    sample_size: int = 0
    explanations: List[str] = field(default_factory=list)


class ReputationEvolutionEngine:
    """
    Calculates how reputation evolves over time for a domain.

    Uses historical scan data to compute trends,
    velocities, stability metrics, and explanations.
    """

    def __init__(self, scan_store: Optional[HistoricalScanStore] = None) -> None:
        self.scan_store = scan_store

    def analyze_domain_reputation(
        self,
        domain: str,
        scans: Optional[List[ScanRecord]] = None,
    ) -> ReputationSnapshot:
        """
        Analyze the reputation evolution for a domain.

        Args:
            domain: The domain to analyze.
            scans: Optional pre-loaded scans. If None, loads from store.

        Returns:
            A complete ReputationSnapshot.
        """
        if scans is None and self.scan_store:
            scans = self.scan_store.get_scans_for_domain(domain)

        if not scans or len(scans) == 0:
            return ReputationSnapshot(
                domain=domain,
                timestamp=datetime.now(timezone.utc).isoformat(),
                trust=TrustTrend(explanation="No historical data available for this domain."),
                confidence=ConfidenceTrend(explanation="No historical data available."),
                risk=RiskTrend(explanation="No historical data available."),
                sample_size=0,
                explanations=["Insufficient scan data to compute reputation evolution."],
            )

        # Sort by timestamp ascending
        scans = sorted(scans, key=lambda s: s.scan_timestamp)

        trust_scores = [s.trust_score for s in scans]
        confidence_scores = [s.confidence for s in scans]
        risk_scores = [s.risk_score for s in scans]

        # Trust trend
        trust_trend = self._compute_trust_trend(trust_scores)
        trust_trend.current_score = trust_scores[-1] if trust_scores else 50.0
        trust_trend.previous_score = trust_scores[-2] if len(trust_scores) >= 2 else None
        trust_trend.delta = (trust_trend.current_score - (trust_trend.previous_score or trust_trend.current_score))

        # Confidence trend
        conf_trend = self._compute_confidence_trend(confidence_scores)
        conf_trend.current_score = confidence_scores[-1] if confidence_scores else 0.5

        # Risk trend
        risk_trend = self._compute_risk_trend(risk_scores)
        risk_trend.current_score = risk_scores[-1] if risk_scores else 0.0
        risk_trend.peak_risk = max(risk_scores) if risk_scores else 0.0

        # Evidence quality trend
        evidence_quality = self._compute_evidence_quality_trend(scans)

        # Reputation velocity (rate of change per day)
        reputation_velocity = self._compute_reputation_velocity(trust_scores, scans)

        # Trust stability (inverse of variance)
        trust_stability = self._compute_trust_stability(trust_scores)

        # Historical reputation score
        historical_score = self._compute_historical_reputation_score(trust_scores, scans)

        # Explanations
        explanations = self._generate_explanations(
            domain, trust_trend, conf_trend, risk_trend,
            evidence_quality, reputation_velocity, trust_stability,
            len(scans),
        )

        return ReputationSnapshot(
            domain=domain,
            timestamp=datetime.now(timezone.utc).isoformat(),
            trust=trust_trend,
            confidence=conf_trend,
            risk=risk_trend,
            evidence_quality=evidence_quality,
            reputation_velocity=reputation_velocity,
            trust_stability=trust_stability,
            historical_reputation_score=historical_score,
            sample_size=len(scans),
            explanations=explanations,
        )

    def compute_trend_for_scans(
        self,
        scans: List[ScanRecord],
        score_field: str = "trust_score",
    ) -> Dict[str, Any]:
        """Compute trend for an arbitrary score field across scans."""
        if not scans:
            return {"direction": "stable", "volatility": 0.0, "slope": 0.0}

        scores = []
        for scan in scans:
            val = getattr(scan, score_field, None)
            if val is not None:
                scores.append(float(val))

        if len(scores) < 2:
            return {"direction": "stable", "volatility": 0.0, "slope": 0.0}

        trend = self._compute_linear_trend(scores)
        return {
            "direction": trend["direction"],
            "volatility": round(self._compute_volatility(scores), 3),
            "slope": round(trend["slope"], 3),
            "values": scores,
        }

    # ── Internal ────────────────────────────────────────────────────

    def _compute_trust_trend(self, scores: List[float]) -> TrustTrend:
        if len(scores) < 2:
            return TrustTrend(
                min_score=scores[0] if scores else 50,
                max_score=scores[0] if scores else 50,
                explanation="Insufficient data for trend analysis.",
            )

        trend = self._compute_linear_trend(scores)
        volatility = self._compute_volatility(scores)

        direction = trend["direction"]
        label_map = {
            "increasing": "Improving Trust",
            "decreasing": "Declining Trust",
            "stable": "Stable Trust",
        }

        return TrustTrend(
            delta=scores[-1] - scores[0],
            direction=direction,
            volatility=round(volatility, 2),
            slope=round(trend["slope"], 3),
            min_score=min(scores),
            max_score=max(scores),
            trend_label=label_map.get(direction, "Stable Trust"),
            explanation=self._trend_explanation("trust", direction, scores),
        )

    def _compute_confidence_trend(self, scores: List[float]) -> ConfidenceTrend:
        if len(scores) < 2:
            return ConfidenceTrend(explanation="Insufficient data for trend analysis.")

        trend = self._compute_linear_trend(scores)
        direction = trend["direction"]

        return ConfidenceTrend(
            previous_score=scores[-2] if len(scores) >= 2 else None,
            delta=scores[-1] - scores[0],
            direction=direction,
            trend_label="Improving Confidence" if direction == "increasing"
                        else ("Declining Confidence" if direction == "decreasing" else "Stable Confidence"),
            explanation=self._trend_explanation("confidence", direction, scores),
        )

    def _compute_risk_trend(self, scores: List[float]) -> RiskTrend:
        if len(scores) < 2:
            return RiskTrend(explanation="Insufficient data for trend analysis.")

        trend = self._compute_linear_trend(scores)
        volatility = self._compute_volatility(scores)

        direction = "decreasing" if trend["slope"] < -0.5 else ("increasing" if trend["slope"] > 0.5 else "stable")
        # For risk, decreasing is good, increasing is bad
        label_map = {
            "increasing": "Rising Risk",
            "decreasing": "Declining Risk",
            "stable": "Stable Risk",
        }

        return RiskTrend(
            previous_score=scores[-2] if len(scores) >= 2 else None,
            delta=scores[-1] - scores[0],
            direction=direction,
            peak_risk=max(scores),
            volatility=round(volatility, 2),
            trend_label=label_map.get(direction, "Stable Risk"),
            explanation=self._trend_explanation("risk", direction, scores),
        )

    def _compute_evidence_quality_trend(self, scans: List[ScanRecord]) -> str:
        """Assess evidence quality trend based on contradiction count."""
        if len(scans) < 2:
            return "stable"

        contradiction_counts = [len(c.contradictions) for c in scans[-5:]]

        if len(contradiction_counts) >= 2:
            recent_avg = sum(contradiction_counts[-2:]) / 2
            if recent_avg == 0:
                return "improving"
            elif contradiction_counts[-1] > contradiction_counts[-2]:
                return "degrading"
            elif contradiction_counts[-1] < contradiction_counts[-2]:
                return "improving"
        return "stable"

    def _compute_reputation_velocity(
        self,
        scores: List[float],
        scans: List[ScanRecord],
    ) -> float:
        """Compute the rate of reputation change per day."""
        if len(scores) < 2:
            return 0.0

        first_time = scans[0].scan_timestamp
        last_time = scans[-1].scan_timestamp
        days = (last_time - first_time).total_seconds() / 86400.0

        if days < 1:
            return scores[-1] - scores[0]

        velocity = (scores[-1] - scores[0]) / days
        return round(velocity, 3)

    def _compute_trust_stability(self, scores: List[float]) -> float:
        """
        Compute trust stability as inverse of coefficient of variation.
        Returns 0.0 (unstable) to 1.0 (very stable).
        """
        if len(scores) < 3:
            return 1.0

        import statistics
        try:
            mean = statistics.mean(scores)
            stdev = statistics.stdev(scores)
            if mean == 0:
                return 1.0
            cv = stdev / abs(mean)
            stability = max(0.0, min(1.0, 1.0 - cv))
            return round(stability, 4)
        except (statistics.StatisticsError, ZeroDivisionError):
            return 1.0

    def _compute_historical_reputation_score(
        self,
        scores: List[float],
        scans: List[ScanRecord],
    ) -> float:
        """
        Compute a single historical reputation score.
        More recent scans are weighted more heavily.
        """
        if not scores:
            return 50.0

        n = len(scores)
        if n == 1:
            return scores[0]

        # Weighted average: more recent = higher weight
        weights = [0.5 + (i / n) * 0.5 for i in range(n)]
        total_weight = sum(weights)
        weighted_score = sum(s * w for s, w in zip(scores, weights)) / total_weight

        return round(weighted_score, 2)

    def _generate_explanations(
        self,
        domain: str,
        trust: TrustTrend,
        confidence: ConfidenceTrend,
        risk: RiskTrend,
        evidence_quality: str,
        velocity: float,
        stability: float,
        sample_size: int,
    ) -> List[str]:
        """Generate human-readable explanations for the reputation analysis."""
        explanations = []

        # Trust explanation
        if trust.direction == "increasing":
            explanations.append(f"Trust in {domain} is improving (trend: +{trust.slope:.2f}/scan). "
                                f"Score rose from {trust.min_score:.0f} to {trust.max_score:.0f}.")
        elif trust.direction == "decreasing":
            explanations.append(f"Trust in {domain} is declining (trend: {trust.slope:.2f}/scan). "
                                f"Scores range from {trust.min_score:.0f} to {trust.max_score:.0f}.")

        # Risk explanation
        explanations.append(
            f"Risk trend is '{risk.trend_label}' with a peak of {risk.peak_risk:.1f}."
        )

        # Stability explanation
        if stability > 0.9:
            explanations.append(f"Trust is very stable (stability: {stability:.2f}).")
        elif stability < 0.5:
            explanations.append(f"Trust is volatile (stability: {stability:.2f}). "
                                "This suggests inconsistent behavior.")

        # Velocity explanation
        if abs(velocity) > 1:
            direction = "improving" if velocity > 0 else "declining"
            explanations.append(f"Reputation is {direction} at a rate of {abs(velocity):.2f} points per day.")

        # Evidence quality
        if evidence_quality == "improving":
            explanations.append("Evidence quality is improving with fewer contradictions.")
        elif evidence_quality == "degrading":
            explanations.append("Evidence quality is degrading with more contradictions appearing.")

        # Sample size
        explanations.append(f"Analysis based on {sample_size} scan(s).")

        return explanations

    @staticmethod
    def _compute_linear_trend(scores: List[float]) -> Dict[str, Any]:
        """Simple linear regression to determine trend direction and slope."""
        n = len(scores)
        if n < 2:
            return {"direction": "stable", "slope": 0.0}

        x = list(range(n))
        x_mean = sum(x) / n
        y_mean = sum(scores) / n

        numerator = sum((xi - x_mean) * (yi - y_mean) for xi, yi in zip(x, scores))
        denominator = sum((xi - x_mean) ** 2 for xi in x)

        slope = numerator / denominator if denominator != 0 else 0.0

        # Normalize slope relative to the mean
        norm_slope = slope / y_mean if y_mean != 0 else slope

        if norm_slope > 0.02:
            direction = "increasing"
        elif norm_slope < -0.02:
            direction = "decreasing"
        else:
            direction = "stable"

        return {"direction": direction, "slope": slope}

    @staticmethod
    def _compute_volatility(scores: List[float]) -> float:
        """Compute volatility as average absolute change between consecutive scores."""
        if len(scores) < 2:
            return 0.0
        changes = [abs(scores[i] - scores[i - 1]) for i in range(1, len(scores))]
        return sum(changes) / len(changes)

    @staticmethod
    def _trend_explanation(metric: str, direction: str, scores: List[float]) -> str:
        """Generate a human-readable trend explanation."""
        if direction == "increasing":
            return f"The {metric} score is trending upward across {len(scores)} data points."
        elif direction == "decreasing":
            return f"The {metric} score is trending downward across {len(scores)} data points."
        return f"The {metric} score remains stable across {len(scores)} data points."
