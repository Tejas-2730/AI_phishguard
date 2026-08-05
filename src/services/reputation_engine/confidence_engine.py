"""
PhishGuard – Confidence Engine
===============================
Computes an independent Confidence Score (0-100%) for the trust evaluation.

Confidence is based on:
  - Amount of evidence collected
  - Quality/severity of evidence
  - Number of data sources available
  - Agreement between signals
  - Data completeness

This is NEVER derived from trust_score. It's an independent metric.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


class ConfidenceEngine:
    """
    Computes confidence score for the overall trust evaluation.

    A high trust score with low confidence means "we think it's trustworthy
    but we don't have much data" — users should treat this with caution.
    """

    def compute_confidence(
        self,
        evidence_items: int,
        positive_evidence: int,
        negative_evidence: int,
        neutral_evidence: int,
        data_sources_available: int,
        total_possible_sources: int = 12,
        has_whois: bool = False,
        has_ssl: bool = False,
        has_http: bool = False,
        has_dns: bool = False,
        has_threat_intel: bool = False,
        has_html_content: bool = False,
        ml_confidence: float = 0.0,
        model_agreement: float = 0.0,
    ) -> Dict[str, Any]:
        """
        Compute confidence score (0-100).

        Args:
            evidence_items: Total number of evidence items collected
            positive_evidence: Number of positive evidence items
            negative_evidence: Number of negative evidence items
            neutral_evidence: Number of neutral evidence items
            data_sources_available: Number of data sources that returned data
            total_possible_sources: Total possible data sources
            has_whois: Whether WHOIS data was available
            has_ssl: Whether SSL data was available
            has_http: Whether HTTP data was available
            has_dns: Whether DNS data was available
            has_threat_intel: Whether threat intel was available
            has_html_content: Whether HTML content was available
            ml_confidence: ML model confidence (0-1)
            model_agreement: Agreement between ensemble models (0-1)

        Returns:
            Dict with confidence score and explanation
        """
        score = 0.0
        factors: List[Dict[str, Any]] = []

        # ── 1. Evidence Quantity (max +30) ──────────────────────────────
        ev_quantity_score = min(30, evidence_items * 3)
        score += ev_quantity_score
        factors.append({
            "factor": "evidence_quantity",
            "score": round(ev_quantity_score, 1),
            "max_possible": 30,
            "explanation": f"{evidence_items} evidence items collected",
        })

        # ── 2. Evidence Quality (max +20) ──────────────────────────────
        # High ratio of positive+negative vs neutral = better quality
        total_non_neutral = positive_evidence + negative_evidence
        if evidence_items > 0:
            quality_ratio = total_non_neutral / evidence_items
            ev_quality_score = min(20, quality_ratio * 20)
        else:
            ev_quality_score = 0
        score += ev_quality_score
        factors.append({
            "factor": "evidence_quality",
            "score": round(ev_quality_score, 1),
            "max_possible": 20,
            "explanation": f"{total_non_neutral}/{evidence_items} evidence items are decisive (not neutral)",
        })

        # ── 3. Data Source Coverage (max +25) ──────────────────────────
        source_coverage = data_sources_available / max(total_possible_sources, 1)
        src_score = min(25, source_coverage * 25)
        score += src_score
        factors.append({
            "factor": "data_source_coverage",
            "score": round(src_score, 1),
            "max_possible": 25,
            "explanation": f"{data_sources_available}/{total_possible_sources} data sources provided data",
        })

        # ── 4. ML Confidence (max +15) ─────────────────────────────────
        ml_score = ml_confidence * 15
        score += ml_score
        factors.append({
            "factor": "ml_confidence",
            "score": round(ml_score, 1),
            "max_possible": 15,
            "explanation": f"ML model confidence: {ml_confidence:.0%}",
        })

        # ── 5. Model Agreement (max +10) ───────────────────────────────
        agree_score = model_agreement * 10
        score += agree_score
        factors.append({
            "factor": "model_agreement",
            "score": round(agree_score, 1),
            "max_possible": 10,
            "explanation": f"Ensemble model agreement: {model_agreement:.0%}",
        })

        # ── Compute final score ────────────────────────────────────────
        final_score = max(0, min(100, round(score, 1)))

        # ── Confidence label ───────────────────────────────────────────
        if final_score >= 85:
            label = "high"
        elif final_score >= 60:
            label = "medium"
        else:
            label = "low"

        return {
            "confidence_score": final_score,
            "confidence_label": label,
            "factors": factors,
            "summary": self._generate_summary(final_score, evidence_items, data_sources_available),
        }

    def _generate_summary(
        self,
        score: float,
        evidence_items: int,
        data_sources: int,
    ) -> str:
        """Generate human-readable confidence summary."""
        if score >= 85:
            return f"High confidence ({score:.0f}%). {evidence_items} evidence items from {data_sources} sources provide strong signal support."
        elif score >= 60:
            return f"Moderate confidence ({score:.0f}%). {evidence_items} evidence items from {data_sources} sources provide reasonable signal support."
        elif score >= 30:
            return f"Low confidence ({score:.0f}%). Limited data available — only {evidence_items} evidence items from {data_sources} sources."
        else:
            return f"Very low confidence ({score:.0f}%). Insufficient data to make a reliable assessment."


class EvidenceQualityAnalyzer:
    """
    Analyzes the quality of evidence items.

    Helps the ConfidenceEngine understand how reliable the evidence is.
    """

    @staticmethod
    def analyze_evidence_quality(
        evidence: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """
        Analyze evidence quality metrics.

        Returns:
            Dict with quality metrics
        """
        total = len(evidence)
        if total == 0:
            return {
                "total": 0,
                "positive": 0,
                "negative": 0,
                "neutral": 0,
                "unavailable": 0,
                "avg_confidence": 0.0,
                "decisive_ratio": 0.0,
                "quality_score": 0,
            }

        positive = sum(1 for e in evidence if e.get("severity") == "positive")
        negative = sum(1 for e in evidence if e.get("severity") == "negative")
        neutral = sum(1 for e in evidence if e.get("severity") == "neutral")
        unavailable = sum(1 for e in evidence if e.get("severity") == "unavailable")

        confidences = [e.get("confidence", 0.5) for e in evidence if isinstance(e.get("confidence"), (int, float))]
        avg_confidence = sum(confidences) / max(len(confidences), 1)

        decisive = positive + negative
        decisive_ratio = decisive / max(total, 1)

        quality_score = round(
            (decisive_ratio * 50) +  # Decisive evidence is high quality
            (avg_confidence * 30) +   # High confidence = high quality
            ((1 - (unavailable / max(total, 1))) * 20),  # Available evidence is better
            1
        )

        return {
            "total": total,
            "positive": positive,
            "negative": negative,
            "neutral": neutral,
            "unavailable": unavailable,
            "avg_confidence": round(avg_confidence, 2),
            "decisive_ratio": round(decisive_ratio, 2),
            "quality_score": min(100, quality_score),
        }
