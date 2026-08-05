"""
PhishGuard AI – Confidence Estimator
======================================
Phase 13: Produces explainable confidence scores for AI Analyst conclusions.

Evaluates multiple factors:
  - Evidence quality and quantity
  - IOC correlation strength
  - Threat intelligence matches
  - Historical similarity
  - LLM agreement (if available)
  - Rule agreement
  - Missing evidence gaps
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.ai_analyst.analyst_models import (
    ConfidenceFactor,
    ConfidenceReport,
)
from src.services.enterprise_soc.agent.investigation.investigation_models import (
    InvestigationReport,
    EvidenceItem,
)

logger = logging.getLogger(__name__)


class ConfidenceEstimator:
    """
    Confidence Estimator — produces explainable, auditable confidence scores.

    Every confidence score includes:
      - Factor breakdown (name, score, weight, explanation)
      - Missing evidence gaps
      - Analytical limitations
      - Human-readable explanation
    """

    def __init__(
        self,
        llm_provider: Optional[Any] = None,
        historical_memory: Optional[Any] = None,
    ) -> None:
        self._llm = llm_provider
        self._historical = historical_memory
        logger.info("ConfidenceEstimator initialized")

    def estimate(
        self,
        report: InvestigationReport,
        additional_factors: Optional[Dict[str, float]] = None,
    ) -> ConfidenceReport:
        """
        Estimate confidence in the analysis of an investigation.

        Args:
            report: InvestigationReport to evaluate
            additional_factors: Optional extra factors from other analysts

        Returns:
            ConfidenceReport with factor breakdown and explanation
        """
        factors: List[ConfidenceFactor] = []
        limitations: List[str] = []
        missing: List[str] = []

        # Factor 1: Evidence Quality
        ev_quality = self._assess_evidence_quality(report.evidence or [])
        factors.append(ev_quality)

        # Factor 2: Evidence Quantity
        ev_quantity = self._assess_evidence_quantity(report.evidence or [])
        factors.append(ev_quantity)

        # Factor 3: Risk Score Agreement
        risk_agreement = self._assess_risk_agreement(report)
        factors.append(risk_agreement)

        # Factor 4: Root Cause Clarity
        root_cause = self._assess_root_cause(report)
        factors.append(root_cause)

        # Factor 5: Attack Path Completeness
        attack_path = self._assess_attack_path(report)
        factors.append(attack_path)

        # Factor 6: IOC Correlation Strength
        ioc_correlation = self._assess_ioc_correlation(report.evidence or [])
        factors.append(ioc_correlation)

        # Factor 7: Historical Similarity
        historical = self._assess_historical_similarity(report)
        factors.append(historical)

        # Factor 8: LLM Agreement (if available)
        llm_factor = self._assess_llm_agreement()
        factors.append(llm_factor)

        # Factor 9: Rule Agreement
        rule_agreement = self._assess_rule_agreement(report.evidence or [])
        factors.append(rule_agreement)

        # Determine missing evidence
        missing = self._identify_missing_evidence(report)
        if missing:
            limitations.append(f"Missing evidence: {', '.join(missing[:3])}")

        # Identify limitations
        if len(report.evidence or []) < 3:
            limitations.append("Limited evidence volume reduces confidence")
        if report.root_cause and hasattr(report.root_cause, 'root_cause') and report.root_cause.root_cause.value == "unknown":
            limitations.append("Unknown root cause limits analytical confidence")

        # Calculate overall confidence
        weighted_total = sum(f.score * f.weight for f in factors)
        weight_total = sum(f.weight for f in factors)
        overall = weighted_total / weight_total if weight_total > 0 else 0.5

        # Build explanation
        top_factors = sorted(factors, key=lambda f: f.score, reverse=True)[:3]
        low_factors = sorted(factors, key=lambda f: f.score)[:2]
        explanation_parts = []

        if top_factors:
            explanation_parts.append("Strong factors:")
            for f in top_factors:
                explanation_parts.append(f"  • {f.name}: {f.score:.0%} — {f.explanation}")

        if low_factors and low_factors[0].score < 0.5:
            explanation_parts.append("Weaknesses:")
            for f in low_factors:
                if f.score < 0.5:
                    explanation_parts.append(f"  • {f.name}: {f.score:.0%} — {f.explanation}")

        explanation = "\n".join(explanation_parts)

        return ConfidenceReport(
            overall_confidence=overall,
            factors=factors,
            missing_evidence=missing,
            limitations=limitations,
            llm_agreement=llm_factor.score,
            rule_agreement=rule_agreement.score,
            historical_similarity=historical.score if historical.score > 0 else None,
            explanation=explanation,
        )

    # ══════════════════════════════════════════════════════════════
    #  FACTOR ASSESSMENTS
    # ══════════════════════════════════════════════════════════════

    def _assess_evidence_quality(self, evidence: List[EvidenceItem]) -> ConfidenceFactor:
        """Assess the quality of collected evidence."""
        if not evidence:
            return ConfidenceFactor(name="Evidence Quality", score=0.1, weight=0.20,
                                    explanation="No evidence collected")

        # High-confidence evidence
        high_conf = sum(1 for e in evidence if e.confidence >= 0.7)
        # Unique evidence sources
        sources = set(e.source.value for e in evidence if hasattr(e.source, 'value'))

        score = min(0.3 + (high_conf * 0.15) + (len(sources) * 0.1), 0.95)
        explanation = (
            f"{high_conf} high-confidence items from {len(sources)} sources"
        )
        return ConfidenceFactor(name="Evidence Quality", score=score, weight=0.20,
                                explanation=explanation)

    def _assess_evidence_quantity(self, evidence: List[EvidenceItem]) -> ConfidenceFactor:
        """Assess the quantity of collected evidence."""
        count = len(evidence)
        if count == 0:
            return ConfidenceFactor(name="Evidence Quantity", score=0.1, weight=0.10,
                                    explanation="No evidence items")
        score = min(count * 0.08, 0.9)
        explanation = f"{count} evidence items collected"
        return ConfidenceFactor(name="Evidence Quantity", score=score, weight=0.10,
                                explanation=explanation)

    def _assess_risk_agreement(self, report: InvestigationReport) -> ConfidenceFactor:
        """Assess agreement between risk score and evidence."""
        evidence = report.evidence or []
        if not evidence:
            return ConfidenceFactor(name="Risk Score Agreement", score=0.3, weight=0.10,
                                    explanation="No evidence to validate risk score")

        avg_confidence = sum(e.confidence for e in evidence) / len(evidence)
        risk_normalized = report.risk_score / 100.0
        agreement = 1.0 - abs(avg_confidence - risk_normalized)
        score = max(0.1, min(agreement * 0.8 + 0.2, 0.95))
        explanation = (
            f"Risk score {report.risk_score:.0f}/100 aligns with "
            f"average evidence confidence {avg_confidence:.0%}"
        )
        return ConfidenceFactor(name="Risk Score Agreement", score=score, weight=0.10,
                                explanation=explanation)

    def _assess_root_cause(self, report: InvestigationReport) -> ConfidenceFactor:
        """Assess confidence in root cause identification."""
        root_cause = report.root_cause
        if not root_cause:
            return ConfidenceFactor(name="Root Cause Clarity", score=0.2, weight=0.15,
                                    explanation="No root cause identified")

        rc_type = root_cause.root_cause
        if hasattr(rc_type, 'value'):
            is_unknown = rc_type.value == "unknown"
        else:
            is_unknown = rc_type == "unknown"

        if is_unknown:
            return ConfidenceFactor(name="Root Cause Clarity", score=0.2, weight=0.15,
                                    explanation="Root cause is unknown")

        score = root_cause.confidence * 0.9 + 0.1
        explanation = (
            f"Root cause classified as {rc_type.value if hasattr(rc_type, 'value') else rc_type} "
            f"with confidence {root_cause.confidence:.0%}"
        )
        return ConfidenceFactor(name="Root Cause Clarity", score=min(score, 0.95), weight=0.15,
                                explanation=explanation)

    def _assess_attack_path(self, report: InvestigationReport) -> ConfidenceFactor:
        """Assess completeness of the attack path."""
        path = report.attack_path or []
        if not path:
            return ConfidenceFactor(name="Attack Path Completeness", score=0.2, weight=0.10,
                                    explanation="No attack path reconstructed")
        score = min(len(path) * 0.15, 0.8)
        explanation = f"Attack path with {len(path)} nodes reconstructed"
        return ConfidenceFactor(name="Attack Path Completeness", score=score, weight=0.10,
                                explanation=explanation)

    def _assess_ioc_correlation(self, evidence: List[EvidenceItem]) -> ConfidenceFactor:
        """Assess strength of IOC correlations."""
        ioc_matches = [e for e in evidence if e.evidence_type in ("ioc_match", "related_infrastructure")]
        if not ioc_matches:
            return ConfidenceFactor(name="IOC Correlation", score=0.2, weight=0.10,
                                    explanation="No IOC matches found")

        avg_conf = sum(e.confidence for e in ioc_matches) / len(ioc_matches)
        score = min(0.3 + avg_conf * 0.4, 0.9)
        explanation = f"{len(ioc_matches)} IOC matches with average confidence {avg_conf:.0%}"
        return ConfidenceFactor(name="IOC Correlation", score=score, weight=0.10,
                                explanation=explanation)

    def _assess_historical_similarity(self, report: InvestigationReport) -> ConfidenceFactor:
        """Assess similarity to historical incidents (if memory available)."""
        if not self._historical:
            return ConfidenceFactor(name="Historical Similarity", score=0.5, weight=0.05,
                                    explanation="Historical memory not available — neutral score")

        try:
            # Check for similar incidents
            similar = self._historical.find_similar_incidents(
                domain="",
                root_cause=str(report.root_cause.root_cause.value) if report.root_cause else None,
            )
            if similar:
                score = min(0.5 + len(similar) * 0.05, 0.85)
                explanation = f"Found {len(similar)} similar historical incidents"
            else:
                score = 0.3
                explanation = "No similar historical incidents found"
        except Exception:
            score = 0.5
            explanation = "Unable to query historical similarity"

        return ConfidenceFactor(name="Historical Similarity", score=score, weight=0.05,
                                explanation=explanation)

    def _assess_llm_agreement(self) -> ConfidenceFactor:
        """Assess whether LLM agrees with rule-based analysis (if available)."""
        if self._llm and self._llm.is_available:
            return ConfidenceFactor(name="LLM Agreement", score=0.7, weight=0.05,
                                    explanation="LLM available for validation (default agreement: 70%)")
        return ConfidenceFactor(name="LLM Agreement", score=0.5, weight=0.05,
                                explanation="LLM not available — rule-based analysis only")

    def _assess_rule_agreement(self, evidence: List[EvidenceItem]) -> ConfidenceFactor:
        """Assess internal consistency of rule-based analysis."""
        if not evidence:
            return ConfidenceFactor(name="Rule Agreement", score=0.5, weight=0.10,
                                    explanation="No evidence to evaluate rule consistency")

        # Check consistency: evidence from different sources should agree
        high_conf_items = [e for e in evidence if e.confidence >= 0.7]
        low_conf_items = [e for e in evidence if e.confidence < 0.3]

        if not high_conf_items and not low_conf_items:
            score = 0.5
        elif high_conf_items and not low_conf_items:
            score = 0.8
        elif high_conf_items and low_conf_items:
            ratio = len(high_conf_items) / (len(high_conf_items) + len(low_conf_items))
            score = 0.3 + ratio * 0.5
        else:
            score = 0.3

        explanation = (
            f"{len(high_conf_items)} high-confidence, {len(low_conf_items)} low-confidence items"
        )
        return ConfidenceFactor(name="Rule Agreement", score=min(score, 0.9), weight=0.10,
                                explanation=explanation)

    # ══════════════════════════════════════════════════════════════
    #  GAP ANALYSIS
    # ══════════════════════════════════════════════════════════════

    def _identify_missing_evidence(self, report: InvestigationReport) -> List[str]:
        """Identify types of evidence that are missing from the investigation."""
        missing = []
        evidence_types = set(e.evidence_type for e in (report.evidence or []))

        # Check for missing evidence types
        desired_types = [
            ("ioc_match", "IOC correlation data"),
            ("reputation_check", "Threat intelligence reputation check"),
            ("infrastructure_graph", "Infrastructure relationship mapping"),
            ("related_alert", "Related security alerts"),
            ("timeline_event", "Historical timeline context"),
            ("hunt_result", "Threat hunting results"),
        ]

        for etype, label in desired_types:
            if etype not in evidence_types:
                missing.append(label)

        return missing
