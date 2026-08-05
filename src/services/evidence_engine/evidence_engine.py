"""
PhishGuard – Evidence Engine
=============================
A structured evidence tracking system for every trust finding.

Every conclusion about a website must be backed by evidence items
with clear severity, source, confidence, and timestamp.

Rules:
  - Never fabricate evidence
  - If evidence cannot be obtained, mark as "unavailable"
  - Every recommendation must cite the evidence used
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


class EvidenceSeverity(str, Enum):
    POSITIVE = "positive"       # Green checkmark — good finding
    NEGATIVE = "negative"      # Red warning — bad finding
    NEUTRAL = "neutral"        # Gray — informational
    UNAVAILABLE = "unavailable" # Gray — couldn't be determined


class EvidenceSource(str, Enum):
    WHOIS = "whois"
    SSL = "ssl"
    DNS = "dns"
    HTTP = "http"
    HTML_CONTENT = "html_content"
    THREAT_INTEL_VT = "virustotal"
    THREAT_INTEL_GSB = "google_safe_browsing"
    THREAT_INTEL_ABUSEIPDB = "abuseipdb"
    ML_MODEL_RF = "random_forest"
    ML_MODEL_XGB = "xgboost"
    ML_MODEL_DNN = "dnn"
    ML_ENSEMBLE = "ensemble"
    SHAP = "shap"
    BUSINESS_ANALYSIS = "business_analysis"
    PRIVACY_ANALYSIS = "privacy_analysis"
    SHOPPING_ANALYSIS = "shopping_analysis"
    POPULARITY = "popularity"
    COMMUNITY = "community"
    TECHNOLOGY = "technology"
    BRAND_ANALYSIS = "brand_analysis"
    SECURITY_ANALYSIS = "security_analysis"
    CONTENT_ANALYSIS = "content_analysis"
    SCRAPING = "scraping"
    UNKNOWN = "unknown"


class TrustCategory(str, Enum):
    TECHNICAL = "technical"
    BUSINESS = "business"
    SHOPPING = "shopping"
    COMMUNITY = "community"
    PRIVACY = "privacy"
    POPULARITY = "popularity"
    THREAT_INTELLIGENCE = "threat_intelligence"
    AI_PREDICTION = "ai_prediction"


class EvidenceItem:
    """A single piece of evidence supporting or detracting from trust."""

    def __init__(
        self,
        description: str,
        severity: EvidenceSeverity,
        source: EvidenceSource,
        category: TrustCategory,
        confidence: float = 1.0,
        recommendation: Optional[str] = None,
        detail: Optional[Dict[str, Any]] = None,
    ):
        self.description = description
        self.severity = severity
        self.source = source
        self.category = category
        self.confidence = max(0.0, min(1.0, confidence))
        self.timestamp = datetime.now(timezone.utc).isoformat()
        self.recommendation = recommendation
        self.detail = detail or {}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "description": self.description,
            "severity": self.severity.value,
            "source": self.source.value,
            "category": self.category.value,
            "confidence": self.confidence,
            "timestamp": self.timestamp,
            "recommendation": self.recommendation,
            "detail": self.detail,
        }

    @staticmethod
    def positive(
        description: str,
        source: EvidenceSource,
        category: TrustCategory,
        confidence: float = 1.0,
        recommendation: Optional[str] = None,
    ) -> "EvidenceItem":
        return EvidenceItem(description, EvidenceSeverity.POSITIVE, source, category, confidence, recommendation)

    @staticmethod
    def negative(
        description: str,
        source: EvidenceSource,
        category: TrustCategory,
        confidence: float = 1.0,
        recommendation: Optional[str] = None,
    ) -> "EvidenceItem":
        return EvidenceItem(description, EvidenceSeverity.NEGATIVE, source, category, confidence, recommendation)

    @staticmethod
    def neutral(
        description: str,
        source: EvidenceSource,
        category: TrustCategory,
        confidence: float = 1.0,
        recommendation: Optional[str] = None,
    ) -> "EvidenceItem":
        return EvidenceItem(description, EvidenceSeverity.NEUTRAL, source, category, confidence, recommendation)

    @staticmethod
    def unavailable(
        description: str,
        source: EvidenceSource,
        category: TrustCategory,
    ) -> "EvidenceItem":
        return EvidenceItem(
            description, EvidenceSeverity.UNAVAILABLE, source, category,
            confidence=0.0,
            recommendation="This information could not be retrieved. Consider manual verification.",
        )


class TrustCategoryResult:
    """Result for one trust category with score, confidence, evidence."""

    def __init__(
        self,
        category: TrustCategory,
        score: int,
        confidence: str,
        reasoning: str,
        weight: float,
        evidence: Optional[List[EvidenceItem]] = None,
    ):
        self.category = category
        self.score = max(0, min(100, score))
        self.confidence = confidence  # "high" | "medium" | "low" | "unavailable"
        self.reasoning = reasoning
        self.weight = max(0.0, min(1.0, weight))
        self.evidence = evidence or []
        self.contribution = round(self.score * self.weight, 1)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "category": self.category.value,
            "score": self.score,
            "confidence": self.confidence,
            "reasoning": self.reasoning,
            "weight": self.weight,
            "contribution": self.contribution,
            "evidence_count": len(self.evidence),
            "evidence": [e.to_dict() for e in self.evidence],
        }


def compute_grade(value: int) -> str:
    """Convert a 0-100 score to an A+ through F grade."""
    if value >= 95:
        return "A+"
    elif value >= 90:
        return "A"
    elif value >= 85:
        return "A-"
    elif value >= 80:
        return "B+"
    elif value >= 75:
        return "B"
    elif value >= 70:
        return "B-"
    elif value >= 65:
        return "C+"
    elif value >= 60:
        return "C"
    elif value >= 55:
        return "C-"
    elif value >= 50:
        return "D+"
    elif value >= 45:
        return "D"
    elif value >= 40:
        return "D-"
    else:
        return "F"


def compute_confidence_label(confidence: float) -> str:
    """Convert a 0-1 confidence score to a label."""
    if confidence >= 0.85:
        return "high"
    elif confidence >= 0.50:
        return "medium"
    else:
        return "low"


class TrustEvaluationResult:
    """
    Complete trust evaluation result with all categories,
    overall scores, and all evidence items.
    """

    def __init__(
        self,
        categories: List[TrustCategoryResult],
        evidence: List[EvidenceItem],
        overall_trust_score: int,
        overall_risk_score: int,
        evidence_confidence: str,
        privacy_grade: str,
        security_grade: str,
        shopping_recommendation: str,
        executive_summary: str,
    ):
        self.categories = categories
        self.evidence = evidence
        self.overall_trust_score = max(0, min(100, overall_trust_score))
        self.overall_risk_score = max(0, min(100, overall_risk_score))
        self.evidence_confidence = evidence_confidence
        self.privacy_grade = privacy_grade
        self.security_grade = security_grade
        self.shopping_recommendation = shopping_recommendation
        self.executive_summary = executive_summary

    def to_dict(self) -> Dict[str, Any]:
        return {
            "overall_trust_score": self.overall_trust_score,
            "overall_risk_score": self.overall_risk_score,
            "evidence_confidence": self.evidence_confidence,
            "privacy_grade": self.privacy_grade,
            "security_grade": self.security_grade,
            "shopping_recommendation": self.shopping_recommendation,
            "executive_summary": self.executive_summary,
            "categories": [c.to_dict() for c in self.categories],
            "evidence": [e.to_dict() for e in self.evidence],
            "total_evidence_items": len(self.evidence),
        }
