"""
PhishGuard AI – Intelligence Recommendation Engine
====================================================
Part 10: Generate evidence-backed intelligence recommendations.

Recommendations include:
  - Monitor
  - Block
  - Allow
  - Investigate
  - Escalate
  - Notify
  - Rescan
  - Watch Infrastructure
  - Watch Campaign

Each recommendation includes:
  - Priority
  - Confidence
  - Reason
  - Supporting Evidence
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set

logger = logging.getLogger(__name__)


class RecommendationPriority(str, Enum):
    """Priority levels for recommendations."""
    IMMEDIATE = "immediate"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class RecommendationAction(str, Enum):
    """Types of recommended actions."""
    BLOCK = "block"
    ALLOW = "allow"
    MONITOR = "monitor"
    INVESTIGATE = "investigate"
    ESCALATE = "escalate"
    NOTIFY = "notify"
    RESCAN = "rescan"
    WATCH_INFRASTRUCTURE = "watch_infrastructure"
    WATCH_CAMPAIGN = "watch_campaign"
    NO_ACTION = "no_action"


@dataclass
class IntelligenceRecommendation:
    """A single intelligence recommendation."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    action: RecommendationAction = RecommendationAction.MONITOR
    priority: RecommendationPriority = RecommendationPriority.LOW
    confidence: float = 0.5
    reason: str = ""
    supporting_evidence: List[str] = field(default_factory=list)
    source: str = ""
    target_domain: str = ""
    expires_at: Optional[str] = None
    timestamp: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "action": self.action.value,
            "priority": self.priority.value,
            "confidence": round(self.confidence, 3),
            "reason": self.reason,
            "supporting_evidence": self.supporting_evidence[:5],
            "source": self.source,
            "target_domain": self.target_domain,
            "timestamp": self.timestamp,
        }


class IntelligenceRecommendationEngine:
    """
    Generates evidence-backed intelligence recommendations.

    Combines signals from all Phases to produce actionable
    recommendations with clear reasoning and supporting evidence.
    """

    def __init__(self) -> None:
        self._recommendations: Dict[str, List[IntelligenceRecommendation]] = {}

    def evaluate_domain(
        self,
        domain: str,
        collector_results: Dict[str, Any],
        additional_context: Optional[Dict[str, Any]] = None,
    ) -> List[IntelligenceRecommendation]:
        """
        Evaluate a domain and generate recommendations.

        Args:
            domain: The domain to evaluate.
            collector_results: Collector outputs.
            additional_context: Optional context (attribution, correlations, etc.)

        Returns:
            List of IntelligenceRecommendation objects.
        """
        now = datetime.now(timezone.utc).isoformat()
        recommendations: List[IntelligenceRecommendation] = []

        # Extract signals
        ti = collector_results.get("threat_intel", {})
        whois = collector_results.get("whois", {})
        ssl = collector_results.get("ssl_certificate", {})
        http = collector_results.get("http_response", {})
        brand = collector_results.get("brand_detection", {})

        vt_mal = ti.get("virustotal_malicious", 0)
        gsb_unsafe = ti.get("gsb_unsafe", False)
        age = whois.get("domain_age_days", 365)
        brand_impersonation = isinstance(brand, dict) and brand.get("impersonation_detected", False)
        ssl_valid = ssl.get("certificate_valid", True)

        # 1. BLOCK recommendation
        if vt_mal >= 2 or (vt_mal >= 1 and gsb_unsafe):
            evidence = []
            if vt_mal:
                evidence.append(f"Flagged by {vt_mal} VirusTotal engines")
            if gsb_unsafe:
                evidence.append("Flagged by Google Safe Browsing")
            if brand_impersonation:
                evidence.append(f"Brand impersonation: {brand.get('target_brand', 'unknown')}")

            recommendations.append(IntelligenceRecommendation(
                action=RecommendationAction.BLOCK,
                priority=RecommendationPriority.IMMEDIATE,
                confidence=0.9,
                reason=f"Domain {domain} is confirmed malicious by multiple threat intelligence sources",
                supporting_evidence=evidence,
                source="threat_intel",
                target_domain=domain,
                timestamp=now,
            ))

        # 2. INVESTIGATE recommendation
        if vt_mal == 1 or (gsb_unsafe and vt_mal == 0):
            recommendations.append(IntelligenceRecommendation(
                action=RecommendationAction.INVESTIGATE,
                priority=RecommendationPriority.HIGH,
                confidence=0.6,
                reason=f"Domain {domain} flagged by a single threat intel source — verify before blocking",
                supporting_evidence=[
                    f"VirusTotal: {vt_mal} malicious" if vt_mal else "",
                    f"Google Safe Browsing: flagged" if gsb_unsafe else "",
                ],
                source="threat_intel",
                target_domain=domain,
                timestamp=now,
            ))

        # 3. BLOCK due to brand impersonation
        if brand_impersonation:
            recommendations.append(IntelligenceRecommendation(
                action=RecommendationAction.BLOCK,
                priority=RecommendationPriority.HIGH,
                confidence=0.85,
                reason=f"Domain impersonates '{brand.get('target_brand', 'unknown')}' — likely phishing",
                supporting_evidence=[
                    f"Brand: {brand.get('target_brand', 'unknown')}",
                    f"Similarity: {brand.get('similarity_percent', 0)}%",
                ],
                source="brand_detection",
                target_domain=domain,
                timestamp=now,
            ))

        # 4. MONITOR recommendation (young domain + no other signals)
        if isinstance(age, (int, float)) and age < 90 and not vt_mal and not gsb_unsafe:
            recommendations.append(IntelligenceRecommendation(
                action=RecommendationAction.MONITOR,
                priority=RecommendationPriority.MEDIUM,
                confidence=0.5,
                reason=f"Young domain ({age:.0f} days) with no threat intel flags — monitor for changes",
                supporting_evidence=[f"Domain age: {age:.0f} days"],
                source="whois",
                target_domain=domain,
                timestamp=now,
            ))

        # 5. INVESTIGATE certificate issues
        if not ssl_valid:
            recommendations.append(IntelligenceRecommendation(
                action=RecommendationAction.INVESTIGATE,
                priority=RecommendationPriority.MEDIUM,
                confidence=0.6,
                reason="Invalid SSL certificate — may indicate misconfiguration or malicious intent",
                supporting_evidence=["SSL certificate validation failed"],
                source="ssl",
                target_domain=domain,
                timestamp=now,
            ))

        # 6. RESCAN recommendation (expiring cert)
        days_remaining = ssl.get("days_remaining")
        if isinstance(days_remaining, (int, float)) and days_remaining < 7 and days_remaining >= 0:
            recommendations.append(IntelligenceRecommendation(
                action=RecommendationAction.RESCAN,
                priority=RecommendationPriority.LOW,
                confidence=0.7,
                reason=f"SSL certificate expires in {days_remaining:.0f} days — rescan recommended",
                supporting_evidence=[f"Days remaining: {days_remaining:.0f}"],
                source="ssl",
                target_domain=domain,
                timestamp=now,
            ))

        # 7. Additional context recommendations
        if additional_context:
            # Watch infrastructure recommendation
            if additional_context.get("matched_campaigns"):
                campaign_names = additional_context["matched_campaigns"]
                recommendations.append(IntelligenceRecommendation(
                    action=RecommendationAction.WATCH_CAMPAIGN,
                    priority=RecommendationPriority.HIGH,
                    confidence=0.7,
                    reason=f"Domain associated with known campaign(s): {', '.join(campaign_names[:2])}",
                    supporting_evidence=[f"Campaign association detected"],
                    source="campaign_detection",
                    target_domain=domain,
                    timestamp=now,
                ))

            # Escalate if attribution found
            if additional_context.get("threat_actor"):
                recommendations.append(IntelligenceRecommendation(
                    action=RecommendationAction.ESCALATE,
                    priority=RecommendationPriority.IMMEDIATE,
                    confidence=0.8,
                    reason=f"Domain attributed to threat actor: {additional_context['threat_actor']}",
                    supporting_evidence=[f"Attribution confidence: {additional_context.get('attribution_confidence', 'N/A')}"],
                    source="attribution",
                    target_domain=domain,
                    timestamp=now,
                ))

        # 8. Default: NO ACTION if clean
        if not recommendations:
            recommendations.append(IntelligenceRecommendation(
                action=RecommendationAction.NO_ACTION,
                priority=RecommendationPriority.INFORMATIONAL,
                confidence=0.9,
                reason=f"No threats detected for {domain} — no action required",
                supporting_evidence=["Clean threat intel", "Valid SSL", "No brand impersonation"],
                source="comprehensive",
                target_domain=domain,
                timestamp=now,
            ))

        self._recommendations[domain] = recommendations
        return recommendations

    def get_recommendations(self, domain: str) -> List[IntelligenceRecommendation]:
        return self._recommendations.get(domain, [])

    def get_high_priority_recommendations(self) -> List[IntelligenceRecommendation]:
        """Get all high-priority recommendations across all domains."""
        high_priority = []
        for domain, recs in self._recommendations.items():
            for r in recs:
                if r.priority in (RecommendationPriority.IMMEDIATE, RecommendationPriority.HIGH):
                    high_priority.append(r)
        return sorted(high_priority, key=lambda r: r.priority.value)

    def summarize_recommendations(self) -> Dict[str, int]:
        """Get a summary of all recommendations grouped by action."""
        summary: Dict[str, int] = {}
        for recs in self._recommendations.values():
            for r in recs:
                action = r.action.value
                summary[action] = summary.get(action, 0) + 1
        return summary
