"""
PhishGuard AI – Temporal Reasoning
====================================
Part 8: Reason about changes over time.

Examples:
  - Website suddenly moved countries -> Trust decreases
  - Certificate rotates every week -> Suspicious
  - Popularity steadily increasing -> Positive
  - WHOIS privacy enabled after blacklist -> High Risk

Generates temporal explanations.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Tuple
from collections import defaultdict

from src.services.historical_intelligence.historical_db import ScanRecord, HistoricalScanStore
from src.services.historical_intelligence.change_detection import ChangeEvent, ChangeType, ChangeSeverity

logger = logging.getLogger(__name__)


@dataclass
class TemporalExplanation:
    """An explanation derived from temporal reasoning."""
    id: str = ""
    title: str = ""
    description: str = ""
    reasoning: str = ""
    impact: str = "neutral"
    impact_score: float = 0.0
    confidence: float = 0.5
    related_changes: List[str] = field(default_factory=list)
    recommendation: str = ""
    timestamp: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "reasoning": self.reasoning,
            "impact": self.impact,
            "impact_score": round(self.impact_score, 3),
            "confidence": round(self.confidence, 3),
            "recommendation": self.recommendation,
            "timestamp": self.timestamp,
        }


class TemporalReasoningEngine:
    """
    Reasons about changes over time to generate temporal explanations.

    Analyzes sequences of scan data to identify patterns,
    anomalies, and trends that explain why trust changed.
    """

    def __init__(self, scan_store: Optional[HistoricalScanStore] = None) -> None:
        self.scan_store = scan_store

    def reason_about_changes(
        self,
        domain: str,
        changes: List[ChangeEvent],
        scans: Optional[List[ScanRecord]] = None,
    ) -> List[TemporalExplanation]:
        """
        Generate temporal explanations from a set of changes.

        Args:
            domain: The domain being analyzed.
            changes: List of detected change events.
            scans: Optional historical scans for deeper reasoning.

        Returns:
            List of TemporalExplanation objects.
        """
        import uuid
        explanations: List[TemporalExplanation] = []
        now = datetime.now(timezone.utc).isoformat()

        # Group changes by type for pattern detection
        change_types = defaultdict(list)
        for change in changes:
            change_types[change.change_type].append(change)

        # 1. Location change reasoning
        self._reason_about_location_change(domain, changes, explanations, now)

        # 2. Certificate rotation reasoning
        self._reason_about_certificate_rotation(domain, changes, scans, explanations, now)

        # 3. Trust trend reasoning
        self._reason_about_trust_trend(domain, changes, explanations, now)

        # 4. Risk correlation reasoning
        self._reason_about_risk_correlation(domain, changes, change_types, explanations, now)

        # 5. WHOIS privacy after blacklist
        self._reason_about_whois_privacy_after_blacklist(
            domain, changes, scans, explanations, now
        )

        # 6. Business disappearance reasoning
        self._reason_about_business_disappearance(
            domain, changes, change_types, explanations, now
        )

        # 7. Verdict flip reasoning
        if ChangeType.VERDICT_CHANGED in change_types:
            verdict_changes = change_types[ChangeType.VERDICT_CHANGED]
            for vc in verdict_changes:
                explanations.append(TemporalExplanation(
                    id=str(uuid.uuid4()),
                    title="Verdict Reversal Detected",
                    description=f"The domain's verdict changed from '{vc.previous_value}' to '{vc.current_value}'",
                    reasoning="A verdict reversal indicates a fundamental change in the domain's trustworthiness assessment. This could be due to new evidence, changed infrastructure, or emerging threats.",
                    impact="positive" if vc.current_value in ("legitimate", "safe") else "negative",
                    impact_score=0.8,
                    confidence=0.85,
                    related_changes=[c.id for c in changes],
                    recommendation="Cross-reference the evidence that triggered this verdict change before making trust decisions.",
                    timestamp=now,
                ))

        # 8. Consistency analysis (if we have enough scans)
        if scans and len(scans) >= 3:
            self._reason_about_consistency(domain, scans, explanations, now)

        return explanations

    def reason_about_domain(
        self,
        domain: str,
        scans: List[ScanRecord],
    ) -> List[TemporalExplanation]:
        """
        Full temporal reasoning for a domain based on its scan history.
        """
        if len(scans) < 2:
            import uuid
            return [TemporalExplanation(
                id=str(uuid.uuid4()),
                title="Insufficient History",
                description=f"Only {len(scans)} scan(s) available for {domain}",
                reasoning="At least 2 scans are needed for temporal reasoning.",
                confidence=0.5,
                timestamp=datetime.now(timezone.utc).isoformat(),
            )]

        # Generate changes from consecutive scans
        from src.services.historical_intelligence.change_detection import ChangeDetectionEngine
        detector = ChangeDetectionEngine()
        all_changes: List[ChangeEvent] = []

        for i in range(1, len(scans)):
            ch = detector.detect_changes(scans[i - 1], scans[i])
            all_changes.extend(ch)

        return self.reason_about_changes(domain, all_changes, scans)

    # ── Internal Reasoning Methods ──────────────────────────────────

    def _reason_about_location_change(
        self,
        domain: str,
        changes: List[ChangeEvent],
        explanations: List[TemporalExplanation],
        now: str,
    ) -> None:
        """Reason about geographic/infrastructure location changes."""
        import uuid
        location_changes = [
            c for c in changes
            if c.change_type in (ChangeType.HOSTING_CHANGED, ChangeType.IP_ADDRESS_CHANGED)
        ]
        if not location_changes:
            return

        explanations.append(TemporalExplanation(
            id=str(uuid.uuid4()),
            title="Website Relocation Detected",
            description=f"{domain} has changed its hosting or IP address across scans",
            reasoning="A website moving between hosts or geographic regions is not inherently malicious, but when combined with other risk signals (new domain, blacklists), it may indicate phishing infrastructure rotation.",
            impact="negative",
            impact_score=-0.3,
            confidence=0.6,
            related_changes=[c.id for c in location_changes],
            recommendation="Verify that the new hosting provider is reputable and that the domain ownership hasn't changed.",
            timestamp=now,
        ))

    def _reason_about_certificate_rotation(
        self,
        domain: str,
        changes: List[ChangeEvent],
        scans: Optional[List[ScanRecord]],
        explanations: List[TemporalExplanation],
        now: str,
    ) -> None:
        """Reason about SSL certificate rotation patterns."""
        import uuid
        cert_changes = [c for c in changes if c.change_type == ChangeType.CERTIFICATE_CHANGED]
        if len(cert_changes) < 2 and (not scans or len(scans) < 3):
            return

        # Check for frequent rotation (every scan)
        frequent_rotation = len(cert_changes) >= 2 or (
            scans and len(scans) >= 3
        )

        if frequent_rotation and len(cert_changes) >= 1:
            explanations.append(TemporalExplanation(
                id=str(uuid.uuid4()),
                title="Frequent Certificate Rotation",
                description=f"{domain} has changed its SSL certificate multiple times",
                reasoning="Frequent certificate rotation is unusual for legitimate websites. Phishing sites often rotate certificates to avoid browser warnings after being reported.",
                impact="negative",
                impact_score=-0.4,
                confidence=0.65,
                related_changes=[c.id for c in cert_changes] if cert_changes else [],
                recommendation="Investigate why certificates are being rotated so frequently. Check if previous certificates were revoked.",
                timestamp=now,
            ))

    def _reason_about_trust_trend(
        self,
        domain: str,
        changes: List[ChangeEvent],
        explanations: List[TemporalExplanation],
        now: str,
    ) -> None:
        """Reason about trust score trajectory."""
        import uuid
        trust_changes = [c for c in changes if c.change_type == ChangeType.TRUST_SCORE_CHANGED]
        if not trust_changes:
            return

        total_delta = sum(
            (c.current_value - c.previous_value)
            for c in trust_changes
            if isinstance(c.current_value, (int, float)) and isinstance(c.previous_value, (int, float))
        )

        if total_delta > 15:
            explanations.append(TemporalExplanation(
                id=str(uuid.uuid4()),
                title="Trust Score Improving",
                description=f"Trust score for {domain} has increased by {total_delta:.1f} points across recent scans",
                reasoning="Consistent improvement in trust score suggests the domain is addressing security concerns or building positive signals.",
                impact="positive",
                impact_score=min(0.5, total_delta / 100),
                confidence=0.7,
                recommendation="Continue monitoring to ensure the positive trend is sustained.",
                timestamp=now,
            ))
        elif total_delta < -15:
            explanations.append(TemporalExplanation(
                id=str(uuid.uuid4()),
                title="Trust Score Declining",
                description=f"Trust score for {domain} has decreased by {abs(total_delta):.1f} points across recent scans",
                reasoning="A significant decline in trust score is a red flag. New negative signals or disappearing positive signals may indicate the domain is becoming more dangerous.",
                impact="negative",
                impact_score=min(0.6, abs(total_delta) / 100),
                confidence=0.75,
                recommendation="Avoid interacting with this domain. The declining trust trend suggests increasing risk.",
                timestamp=now,
            ))

    def _reason_about_risk_correlation(
        self,
        domain: str,
        changes: List[ChangeEvent],
        change_types: Dict[ChangeType, List[ChangeEvent]],
        explanations: List[TemporalExplanation],
        now: str,
    ) -> None:
        """Detect correlated risk signals appearing together."""
        import uuid
        risk_signals = {ChangeType.THREAT_INTEL_CHANGED, ChangeType.NEW_CONTRADICTION}

        active_risk = change_types.keys() & risk_signals
        if len(active_risk) >= 2:
            explanations.append(TemporalExplanation(
                id=str(uuid.uuid4()),
                title="Multiple Risk Signals Correlated",
                description=f"Multiple risk indicators appeared simultaneously for {domain}",
                reasoning="When threat intelligence flags and evidence contradictions appear together, it strongly suggests coordinated malicious activity or a fundamental reassessment of the domain's trustworthiness.",
                impact="negative",
                impact_score=-0.5,
                confidence=0.8,
                recommendation="Treat this domain with high caution. The convergence of multiple risk signals is a strong indicator of malicious intent.",
                timestamp=now,
            ))

    def _reason_about_whois_privacy_after_blacklist(
        self,
        domain: str,
        changes: List[ChangeEvent],
        scans: Optional[List[ScanRecord]],
        explanations: List[TemporalExplanation],
        now: str,
    ) -> None:
        """Detect WHOIS privacy enabled after blacklisting."""
        import uuid
        if not scans or len(scans) < 2:
            return

        # Look for pattern: blacklisted in scan N, WHOIS privacy enabled in scan N+1
        for i in range(1, len(scans)):
            prev = scans[i - 1]
            curr = scans[i]

            prev_collector = prev.collector_results
            curr_collector = curr.collector_results

            # Check if blacklist appeared
            prev_threat = prev_collector.get("threat_intel", {})
            curr_threat = curr_collector.get("threat_intel", {})

            prev_blacklisted = (
                prev_threat.get("virustotal_malicious", 0) or
                prev_threat.get("gsb_unsafe", False)
            )
            curr_blacklisted = (
                curr_threat.get("virustotal_malicious", 0) or
                curr_threat.get("gsb_unsafe", False)
            )

            # Check WHOIS privacy
            prev_whois = prev_collector.get("whois", {})
            curr_whois = curr_collector.get("whois", {})

            prev_private = prev_whois.get("registrant_country", "") == ""
            curr_private = curr_whois.get("registrant_country", "") == ""

            # Pattern: wasn't blacklisted before, now is, and WHOIS became private
            if not prev_blacklisted and curr_blacklisted and curr_private:
                explanations.append(TemporalExplanation(
                    id=str(uuid.uuid4()),
                    title="WHOIS Privacy Enabled After Blacklisting",
                    description=f"{domain} enabled WHOIS privacy after being blacklisted",
                    reasoning="Enabling WHOIS privacy after blacklisting is a defensive measure used by phishing operators to hide their identity after detection. This is a high-risk pattern.",
                    impact="negative",
                    impact_score=-0.7,
                    confidence=0.85,
                    recommendation="This domain is highly likely to be malicious. The operator is actively hiding their identity after being caught.",
                    timestamp=now,
                ))

    def _reason_about_business_disappearance(
        self,
        domain: str,
        changes: List[ChangeEvent],
        change_types: Dict[ChangeType, List[ChangeEvent]],
        explanations: List[TemporalExplanation],
        now: str,
    ) -> None:
        """Reason about business entity disappearing."""
        import uuid
        if ChangeType.BUSINESS_DISAPPEARED in change_types:
            business_changes = change_types[ChangeType.BUSINESS_DISAPPEARED]
            for bc in business_changes:
                explanations.append(TemporalExplanation(
                    id=str(uuid.uuid4()),
                    title="Business Entity Disappeared",
                    description=f"The business entity previously associated with {domain} is no longer detectable",
                    reasoning="A business entity that disappears between scans may indicate the operator is shutting down and restarting under a new identity — a common pattern in phishing operations.",
                    impact="negative",
                    impact_score=-0.6,
                    confidence=0.8,
                    related_changes=[c.id for c in changes if c.change_type != ChangeType.BUSINESS_DISAPPEARED],
                    recommendation="This is a strong indicator of potential fraud. Verify the domain through independent channels.",
                    timestamp=now,
                ))

    def _reason_about_consistency(
        self,
        domain: str,
        scans: List[ScanRecord],
        explanations: List[TemporalExplanation],
        now: str,
    ) -> None:
        """Analyze consistency of domain behavior over time."""
        import uuid

        # Check trust score consistency
        trust_scores = [s.trust_score for s in scans[-5:]]
        if len(trust_scores) >= 3:
            range_span = max(trust_scores) - min(trust_scores)
            if range_span <= 5:
                explanations.append(TemporalExplanation(
                    id=str(uuid.uuid4()),
                    title="Consistent Trust Assessment",
                    description=f"{domain} maintains consistent trust scores across {len(trust_scores)} scans (range: {range_span:.1f})",
                    reasoning="Consistent trust scores indicate stable domain behavior and reliable evidence collection. This is a positive signal.",
                    impact="positive",
                    impact_score=0.2,
                    confidence=0.8,
                    recommendation="Continue routine monitoring. The domain shows stable characteristics.",
                    timestamp=now,
                ))

        # Check for positive trends
        if len(trust_scores) >= 3:
            recent_avg = sum(trust_scores[-2:]) / 2
            older_avg = sum(trust_scores[:-2]) / max(len(trust_scores[:-2]), 1)
            if recent_avg > older_avg + 5:
                explanations.append(TemporalExplanation(
                    id=str(uuid.uuid4()),
                    title="Positive Trust Trajectory",
                    description=f"{domain} shows sustained trust improvement over its scan history",
                    reasoning="Consistent improvement in trust metrics over multiple scans is a strong positive signal suggesting the domain is legitimate and well-maintained.",
                    impact="positive",
                    impact_score=0.3,
                    confidence=0.75,
                    recommendation="The positive trajectory supports a legitimate classification.",
                    timestamp=now,
                ))
