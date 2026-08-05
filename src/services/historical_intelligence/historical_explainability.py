"""
PhishGuard AI – Historical Explainability
===========================================
Part 9: Answer questions about why trust changed over time.

Answers:
  - Why did trust change?
  - What changed?
  - Which evidence changed?
  - Which collectors changed?
  - What stayed consistent?

Generates before/after comparisons.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from src.services.historical_intelligence.historical_db import ScanRecord, HistoricalScanStore
from src.services.historical_intelligence.change_detection import (
    ChangeDetectionEngine,
    ChangeEvent,
    ChangeType,
    ChangeSeverity,
)

logger = logging.getLogger(__name__)


@dataclass
class EvidenceChange:
    """A specific evidence item that changed between scans."""
    evidence_id: str = ""
    evidence_name: str = ""
    evidence_type: str = ""
    previous_status: Any = None
    current_status: Any = None
    previous_value: Any = None
    current_value: Any = None
    impact: str = "neutral"
    explanation: str = ""


@dataclass
class BeforeAfterComparison:
    """A before/after comparison between two scans."""
    domain: str = ""
    previous_scan_id: str = ""
    current_scan_id: str = ""
    previous_timestamp: str = ""
    current_timestamp: str = ""
    trust_before: float = 0.0
    trust_after: float = 0.0
    trust_delta: float = 0.0
    confidence_before: float = 0.0
    confidence_after: float = 0.0
    verdict_before: str = ""
    verdict_after: str = ""
    risk_before: float = 0.0
    risk_after: float = 0.0
    evidence_changes: List[EvidenceChange] = field(default_factory=list)
    collector_changes: List[str] = field(default_factory=list)
    consistent_signals: List[str] = field(default_factory=list)
    summary: str = ""


@dataclass
class TrustChangeExplanation:
    """Complete explanation for why trust changed."""
    domain: str = ""
    comparison: Optional[BeforeAfterComparison] = None
    reasons: List[str] = field(default_factory=list)
    primary_driver: str = ""
    secondary_factors: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    confidence: float = 0.5
    timestamp: str = ""


class HistoricalExplainabilityEngine:
    """
    Generates human-readable explanations for why trust changed
    between scans, including before/after comparisons and
    evidence-level analysis.
    """

    def __init__(
        self,
        scan_store: Optional[HistoricalScanStore] = None,
        change_detector: Optional[ChangeDetectionEngine] = None,
    ) -> None:
        self.scan_store = scan_store
        self.change_detector = change_detector or ChangeDetectionEngine()

    def explain_trust_change(
        self,
        previous_scan: ScanRecord,
        current_scan: ScanRecord,
    ) -> TrustChangeExplanation:
        """
        Generate a complete explanation for trust change between two scans.

        Args:
            previous_scan: The earlier scan.
            current_scan: The later scan.

        Returns:
            A TrustChangeExplanation with detailed reasoning.
        """
        now = datetime.now(timezone.utc).isoformat()
        changes = self.change_detector.detect_changes(previous_scan, current_scan)

        # Build before/after comparison
        comparison = self._build_comparison(previous_scan, current_scan, changes)

        # Identify changes in evidence
        evidence_changes = self._identify_evidence_changes(
            previous_scan.evidence_graph, current_scan.evidence_graph
        )
        comparison.evidence_changes = evidence_changes

        # Identify consistent signals
        consistent = self._identify_consistent_signals(
            previous_scan.evidence_graph, current_scan.evidence_graph
        )
        comparison.consistent_signals = consistent

        # Identify collector changes
        collector_changes = self._identify_collector_changes(
            previous_scan.collector_results, current_scan.collector_results
        )
        comparison.collector_changes = collector_changes

        # Generate reasons
        reasons = self._generate_reasons(changes, evidence_changes, comparison)

        # Identify primary driver
        primary_driver = self._identify_primary_driver(changes, reasons)

        # Secondary factors
        secondary = [r for r in reasons if r != primary_driver]

        # Recommendations
        recommendations = self._generate_recommendations(
            comparison.trust_delta, changes
        )

        # Confidence in the explanation
        explanation_confidence = self._compute_explanation_confidence(
            changes, evidence_changes, previous_scan, current_scan
        )

        return TrustChangeExplanation(
            domain=previous_scan.domain,
            comparison=comparison,
            reasons=reasons,
            primary_driver=primary_driver,
            secondary_factors=secondary[:5],
            recommendations=recommendations,
            confidence=explanation_confidence,
            timestamp=now,
        )

    def compare_scans(
        self,
        scan_a_id: str,
        scan_b_id: str,
    ) -> Optional[TrustChangeExplanation]:
        """Compare two specific scans by their IDs."""
        if not self.scan_store:
            return None

        scan_a = self.scan_store.get_scan(scan_a_id)
        scan_b = self.scan_store.get_scan(scan_b_id)

        if not scan_a or not scan_b:
            return None

        # Ensure chronological order
        if scan_a.scan_timestamp > scan_b.scan_timestamp:
            scan_a, scan_b = scan_b, scan_a

        return self.explain_trust_change(scan_a, scan_b)

    def get_before_after_sequences(
        self,
        domain: str,
        max_pairs: int = 5,
    ) -> List[BeforeAfterComparison]:
        """Get before/after comparisons for consecutive scans of a domain."""
        if not self.scan_store:
            return []

        scans = self.scan_store.get_scans_for_domain(domain, limit=max_pairs + 1)
        scans = sorted(scans, key=lambda s: s.scan_timestamp)

        comparisons: List[BeforeAfterComparison] = []
        for i in range(1, len(scans)):
            changes = self.change_detector.detect_changes(scans[i - 1], scans[i])
            comparison = self._build_comparison(scans[i - 1], scans[i], changes)
            comparisons.append(comparison)

        return comparisons

    # ── Internal ────────────────────────────────────────────────────

    def _build_comparison(
        self,
        previous: ScanRecord,
        current: ScanRecord,
        changes: List[ChangeEvent],
    ) -> BeforeAfterComparison:
        return BeforeAfterComparison(
            domain=previous.domain,
            previous_scan_id=previous.id,
            current_scan_id=current.id,
            previous_timestamp=previous.scan_timestamp.isoformat(),
            current_timestamp=current.scan_timestamp.isoformat(),
            trust_before=previous.trust_score,
            trust_after=current.trust_score,
            trust_delta=current.trust_score - previous.trust_score,
            confidence_before=previous.confidence,
            confidence_after=current.confidence,
            verdict_before=previous.final_verdict,
            verdict_after=current.final_verdict,
            risk_before=previous.risk_score,
            risk_after=current.risk_score,
            summary=self._generate_summary(previous, current, changes),
        )

    def _identify_evidence_changes(
        self,
        previous_graph: Dict[str, Any],
        current_graph: Dict[str, Any],
    ) -> List[EvidenceChange]:
        """Identify specific evidence items that changed."""
        changes: List[EvidenceChange] = []

        prev_nodes = {}
        for n in previous_graph.get("nodes", []):
            if isinstance(n, dict):
                prev_nodes[n.get("id", "")] = n

        curr_nodes = {}
        for n in current_graph.get("nodes", []):
            if isinstance(n, dict):
                curr_nodes[n.get("id", "")] = n

        prev_ids = set(prev_nodes.keys())
        curr_ids = set(curr_nodes.keys())

        # New evidence
        for nid in curr_ids - prev_ids:
            node = curr_nodes[nid]
            changes.append(EvidenceChange(
                evidence_id=nid,
                evidence_name=node.get("description", "Unknown")[:80],
                evidence_type=node.get("evidence_type", "unknown"),
                previous_status=None,
                current_status=node.get("severity"),
                previous_value=None,
                current_value=node.get("value"),
                impact="positive" if node.get("severity") == "positive" else "negative",
                explanation=f"New evidence: {node.get('description', '')[:80]}",
            ))

        # Removed evidence
        for nid in prev_ids - curr_ids:
            node = prev_nodes[nid]
            changes.append(EvidenceChange(
                evidence_id=nid,
                evidence_name=node.get("description", "Unknown")[:80],
                evidence_type=node.get("evidence_type", "unknown"),
                previous_status=node.get("severity"),
                current_status=None,
                previous_value=node.get("value"),
                current_value=None,
                impact="positive" if node.get("severity") == "positive" else "negative",
                explanation=f"Evidence no longer present: {node.get('description', '')[:80]}",
            ))

        # Changed evidence
        for nid in prev_ids & curr_ids:
            prev = prev_nodes[nid]
            curr = curr_nodes[nid]
            if prev.get("severity") != curr.get("severity"):
                changes.append(EvidenceChange(
                    evidence_id=nid,
                    evidence_name=curr.get("description", "Unknown")[:80],
                    evidence_type=curr.get("evidence_type", "unknown"),
                    previous_status=prev.get("severity"),
                    current_status=curr.get("severity"),
                    previous_value=prev.get("value"),
                    current_value=curr.get("value"),
                    impact="improved" if curr.get("severity") == "positive" else "worsened",
                    explanation=f"Severity changed from '{prev.get('severity')}' to '{curr.get('severity')}': {curr.get('description', '')[:80]}",
                ))

        return changes

    def _identify_consistent_signals(
        self,
        previous_graph: Dict[str, Any],
        current_graph: Dict[str, Any],
    ) -> List[str]:
        """Identify signals that stayed consistent between scans."""
        consistent = []

        prev_nodes = {}
        for n in previous_graph.get("nodes", []):
            if isinstance(n, dict):
                prev_nodes[n.get("id", "")] = n

        curr_nodes = {}
        for n in current_graph.get("nodes", []):
            if isinstance(n, dict):
                curr_nodes[n.get("id", "")] = n

        for nid in set(prev_nodes.keys()) & set(curr_nodes.keys()):
            prev = prev_nodes[nid]
            curr = curr_nodes[nid]
            if (prev.get("severity") == curr.get("severity")
                    and prev.get("description") == curr.get("description")):
                consistent.append(
                    f"{curr.get('evidence_type', 'Unknown')}: {curr.get('description', '')[:60]}"
                )

        return consistent[:10]  # Limit to top 10

    def _identify_collector_changes(
        self,
        previous_results: Dict[str, Any],
        current_results: Dict[str, Any],
    ) -> List[str]:
        """Identify which collectors changed between scans."""
        changes = []
        all_keys = set(previous_results.keys()) | set(current_results.keys())

        for key in all_keys:
            prev_val = previous_results.get(key)
            curr_val = current_results.get(key)
            if prev_val != curr_val:
                changes.append(key)

        return changes

    def _generate_reasons(
        self,
        changes: List[ChangeEvent],
        evidence_changes: List[EvidenceChange],
        comparison: BeforeAfterComparison,
    ) -> List[str]:
        """Generate human-readable reasons for trust change."""
        reasons = []

        if comparison.trust_delta > 5:
            reasons.append(f"Trust improved by {comparison.trust_delta:+.1f} points")
        elif comparison.trust_delta < -5:
            reasons.append(f"Trust declined by {comparison.trust_delta:+.1f} points")
        else:
            reasons.append("Trust remained relatively stable")

        if comparison.verdict_before != comparison.verdict_after:
            reasons.append(
                f"Verdict changed from '{comparison.verdict_before}' to '{comparison.verdict_after}'"
            )

        # Add change-specific reasons
        for change in changes[:5]:
            reasons.append(change.description)

        # Evidence reasons
        for ec in evidence_changes[:3]:
            reasons.append(ec.explanation)

        return reasons

    def _identify_primary_driver(
        self,
        changes: List[ChangeEvent],
        reasons: List[str],
    ) -> str:
        """Identify the primary driver of trust change."""
        if not changes:
            return "No significant changes detected"

        # Prioritize by change severity
        severity_order = {
            ChangeSeverity.CRITICAL: 0,
            ChangeSeverity.HIGH: 1,
            ChangeSeverity.MEDIUM: 2,
            ChangeSeverity.LOW: 3,
        }

        changes.sort(key=lambda c: severity_order.get(c.severity, 99))
        return changes[0].description if changes else "Insufficient data"

    def _generate_recommendations(
        self,
        trust_delta: float,
        changes: List[ChangeEvent],
    ) -> List[str]:
        """Generate recommendations based on trust change."""
        recommendations = []

        if trust_delta < -20:
            recommendations.append("Re-evaluate trust in this domain immediately")
            recommendations.append("Cross-reference with independent threat intelligence sources")

        if trust_delta < -10:
            recommendations.append("Review all changed evidence items to understand the decline")

        if any(c.change_type == ChangeType.VERDICT_CHANGED for c in changes):
            recommendations.append("A verdict change warrants a thorough re-evaluation")

        if any(c.change_type == ChangeType.BUSINESS_DISAPPEARED for c in changes):
            recommendations.append("Verify domain ownership through independent channels")

        if any(c.change_type == ChangeType.NEW_CONTRADICTION for c in changes):
            recommendations.append("Investigate new contradictions between evidence sources")

        if trust_delta > 10:
            recommendations.append("Positive change — continue routine monitoring")

        if not recommendations:
            recommendations.append("No immediate action required — routine monitoring continues")

        return recommendations

    @staticmethod
    def _compute_explanation_confidence(
        changes: List[ChangeEvent],
        evidence_changes: List[EvidenceChange],
        previous: ScanRecord,
        current: ScanRecord,
    ) -> float:
        """Compute confidence in the generated explanation."""
        factors = 0.5  # Base confidence

        # More changes = more data to reason about = higher confidence
        factors += min(0.3, len(changes) * 0.05)
        factors += min(0.2, len(evidence_changes) * 0.02)

        # Higher confidence in scans = higher explanation confidence
        avg_confidence = (previous.confidence + current.confidence) / 2
        factors += avg_confidence * 0.2

        return min(1.0, factors)

    @staticmethod
    def _generate_summary(
        previous: ScanRecord,
        current: ScanRecord,
        changes: List[ChangeEvent],
    ) -> str:
        """Generate a one-sentence summary of the comparison."""
        delta = current.trust_score - previous.trust_score
        verdict = "changed" if previous.final_verdict != current.final_verdict else "unchanged"

        if abs(delta) < 5:
            return (
                f"Trust remained stable ({current.trust_score:.1f}, delta: {delta:+.1f}) "
                f"with verdict {verdict} ({previous.final_verdict} → {current.final_verdict}). "
                f"{len(changes)} change(s) detected."
            )
        direction = "improved" if delta > 0 else "declined"
        return (
            f"Trust {direction} from {previous.trust_score:.1f} to {current.trust_score:.1f} "
            f"(delta: {delta:+.1f}) with verdict {verdict}. "
            f"{len(changes)} change(s) detected."
        )
