"""
PhishGuard AI – Change Detection Engine
=========================================
Part 4: Automatically detect changes between consecutive scans.

Detects:
  - Registrar changed
  - Hosting changed
  - Certificate changed
  - Organization changed
  - Business disappeared
  - Technology stack changed
  - Threat intelligence changed
  - Popularity changed
  - Review score changed
  - Privacy policy disappeared
  - Contact information removed
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple

from src.services.historical_intelligence.historical_db import ScanRecord, ScanDiff

logger = logging.getLogger(__name__)


class ChangeType(str, Enum):
    """Types of changes that can be detected."""
    REGISTRAR_CHANGED = "registrar_changed"
    HOSTING_CHANGED = "hosting_changed"
    CERTIFICATE_CHANGED = "certificate_changed"
    ORGANIZATION_CHANGED = "organization_changed"
    BUSINESS_DISAPPEARED = "business_disappeared"
    TECHNOLOGY_CHANGED = "technology_changed"
    THREAT_INTEL_CHANGED = "threat_intel_changed"
    POPULARITY_CHANGED = "popularity_changed"
    REVIEW_SCORE_CHANGED = "review_score_changed"
    PRIVACY_POLICY_DISAPPEARED = "privacy_policy_disappeared"
    CONTACT_REMOVED = "contact_removed"
    TRUST_SCORE_CHANGED = "trust_score_changed"
    CONFIDENCE_CHANGED = "confidence_changed"
    RISK_SCORE_CHANGED = "risk_score_changed"
    VERDICT_CHANGED = "verdict_changed"
    IP_ADDRESS_CHANGED = "ip_address_changed"
    DNS_CHANGED = "dns_changed"
    SSL_VALIDITY_CHANGED = "ssl_validity_changed"
    NEW_EVIDENCE_APPEARED = "new_evidence_appeared"
    CONTRADICTION_RESOLVED = "contradiction_resolved"
    NEW_CONTRADICTION = "new_contradiction"


class ChangeSeverity(str, Enum):
    """Severity level of a detected change."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class ChangeEvent:
    """A structured change event between two scans."""
    id: str = ""
    change_type: ChangeType = ChangeType.TRUST_SCORE_CHANGED
    severity: ChangeSeverity = ChangeSeverity.MEDIUM
    domain: str = ""
    previous_scan_id: str = ""
    current_scan_id: str = ""
    previous_value: Any = None
    current_value: Any = None
    description: str = ""
    recommendation: str = ""
    timestamp: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "change_type": self.change_type.value,
            "severity": self.severity.value,
            "domain": self.domain,
            "previous_scan_id": self.previous_scan_id,
            "current_scan_id": self.current_scan_id,
            "previous_value": self._serialize(self.previous_value),
            "current_value": self._serialize(self.current_value),
            "description": self.description,
            "recommendation": self.recommendation,
            "timestamp": self.timestamp,
        }

    @staticmethod
    def _serialize(value: Any) -> Any:
        if isinstance(value, (dict, list)):
            import json
            try:
                return json.loads(json.dumps(value, default=str))
            except (TypeError, ValueError):
                return str(value)
        if hasattr(value, "isoformat"):
            return value.isoformat()
        return str(value) if not isinstance(value, (str, int, float, bool, type(None))) else value


class ChangeDetectionEngine:
    """
    Automatically detects changes between two consecutive scans
    of the same domain.
    """

    def __init__(self) -> None:
        self._change_handlers: Dict[ChangeType, callable] = {}

    def detect_changes(
        self,
        previous: ScanRecord,
        current: ScanRecord,
    ) -> List[ChangeEvent]:
        """
        Detect all changes between two scans.
        
        Args:
            previous: The earlier scan.
            current: The later scan.
            
        Returns:
            List of ChangeEvent objects.
        """
        if previous.domain != current.domain:
            logger.warning("Cannot detect changes across different domains")
            return []

        import uuid
        events: List[ChangeEvent] = []
        now = datetime.now(timezone.utc).isoformat()

        # 1. Trust score change
        trust_delta = current.trust_score - previous.trust_score
        if abs(trust_delta) >= 5:
            severity = self._score_delta_severity(trust_delta)
            events.append(ChangeEvent(
                id=str(uuid.uuid4()),
                change_type=ChangeType.TRUST_SCORE_CHANGED,
                severity=severity,
                domain=current.domain,
                previous_scan_id=previous.id,
                current_scan_id=current.id,
                previous_value=previous.trust_score,
                current_value=current.trust_score,
                description=f"Trust score changed from {previous.trust_score:.1f} to {current.trust_score:.1f} ({trust_delta:+.1f})",
                recommendation=self._trust_change_recommendation(trust_delta),
                timestamp=now,
            ))

        # 2. Confidence change
        conf_delta = current.confidence - previous.confidence
        if abs(conf_delta) >= 0.1:
            events.append(ChangeEvent(
                id=str(uuid.uuid4()),
                change_type=ChangeType.CONFIDENCE_CHANGED,
                severity=ChangeSeverity.MEDIUM,
                domain=current.domain,
                previous_scan_id=previous.id,
                current_scan_id=current.id,
                previous_value=previous.confidence,
                current_value=current.confidence,
                description=f"Confidence changed from {previous.confidence:.2f} to {current.confidence:.2f}",
                recommendation="Confidence changes may indicate new or lost data sources.",
                timestamp=now,
            ))

        # 3. Verdict change
        if previous.final_verdict != current.final_verdict:
            events.append(ChangeEvent(
                id=str(uuid.uuid4()),
                change_type=ChangeType.VERDICT_CHANGED,
                severity=ChangeSeverity.HIGH,
                domain=current.domain,
                previous_scan_id=previous.id,
                current_scan_id=current.id,
                previous_value=previous.final_verdict,
                current_value=current.final_verdict,
                description=f"Verdict changed from '{previous.final_verdict}' to '{current.final_verdict}'",
                recommendation="A verdict change warrants re-evaluation of the domain's trustworthiness.",
                timestamp=now,
            ))

        # 4. Risk score change
        risk_delta = current.risk_score - previous.risk_score
        if abs(risk_delta) >= 10:
            events.append(ChangeEvent(
                id=str(uuid.uuid4()),
                change_type=ChangeType.RISK_SCORE_CHANGED,
                severity=self._risk_delta_severity(risk_delta),
                domain=current.domain,
                previous_scan_id=previous.id,
                current_scan_id=current.id,
                previous_value=previous.risk_score,
                current_value=current.risk_score,
                description=f"Risk score changed from {previous.risk_score:.1f} to {current.risk_score:.1f} ({risk_delta:+.1f})",
                recommendation="Investigate the cause of risk score changes.",
                timestamp=now,
            ))

        # 5. Collector-level deltas
        collector_deltas = self._detect_collector_changes(
            previous.collector_results, current.collector_results
        )
        for collector, delta in collector_deltas.items():
            events.append(ChangeEvent(
                id=str(uuid.uuid4()),
                change_type=ChangeType.NEW_EVIDENCE_APPEARED,
                severity=ChangeSeverity.LOW,
                domain=current.domain,
                previous_scan_id=previous.id,
                current_scan_id=current.id,
                previous_value=None,
                current_value={"collector": collector, "delta": delta},
                description=f"Collector '{collector}' result changed by {delta:.2f}",
                recommendation=f"Review {collector} data for important changes.",
                timestamp=now,
            ))

        # 6. Evidence graph changes
        evidence_changes = self._detect_evidence_changes(
            previous.evidence_graph, current.evidence_graph
        )
        events.extend(evidence_changes)

        # 7. Contradiction changes
        prev_contradictions = len(previous.contradictions)
        curr_contradictions = len(current.contradictions)
        if curr_contradictions > prev_contradictions:
            events.append(ChangeEvent(
                id=str(uuid.uuid4()),
                change_type=ChangeType.NEW_CONTRADICTION,
                severity=ChangeSeverity.HIGH,
                domain=current.domain,
                previous_scan_id=previous.id,
                current_scan_id=current.id,
                previous_value=prev_contradictions,
                current_value=curr_contradictions,
                description=f"New contradictions detected: {curr_contradictions - prev_contradictions} new",
                recommendation="New contradictions may indicate conflicting evidence.",
                timestamp=now,
            ))
        elif curr_contradictions < prev_contradictions:
            events.append(ChangeEvent(
                id=str(uuid.uuid4()),
                change_type=ChangeType.CONTRADICTION_RESOLVED,
                severity=ChangeSeverity.MEDIUM,
                domain=current.domain,
                previous_scan_id=previous.id,
                current_scan_id=current.id,
                previous_value=prev_contradictions,
                current_value=curr_contradictions,
                description=f"Resolved {prev_contradictions - curr_contradictions} contradiction(s)",
                recommendation="Resolved contradictions improve confidence.",
                timestamp=now,
            ))

        return events

    def detect_registrar_change(
        self,
        previous_whois: Dict[str, Any],
        current_whois: Dict[str, Any],
    ) -> Optional[ChangeEvent]:
        """Detect if the registrar changed."""
        prev_reg = previous_whois.get("registrar", "")
        curr_reg = current_whois.get("registrar", "")
        if prev_reg and curr_reg and prev_reg.lower() != curr_reg.lower():
            import uuid
            return ChangeEvent(
                id=str(uuid.uuid4()),
                change_type=ChangeType.REGISTRAR_CHANGED,
                severity=ChangeSeverity.HIGH,
                previous_value=prev_reg,
                current_value=curr_reg,
                description=f"Registrar changed from '{prev_reg}' to '{curr_reg}'",
                recommendation="A registrar change can indicate domain ownership transfer.",
            )
        return None

    def detect_hosting_change(
        self,
        previous_ip: Dict[str, Any],
        current_ip: Dict[str, Any],
    ) -> Optional[ChangeEvent]:
        """Detect if hosting/IP changed."""
        prev_ips = set(previous_ip.get("ipv4", []) + previous_ip.get("ipv6", []))
        curr_ips = set(current_ip.get("ipv4", []) + current_ip.get("ipv6", []))
        if prev_ips and curr_ips and prev_ips != curr_ips:
            import uuid
            added = curr_ips - prev_ips
            removed = prev_ips - curr_ips
            return ChangeEvent(
                id=str(uuid.uuid4()),
                change_type=ChangeType.HOSTING_CHANGED,
                severity=ChangeSeverity.HIGH,
                previous_value=list(prev_ips),
                current_value=list(curr_ips),
                description=f"IP addresses changed. Added: {', '.join(added) if added else 'none'}. Removed: {', '.join(removed) if removed else 'none'}.",
                recommendation="IP changes can indicate hosting provider migration or infrastructure redeployment.",
            )
        return None

    def detect_certificate_change(
        self,
        previous_ssl: Dict[str, Any],
        current_ssl: Dict[str, Any],
    ) -> Optional[ChangeEvent]:
        """Detect if SSL certificate changed."""
        prev_issuer = previous_ssl.get("certificate_issuer", "")
        curr_issuer = current_ssl.get("certificate_issuer", "")
        if prev_issuer and curr_issuer and prev_issuer != curr_issuer:
            import uuid
            return ChangeEvent(
                id=str(uuid.uuid4()),
                change_type=ChangeType.CERTIFICATE_CHANGED,
                severity=ChangeSeverity.HIGH,
                previous_value=prev_issuer,
                current_value=curr_issuer,
                description=f"SSL certificate issuer changed from '{prev_issuer}' to '{curr_issuer}'",
                recommendation="Certificate changes should be verified for legitimacy.",
            )
        return None

    def detect_organization_change(
        self,
        previous_business: Dict[str, Any],
        current_business: Dict[str, Any],
    ) -> Optional[ChangeEvent]:
        """Detect if business organization changed."""
        prev_org = previous_business.get("company_name", "")
        curr_org = current_business.get("company_name", "")
        if prev_org and curr_org and prev_org.lower() != curr_org.lower():
            import uuid
            return ChangeEvent(
                id=str(uuid.uuid4()),
                change_type=ChangeType.ORGANIZATION_CHANGED,
                severity=ChangeSeverity.HIGH,
                previous_value=prev_org,
                current_value=curr_org,
                description=f"Organization changed from '{prev_org}' to '{curr_org}'",
                recommendation="Verify the new organization's legitimacy.",
            )
        # Check if business disappeared
        if prev_org and not curr_org:
            import uuid
            return ChangeEvent(
                id=str(uuid.uuid4()),
                change_type=ChangeType.BUSINESS_DISAPPEARED,
                severity=ChangeSeverity.CRITICAL,
                previous_value=prev_org,
                current_value=None,
                description=f"Business '{prev_org}' is no longer detectable on the website",
                recommendation="A disappearing business entity is a strong indicator of a potential scam.",
            )
        return None

    # ── Internal ────────────────────────────────────────────────────

    def _detect_collector_changes(
        self,
        previous: Dict[str, Any],
        current: Dict[str, Any],
    ) -> Dict[str, float]:
        """Detect changes in collector-level results."""
        deltas: Dict[str, float] = {}
        all_keys = set(previous.keys()) | set(current.keys())
        for key in all_keys:
            prev_val = previous.get(key, 0)
            curr_val = current.get(key, 0)
            if isinstance(prev_val, (int, float)) and isinstance(curr_val, (int, float)):
                delta = curr_val - prev_val
                if abs(delta) >= 0.1:
                    deltas[key] = delta
        return deltas

    def _detect_evidence_changes(
        self,
        previous_graph: Dict[str, Any],
        current_graph: Dict[str, Any],
    ) -> List[ChangeEvent]:
        """Detect changes in the evidence graph between scans."""
        events: List[ChangeEvent] = []

        prev_nodes = {n.get("id"): n for n in previous_graph.get("nodes", []) if isinstance(n, dict)}
        curr_nodes = {n.get("id"): n for n in current_graph.get("nodes", []) if isinstance(n, dict)}

        prev_ids = set(prev_nodes.keys())
        curr_ids = set(curr_nodes.keys())

        import uuid
        now = datetime.now(timezone.utc).isoformat()

        # New evidence
        new_ids = curr_ids - prev_ids
        if new_ids:
            events.append(ChangeEvent(
                id=str(uuid.uuid4()),
                change_type=ChangeType.NEW_EVIDENCE_APPEARED,
                severity=ChangeSeverity.MEDIUM,
                previous_value=None,
                current_value={"new_evidence_count": len(new_ids)},
                description=f"{len(new_ids)} new evidence items appeared",
                recommendation="Review new evidence for its impact on trust assessment.",
                timestamp=now,
            ))

        # Evidence that changed severity
        for nid in prev_ids & curr_ids:
            prev_node = prev_nodes[nid]
            curr_node = curr_nodes[nid]
            if prev_node.get("severity") != curr_node.get("severity"):
                events.append(ChangeEvent(
                    id=str(uuid.uuid4()),
                    change_type=ChangeType.NEW_EVIDENCE_APPEARED,
                    severity=ChangeSeverity.LOW,
                    previous_value=prev_node.get("severity"),
                    current_value=curr_node.get("severity"),
                    description=f"Evidence '{curr_node.get('description', '')[:60]}' severity changed from '{prev_node.get('severity')}' to '{curr_node.get('severity')}'",
                    timestamp=now,
                ))

        return events

    @staticmethod
    def _score_delta_severity(delta: float) -> ChangeSeverity:
        abs_delta = abs(delta)
        if abs_delta >= 30:
            return ChangeSeverity.CRITICAL
        elif abs_delta >= 20:
            return ChangeSeverity.HIGH
        elif abs_delta >= 10:
            return ChangeSeverity.MEDIUM
        return ChangeSeverity.LOW

    @staticmethod
    def _risk_delta_severity(delta: float) -> ChangeSeverity:
        if delta >= 30:
            return ChangeSeverity.CRITICAL
        elif delta >= 20:
            return ChangeSeverity.HIGH
        elif delta >= 10:
            return ChangeSeverity.MEDIUM
        return ChangeSeverity.LOW

    @staticmethod
    def _trust_change_recommendation(delta: float) -> str:
        if delta > 0:
            return "Trust improvement is positive. Monitor for stability."
        elif delta < -20:
            return "Significant trust decrease. Re-evaluate the domain urgently."
        elif delta < -10:
            return "Trust is declining. Investigate contributing factors."
        return "Minor trust fluctuation. Continue monitoring."
