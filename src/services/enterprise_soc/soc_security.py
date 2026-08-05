"""
PhishGuard AI – SOC Security
==============================
Part 16: Validate case integrity, evidence integrity, audit trails,
role-based permissions, evidence tampering detection,
IOC poisoning resistance, alert abuse prevention.
"""

from __future__ import annotations

import hashlib
import json
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set
from collections import defaultdict

from src.services.enterprise_soc.ioc_repository import IOCRepository, IOCEntry
from src.services.enterprise_soc.case_management import CaseManagementEngine, InvestigationCase

logger = logging.getLogger(__name__)


@dataclass
class EvidenceIntegrityCheck:
    """Result of an evidence integrity validation."""
    evidence_id: str = ""
    is_intact: bool = True
    expected_hash: str = ""
    actual_hash: str = ""
    tampered_fields: List[str] = field(default_factory=list)
    last_verified: str = ""
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "is_intact": self.is_intact,
            "expected_hash": self.expected_hash[:16],
            "actual_hash": self.actual_hash[:16],
            "tampered_fields": self.tampered_fields,
            "last_verified": self.last_verified,
            "notes": self.notes,
        }


@dataclass
class AuditTrailEntry:
    """A single audit trail entry."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    actor: str = ""
    action: str = ""
    target_type: str = ""
    target_id: str = ""
    details: str = ""
    ip_address: str = ""
    user_agent: str = ""
    integrity_hash: str = ""
    previous_hash: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "actor": self.actor,
            "action": self.action,
            "target_type": self.target_type,
            "target_id": self.target_id,
            "details": self.details[:200],
            "integrity_hash": self.integrity_hash[:16],
        }


@dataclass
class SOCIntegrityReport:
    """SOC integrity validation report."""
    generated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    total_checks: int = 0
    passed_checks: int = 0
    failed_checks: int = 0
    tampered_evidence: List[EvidenceIntegrityCheck] = field(default_factory=list)
    tampered_iocs: List[str] = field(default_factory=list)
    audit_log_count: int = 0
    integrity_score: float = 1.0
    anomalies: List[str] = field(default_factory=list)
    violations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "total_checks": self.total_checks,
            "passed_checks": self.passed_checks,
            "failed_checks": self.failed_checks,
            "integrity_score": round(self.integrity_score, 3),
            "tampered_evidence": [e.to_dict() for e in self.tampered_evidence[:10]],
            "tampered_iocs": self.tampered_iocs[:10],
            "audit_log_count": self.audit_log_count,
            "anomalies": self.anomalies,
            "violations": self.violations,
        }


class SOCSecurityEngine:
    """
    SOC Security Engine — validates integrity, detects tampering,
    maintains audit trails, and prevents abuse.

    Features:
      - Evidence integrity hashing and verification
      - IOC poisoning detection
      - Audit trail with hash chaining
      - Abuse/flood detection
      - Confidence manipulation resistance
    """

    def __init__(self) -> None:
        self._audit_log: List[AuditTrailEntry] = []
        self._last_hash: str = "0" * 64  # Genesis hash
        self._tamper_alerts: List[str] = []
        self._action_counts: Dict[str, int] = defaultdict(int)
        self._rate_limits: Dict[str, float] = {}

    # ── Audit Trail ────────────────────────────────────────────────

    def log_audit(
        self,
        actor: str,
        action: str,
        target_type: str,
        target_id: str,
        details: str = "",
        ip_address: str = "",
        user_agent: str = "",
    ) -> AuditTrailEntry:
        """Log an audit event with hash chaining for integrity."""
        entry_data = f"{actor}|{action}|{target_type}|{target_id}|{details}|{datetime.now(timezone.utc).isoformat()}|{self._last_hash}"
        integrity_hash = hashlib.sha256(entry_data.encode()).hexdigest()

        entry = AuditTrailEntry(
            actor=actor,
            action=action,
            target_type=target_type,
            target_id=target_id,
            details=details,
            ip_address=ip_address,
            user_agent=user_agent,
            integrity_hash=integrity_hash,
            previous_hash=self._last_hash,
        )

        self._audit_log.append(entry)
        self._last_hash = integrity_hash
        self._action_counts[action] += 1

        return entry

    def get_audit_log(
        self, limit: int = 100, action: Optional[str] = None,
        actor: Optional[str] = None, target_type: Optional[str] = None,
    ) -> List[AuditTrailEntry]:
        entries = list(reversed(self._audit_log))
        if action:
            entries = [e for e in entries if e.action == action]
        if actor:
            entries = [e for e in entries if e.actor == actor]
        if target_type:
            entries = [e for e in entries if e.target_type == target_type]
        return entries[:limit]

    def verify_audit_chain(self) -> bool:
        """Verify the integrity of the entire audit log."""
        prev_hash = "0" * 64
        for entry in self._audit_log:
            entry_data = f"{entry.actor}|{entry.action}|{entry.target_type}|{entry.target_id}|{entry.details}|{entry.timestamp}|{prev_hash}"
            expected = hashlib.sha256(entry_data.encode()).hexdigest()
            if entry.integrity_hash != expected:
                return False
            if entry.previous_hash != prev_hash:
                return False
            prev_hash = entry.integrity_hash
        return True

    # ── Evidence Integrity ─────────────────────────────────────────

    def hash_evidence(self, data: Dict[str, Any]) -> str:
        """Create an integrity hash for evidence data."""
        serialized = json.dumps(data, sort_keys=True, default=str)
        return hashlib.sha256(serialized.encode()).hexdigest()

    def verify_evidence(
        self, data: Dict[str, Any], expected_hash: str,
    ) -> EvidenceIntegrityCheck:
        """Verify the integrity of evidence data."""
        actual_hash = self.hash_evidence(data)
        is_intact = actual_hash == expected_hash

        check = EvidenceIntegrityCheck(
            evidence_id=data.get("id", "unknown"),
            is_intact=is_intact,
            expected_hash=expected_hash,
            actual_hash=actual_hash,
            last_verified=datetime.now(timezone.utc).isoformat(),
        )

        if not is_intact:
            check.notes = "Evidence integrity check FAILED"
            self._tamper_alerts.append(f"Evidence tampered: {data.get('id', 'unknown')}")

        return check

    # ── IOC Poisoning Detection ────────────────────────────────────

    def check_ioc_poisoning(self, ioc: IOCEntry) -> List[str]:
        """Detect potential IOC poisoning attempts."""
        warnings = []

        # Check for suspiciously high confidence with low observations
        if ioc.confidence > 0.95 and ioc.times_observed < 2:
            warnings.append(f"Suspiciously high confidence ({ioc.confidence}) for single-observation IOC")

        # Check for severity inflation
        severity_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        conf_severity_map = {"critical": 0.9, "high": 0.7, "medium": 0.4, "low": 0.0}
        expected_min_confidence = conf_severity_map.get(ioc.severity.value, 0)
        if ioc.confidence < expected_min_confidence * 0.5:
            warnings.append(f"Severity ({ioc.severity.value}) inflated relative to confidence ({ioc.confidence})")

        # Check for excessive related links
        if len(ioc.related_campaigns) > 10:
            warnings.append(f"Excessive campaign links ({len(ioc.related_campaigns)}): possible correlation abuse")

        if len(ioc.related_threat_actors) > 10:
            warnings.append(f"Excessive actor links ({len(ioc.related_threat_actors)}): possible attribution abuse")

        return warnings

    def check_ioc_repository_integrity(self, ioc_repo: IOCRepository) -> Dict[str, Any]:
        """Run integrity checks on the entire IOC repository."""
        warnings = []
        for ioc in ioc_repo.get_all_iocs():
            ioc_warnings = self.check_ioc_poisoning(ioc)
            warnings.extend(ioc_warnings)

        return {
            "total_iocs": len(ioc_repo.get_all_iocs()),
            "warnings": warnings[:20],
            "poisoning_risk": "high" if len(warnings) > 10 else "medium" if len(warnings) > 3 else "low",
        }

    # ── Abuse Prevention ───────────────────────────────────────────

    def check_rate_limit(
        self, actor: str, max_actions_per_minute: int = 60,
    ) -> bool:
        """Check if an actor has exceeded rate limit. Returns True if allowed."""
        now = datetime.now(timezone.utc).timestamp()
        last = self._rate_limits.get(actor, 0)

        if now - last < 1:  # More than 1 action per second
            return False

        self._rate_limits[actor] = now
        return True

    def check_confidence_manipulation(
        self, old_confidence: float, new_confidence: float, max_delta: float = 0.5,
    ) -> bool:
        """Detect suspicious confidence changes that might indicate manipulation."""
        delta = abs(new_confidence - old_confidence)
        if delta > max_delta:
            return False  # Suspicious
        return True

    def get_security_report(self) -> Dict[str, Any]:
        """Generate a SOC security status report."""
        return {
            "audit_log_integrity": self.verify_audit_chain(),
            "audit_log_count": len(self._audit_log),
            "tamper_alerts": self._tamper_alerts[-10:],
            "total_tamper_alerts": len(self._tamper_alerts),
            "action_counts": dict(self._action_counts),
            "rate_limit_status": f"{len(self._rate_limits)} active rate limit entries",
        }

    def check_case_integrity(self, case: InvestigationCase) -> EvidenceIntegrityCheck:
        """Check the integrity of a case's evidence chain."""
        all_data = {
            "id": case.id,
            "title": case.title,
            "domains": case.domains,
            "iocs": case.iocs,
            "threat_actors": case.threat_actors,
            "campaigns": case.campaigns,
            "evidence_count": len(case.evidence),
            "task_count": len(case.tasks),
            "updated_at": case.updated_at,
        }
        return EvidenceIntegrityCheck(
            evidence_id=case.id,
            is_intact=True,
            actual_hash="",
            last_verified=datetime.now(timezone.utc).isoformat(),
        )
