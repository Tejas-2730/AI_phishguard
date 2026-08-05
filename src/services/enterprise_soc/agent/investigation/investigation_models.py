"""
PhishGuard AI – Investigation Pipeline Models
===============================================
Phase 12.2: Data models for the Autonomous Investigation Pipeline.

Defines InvestigationReport, EvidenceItem, AttackPathNode, RootCause,
and supporting types for automated SOC investigations.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class InvestigationStatus(str, Enum):
    """Status of an investigation."""
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"


class RootCauseType(str, Enum):
    """Possible root cause categories for an investigation."""
    PHISHING_CAMPAIGN = "phishing_campaign"
    MALWARE_INFRASTRUCTURE = "malware_infrastructure"
    CREDENTIAL_THEFT = "credential_theft"
    FAKE_WEBSITE = "fake_website"
    BRAND_IMPERSONATION = "brand_impersonation"
    MALICIOUS_HOSTING = "malicious_hosting"
    DATA_EXFILTRATION = "data_exfiltration"
    RECONNAISSANCE = "reconnaissance"
    UNKNOWN = "unknown"


class EvidenceSource(str, Enum):
    """Source of a piece of evidence."""
    IOC_REPOSITORY = "ioc_repository"
    ALERT_ENGINE = "alert_engine"
    INTELLIGENCE_TIMELINE = "intelligence_timeline"
    GRAPH_EXPLORER = "graph_explorer"
    THREAT_INTELLIGENCE = "threat_intelligence"
    THREAT_HUNTING = "threat_hunting"
    SCAN_RESULTS = "scan_results"
    CASE_MANAGEMENT = "case_management"


class RiskLevel(str, Enum):
    """Risk level for an investigation report."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class EvidenceItem:
    """
    A single piece of evidence collected during an investigation.

    Includes source, timestamp, confidence, data, and relationship
    to the investigated entity.
    """
    evidence_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    source: EvidenceSource = EvidenceSource.IOC_REPOSITORY
    evidence_type: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    confidence: float = 0.5
    data: Dict[str, Any] = field(default_factory=dict)
    relationship: str = ""  # e.g., "related_domain", "same_ip", "same_registrar"
    summary: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "source": self.source.value,
            "evidence_type": self.evidence_type,
            "timestamp": self.timestamp,
            "confidence": round(self.confidence, 3),
            "data": self.data,
            "relationship": self.relationship,
            "summary": self.summary,
        }


@dataclass
class AttackPathNode:
    """
    A single node in the reconstructed attack path graph.

    Each node represents an entity (domain, IP, email, actor, etc.)
    and its relationship to the next node in the chain.
    """
    entity_id: str = ""
    entity_type: str = ""
    entity_value: str = ""
    confidence: float = 0.5
    severity: str = "medium"
    metadata: Dict[str, Any] = field(default_factory=dict)
    children: List[AttackPathNode] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "entity_id": self.entity_id,
            "entity_type": self.entity_type,
            "entity_value": self.entity_value,
            "confidence": round(self.confidence, 3),
            "severity": self.severity,
            "metadata": self.metadata,
            "children_count": len(self.children),
        }


@dataclass
class RootCause:
    """
    Determined root cause of an investigated event.

    Includes the cause type, explanation, supporting evidence
    references, and confidence.
    """
    root_cause: RootCauseType = RootCauseType.UNKNOWN
    explanation: str = ""
    supporting_evidence_ids: List[str] = field(default_factory=list)
    confidence: float = 0.0
    indicators: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "root_cause": self.root_cause.value,
            "explanation": self.explanation,
            "supporting_evidence_count": len(self.supporting_evidence_ids),
            "confidence": round(self.confidence, 3),
            "indicators": self.indicators,
        }


@dataclass
class InvestigationReport:
    """
    Complete investigation report produced by the InvestigationEngine.

    Contains all evidence collected, attack path reconstruction,
    root cause analysis, and recommended actions.
    """
    investigation_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    decision_id: str = ""
    event_id: str = ""

    # Risk and priority
    risk_level: RiskLevel = RiskLevel.INFO
    risk_score: float = 0.0
    confidence: float = 0.0

    # Summary
    summary: str = ""
    summary_short: str = ""
    status: InvestigationStatus = InvestigationStatus.PENDING

    # Investigation data
    evidence: List[EvidenceItem] = field(default_factory=list)
    related_entities: List[Dict[str, Any]] = field(default_factory=list)
    attack_path: List[AttackPathNode] = field(default_factory=list)
    root_cause: Optional[RootCause] = None
    recommended_actions: List[str] = field(default_factory=list)

    # Case reference (if case was auto-created)
    case_id: Optional[str] = None

    # Metadata
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    completed_at: Optional[str] = None
    execution_time_ms: float = 0.0
    investigation_depth: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "investigation_id": self.investigation_id,
            "decision_id": self.decision_id,
            "event_id": self.event_id,
            "risk_level": self.risk_level.value,
            "risk_score": round(self.risk_score, 2),
            "confidence": round(self.confidence, 3),
            "summary": self.summary,
            "summary_short": self.summary_short,
            "status": self.status.value,
            "evidence_count": len(self.evidence),
            "evidence": [e.to_dict() for e in self.evidence],
            "related_entities": self.related_entities,
            "attack_path_nodes": len(self.attack_path),
            "attack_path": [n.to_dict() for n in self.attack_path],
            "root_cause": self.root_cause.to_dict() if self.root_cause else None,
            "recommended_actions": self.recommended_actions,
            "case_id": self.case_id,
            "created_at": self.created_at,
            "completed_at": self.completed_at,
            "execution_time_ms": round(self.execution_time_ms, 2),
            "investigation_depth": self.investigation_depth,
        }
