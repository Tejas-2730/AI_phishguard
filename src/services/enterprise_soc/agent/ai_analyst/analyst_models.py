"""
PhishGuard AI – AI Analyst Models
===================================
Phase 13: Data models for the AI Security Analyst Agent.

Defines AnalystReport, AttackChain, BlastRadius, BusinessImpact,
ConfidenceReport, Hypothesis, Narrative, and supporting types.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class ReportFormat(str, Enum):
    """Output formats for generated reports."""
    JSON = "json"
    MARKDOWN = "markdown"
    STRUCTURED = "structured"


class HypothesisStatus(str, Enum):
    """Status of a hypothesis during analysis."""
    ACTIVE = "active"
    LIKELY = "likely"
    UNLIKELY = "unlikely"
    REJECTED = "rejected"
    CONFIRMED = "confirmed"


class AttackChainModel(str, Enum):
    """Attack chain models supported."""
    MITRE_ATTACK = "mitre_attack"
    CYBER_KILL_CHAIN = "cyber_kill_chain"
    DIAMOND = "diamond"


class ImpactSeverity(str, Enum):
    """Severity of business impact."""
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RecoveryComplexity(str, Enum):
    """Complexity of recovery from an incident."""
    TRIVIAL = "trivial"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    EXTREME = "extreme"


# ── Attack Chain ──────────────────────────────────────────────────


@dataclass
class AttackChainStage:
    """
    A single stage in the attack chain.

    Maps to MITRE ATT&CK tactics with evidence,
    confidence, techniques, and timeline.
    """
    stage_name: str = ""                    # e.g., "Initial Access"
    kill_chain_order: int = 0
    mitre_tactic: str = ""                  # MITRE ATT&CK tactic ID/name
    techniques: List[Dict[str, Any]] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)
    confidence: float = 0.0
    timeline: Optional[str] = None          # When this stage occurred
    description: str = ""
    is_observed: bool = False               # True if evidence supports this stage
    is_inferred: bool = False               # True if this stage is logically required

    def to_dict(self) -> Dict[str, Any]:
        return {
            "stage_name": self.stage_name,
            "kill_chain_order": self.kill_chain_order,
            "mitre_tactic": self.mitre_tactic,
            "techniques": self.techniques,
            "evidence": self.evidence,
            "confidence": round(self.confidence, 3),
            "timeline": self.timeline,
            "description": self.description,
            "is_observed": self.is_observed,
            "is_inferred": self.is_inferred,
        }


@dataclass
class AttackChain:
    """
    Complete attack chain with multiple stages.

    Supports MITRE ATT&CK, Cyber Kill Chain, and Diamond Model.
    """
    attack_chain_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    investigation_id: str = ""
    model: AttackChainModel = AttackChainModel.MITRE_ATTACK
    stages: List[AttackChainStage] = field(default_factory=list)
    initial_access_vector: str = ""
    primary_technique: str = ""
    attacker_goal: str = ""
    overall_confidence: float = 0.0
    diamond_model: Optional[Dict[str, Any]] = None  # Adversary, Capability, Infrastructure, Victim
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "attack_chain_id": self.attack_chain_id,
            "investigation_id": self.investigation_id,
            "model": self.model.value,
            "stages": [s.to_dict() for s in self.stages],
            "stage_count": len(self.stages),
            "initial_access_vector": self.initial_access_vector,
            "primary_technique": self.primary_technique,
            "attacker_goal": self.attacker_goal,
            "overall_confidence": round(self.overall_confidence, 3),
            "diamond_model": self.diamond_model,
            "created_at": self.created_at,
            "observed_stages": sum(1 for s in self.stages if s.is_observed),
            "inferred_stages": sum(1 for s in self.stages if s.is_inferred),
        }


# ── Hypothesis ────────────────────────────────────────────────────


@dataclass
class Hypothesis:
    """
    A single hypothesis about what occurred in an incident.

    Includes confidence, supporting and contradicting evidence,
    and a reasoning chain.
    """
    hypothesis_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    title: str = ""
    description: str = ""
    confidence: float = 0.0
    status: HypothesisStatus = HypothesisStatus.ACTIVE
    supporting_evidence: List[Dict[str, Any]] = field(default_factory=list)
    contradicting_evidence: List[Dict[str, Any]] = field(default_factory=list)
    reasoning: str = ""
    mitre_category: str = ""
    predicted_impact: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "hypothesis_id": self.hypothesis_id,
            "title": self.title,
            "description": self.description,
            "confidence": round(self.confidence, 3),
            "status": self.status.value,
            "supporting_evidence": self.supporting_evidence,
            "contradicting_evidence": self.contradicting_evidence,
            "reasoning": self.reasoning,
            "mitre_category": self.mitre_category,
            "predicted_impact": self.predicted_impact,
            "created_at": self.created_at,
        }


# ── Blast Radius ──────────────────────────────────────────────────


@dataclass
class BlastRadius:
    """Estimated blast radius of an incident."""
    investigation_id: str = ""
    affected_users: List[str] = field(default_factory=list)
    affected_endpoints: List[str] = field(default_factory=list)
    affected_servers: List[str] = field(default_factory=list)
    affected_domains: List[str] = field(default_factory=list)
    affected_identities: List[str] = field(default_factory=list)
    affected_cloud_resources: List[str] = field(default_factory=list)
    critical_assets: List[Dict[str, Any]] = field(default_factory=list)
    business_units: List[str] = field(default_factory=list)
    exposure_score: float = 0.0       # 0-100
    total_affected: int = 0
    data_classes_compromised: List[str] = field(default_factory=list)
    regulatory_exposure: List[str] = field(default_factory=list)
    reasoning: str = ""
    confidence: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "investigation_id": self.investigation_id,
            "affected_user_count": len(self.affected_users),
            "affected_endpoint_count": len(self.affected_endpoints),
            "affected_server_count": len(self.affected_servers),
            "affected_domain_count": len(self.affected_domains),
            "affected_identity_count": len(self.affected_identities),
            "affected_cloud_resource_count": len(self.affected_cloud_resources),
            "critical_asset_count": len(self.critical_assets),
            "business_units": self.business_units,
            "exposure_score": round(self.exposure_score, 1),
            "total_affected": self.total_affected,
            "data_classes_compromised": self.data_classes_compromised,
            "regulatory_exposure": self.regulatory_exposure,
            "reasoning": self.reasoning,
            "confidence": round(self.confidence, 3),
        }


# ── Business Impact ───────────────────────────────────────────────


@dataclass
class BusinessImpact:
    """Estimated business impact of an incident."""
    investigation_id: str = ""
    financial_impact: Dict[str, Any] = field(default_factory=lambda: {
        "estimated_loss_low": 0,
        "estimated_loss_high": 0,
        "currency": "USD",
        "description": "",
        "confidence": 0.0,
    })
    operational_impact: Dict[str, Any] = field(default_factory=lambda: {
        "severity": ImpactSeverity.NONE.value,
        "description": "",
        "systems_affected": [],
        "estimated_downtime_hours": 0,
    })
    regulatory_impact: Dict[str, Any] = field(default_factory=lambda: {
        "severity": ImpactSeverity.NONE.value,
        "description": "",
        "regulations": [],
        "potential_fines_low": 0,
        "potential_fines_high": 0,
    })
    compliance_impact: Dict[str, Any] = field(default_factory=lambda: {
        "severity": ImpactSeverity.NONE.value,
        "description": "",
        "requirements_affected": [],
    })
    customer_impact: Dict[str, Any] = field(default_factory=lambda: {
        "severity": ImpactSeverity.NONE.value,
        "description": "",
        "customers_affected": 0,
        "data_records_affected": 0,
    })
    reputation_impact: Dict[str, Any] = field(default_factory=lambda: {
        "severity": ImpactSeverity.NONE.value,
        "description": "",
        "public_relations_risk": "",
    })
    overall_severity: ImpactSeverity = ImpactSeverity.NONE
    overall_priority: str = "low"
    recovery_complexity: RecoveryComplexity = RecoveryComplexity.LOW
    reasoning: str = ""
    confidence: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "investigation_id": self.investigation_id,
            "financial_impact": self.financial_impact,
            "operational_impact": self.operational_impact,
            "regulatory_impact": self.regulatory_impact,
            "compliance_impact": self.compliance_impact,
            "customer_impact": self.customer_impact,
            "reputation_impact": self.reputation_impact,
            "overall_severity": self.overall_severity.value,
            "overall_priority": self.overall_priority,
            "recovery_complexity": self.recovery_complexity.value,
            "reasoning": self.reasoning,
            "confidence": round(self.confidence, 3),
        }


# ── Confidence ────────────────────────────────────────────────────


@dataclass
class ConfidenceFactor:
    """A single factor contributing to the overall confidence score."""
    name: str = ""
    score: float = 0.0
    weight: float = 1.0
    explanation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "score": round(self.score, 3),
            "weight": self.weight,
            "explanation": self.explanation,
        }


@dataclass
class ConfidenceReport:
    """Detailed explainable confidence for an analysis."""
    overall_confidence: float = 0.0
    factors: List[ConfidenceFactor] = field(default_factory=list)
    missing_evidence: List[str] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)
    llm_agreement: Optional[float] = None
    rule_agreement: float = 0.0
    historical_similarity: Optional[float] = None
    explanation: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "overall_confidence": round(self.overall_confidence, 3),
            "factors": [f.to_dict() for f in self.factors],
            "missing_evidence": self.missing_evidence,
            "limitations": self.limitations,
            "llm_agreement": round(self.llm_agreement, 3) if self.llm_agreement else None,
            "rule_agreement": round(self.rule_agreement, 3),
            "historical_similarity": round(self.historical_similarity, 3) if self.historical_similarity else None,
            "explanation": self.explanation,
            "created_at": self.created_at,
        }


# ── Attack Narrative ──────────────────────────────────────────────


@dataclass
class NarrativeEvent:
    """A single event in the chronological attack narrative."""
    timestamp: str = ""
    event_type: str = ""
    description: str = ""
    evidence: List[str] = field(default_factory=list)
    confidence: float = 0.0
    mitre_technique: str = ""
    actor: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "description": self.description,
            "evidence": self.evidence,
            "confidence": round(self.confidence, 3),
            "mitre_technique": self.mitre_technique,
            "actor": self.actor,
        }


@dataclass
class AttackNarrative:
    """Chronological narrative of the attack from initial access to impact."""
    narrative_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    investigation_id: str = ""
    events: List[NarrativeEvent] = field(default_factory=list)
    summary: str = ""
    attacker_profile: str = ""
    attack_duration_hours: float = 0.0
    time_to_detection_hours: float = 0.0
    time_to_response_hours: float = 0.0
    confidence: float = 0.0
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "narrative_id": self.narrative_id,
            "investigation_id": self.investigation_id,
            "events": [e.to_dict() for e in self.events],
            "event_count": len(self.events),
            "summary": self.summary,
            "attacker_profile": self.attacker_profile,
            "attack_duration_hours": round(self.attack_duration_hours, 2),
            "time_to_detection_hours": round(self.time_to_detection_hours, 2),
            "time_to_response_hours": round(self.time_to_response_hours, 2),
            "confidence": round(self.confidence, 3),
            "created_at": self.created_at,
        }


# ── Feedback ──────────────────────────────────────────────────────


@dataclass
class AnalystFeedback:
    """Feedback from a human analyst on the AI Analyst's work."""
    feedback_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    investigation_id: str = ""
    analyst: str = ""
    rating: int = 0                # 1-5
    comments: str = ""
    hypothesis_confirmed: bool = False
    action_taken: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "feedback_id": self.feedback_id,
            "investigation_id": self.investigation_id,
            "analyst": self.analyst,
            "rating": self.rating,
            "comments": self.comments,
            "hypothesis_confirmed": self.hypothesis_confirmed,
            "action_taken": self.action_taken,
            "created_at": self.created_at,
        }


# ── Master Report ─────────────────────────────────────────────────


@dataclass
class AnalystReport:
    """
    Complete report from the AI Security Analyst.

    Contains all analysis results: attack chain, hypotheses, blast radius,
    business impact, confidence, narrative, and recommendations.
    """
    report_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    investigation_id: str = ""
    incident_id: str = ""
    event_id: str = ""

    # Core analysis
    attack_chain: Optional[AttackChain] = None
    hypotheses: List[Hypothesis] = field(default_factory=list)
    blast_radius: Optional[BlastRadius] = None
    business_impact: Optional[BusinessImpact] = None
    confidence_report: Optional[ConfidenceReport] = None
    narrative: Optional[AttackNarrative] = None
    recommendations: List[Dict[str, Any]] = field(default_factory=list)

    # Report content
    executive_summary: str = ""
    analyst_notes: str = ""
    root_cause_summary: str = ""

    # Metadata
    risk_score: float = 0.0
    risk_level: str = ""
    overall_confidence: float = 0.0
    processing_time_ms: float = 0.0
    llm_used: bool = False
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "report_id": self.report_id,
            "investigation_id": self.investigation_id,
            "incident_id": self.incident_id,
            "event_id": self.event_id,
            "attack_chain": self.attack_chain.to_dict() if self.attack_chain else None,
            "hypotheses": [h.to_dict() for h in self.hypotheses],
            "top_hypothesis": self.hypotheses[0].to_dict() if self.hypotheses else None,
            "blast_radius": self.blast_radius.to_dict() if self.blast_radius else None,
            "business_impact": self.business_impact.to_dict() if self.business_impact else None,
            "confidence_report": self.confidence_report.to_dict() if self.confidence_report else None,
            "narrative": self.narrative.to_dict() if self.narrative else None,
            "recommendations": self.recommendations,
            "executive_summary": self.executive_summary,
            "analyst_notes": self.analyst_notes,
            "root_cause_summary": self.root_cause_summary,
            "risk_score": round(self.risk_score, 1),
            "risk_level": self.risk_level,
            "overall_confidence": round(self.overall_confidence, 3),
            "processing_time_ms": round(self.processing_time_ms, 1),
            "llm_used": self.llm_used,
            "created_at": self.created_at,
        }
