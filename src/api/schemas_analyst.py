"""
PhishGuard AI – AI Security Analyst API Schemas
=================================================
Phase 13: Pydantic models for analyst request/response types.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class AnalystAnalyzeRequest(BaseModel):
    """Request to trigger AI Analyst analysis."""
    incident_id: str = ""
    event_id: str = ""
    event_data: Dict[str, Any] = Field(default_factory=dict)


class AnalystReportResponse(BaseModel):
    """Complete analyst report."""
    report_id: str = ""
    investigation_id: str = ""
    incident_id: str = ""
    event_id: str = ""
    executive_summary: str = ""
    risk_score: float = 0.0
    risk_level: str = "low"
    overall_confidence: float = 0.0
    hypothesis_count: int = 0
    recommendation_count: int = 0
    processing_time_ms: float = 0.0
    llm_used: bool = False
    created_at: str = ""
    attack_chain: Optional[Dict[str, Any]] = None
    hypotheses: List[Dict[str, Any]] = []
    blast_radius: Optional[Dict[str, Any]] = None
    business_impact: Optional[Dict[str, Any]] = None
    narrative: Optional[Dict[str, Any]] = None
    recommendations: List[Dict[str, Any]] = []


class AnalystSummaryResponse(BaseModel):
    """Executive summary from the AI Analyst."""
    investigation_id: str = ""
    report_id: str = ""
    executive_summary: str = ""
    risk_score: float = 0.0
    risk_level: str = "low"
    overall_confidence: float = 0.0
    root_cause: str = ""
    top_hypothesis: Optional[Dict[str, Any]] = None
    business_impact_severity: str = "unknown"
    blast_radius_score: float = 0.0
    recommendation_count: int = 0
    generated_at: str = ""


class AttackChainResponse(BaseModel):
    """MITRE ATT&CK attack chain."""
    attack_chain_id: str = ""
    investigation_id: str = ""
    model: str = "mitre_attack"
    stages: List[Dict[str, Any]] = []
    stage_count: int = 0
    initial_access_vector: str = ""
    primary_technique: str = ""
    attacker_goal: str = ""
    overall_confidence: float = 0.0
    diamond_model: Optional[Dict[str, Any]] = None
    created_at: str = ""


class NarrativeResponse(BaseModel):
    """Attack narrative timeline."""
    narrative_id: str = ""
    investigation_id: str = ""
    events: List[Dict[str, Any]] = []
    event_count: int = 0
    summary: str = ""
    attacker_profile: str = ""
    attack_duration_hours: float = 0.0
    confidence: float = 0.0


class BusinessImpactResponse(BaseModel):
    """Business impact assessment."""
    investigation_id: str = ""
    financial_impact: Dict[str, Any] = Field(default_factory=dict)
    operational_impact: Dict[str, Any] = Field(default_factory=dict)
    regulatory_impact: Dict[str, Any] = Field(default_factory=dict)
    overall_severity: str = "none"
    overall_priority: str = "low"
    recovery_complexity: str = "low"
    confidence: float = 0.0


class BlastRadiusResponse(BaseModel):
    """Blast radius assessment."""
    investigation_id: str = ""
    affected_domains: List[str] = []
    affected_identities: List[str] = []
    affected_endpoints: List[str] = []
    affected_servers: List[str] = []
    affected_cloud_resources: List[str] = []
    business_units: List[str] = []
    exposure_score: float = 0.0
    total_affected: int = 0
    data_classes_compromised: List[str] = []
    regulatory_exposure: List[str] = []
    reasoning: str = ""
    confidence: float = 0.0


class AnalystFeedbackRequest(BaseModel):
    """Feedback on an analyst analysis."""
    investigation_id: str
    analyst: str = ""
    rating: int = Field(0, ge=0, le=5)
    comments: str = ""
    hypothesis_confirmed: bool = False
    action_taken: str = ""


class AnalystStatusResponse(BaseModel):
    """Status of the AI Analyst."""
    analyst_version: str = "1.0.0"
    total_analyses: int = 0
    total_feedback: int = 0
    llm_available: bool = False
    patterns_learned: int = 0
