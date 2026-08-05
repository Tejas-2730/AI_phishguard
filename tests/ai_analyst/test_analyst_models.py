"""Tests for AI Analyst data models."""

from __future__ import annotations

import pytest

from src.services.enterprise_soc.agent.ai_analyst.analyst_models import (
    AnalystReport,
    AttackChain,
    AttackChainStage,
    AttackChainModel,
    Hypothesis,
    HypothesisStatus,
    BlastRadius,
    BusinessImpact,
    ImpactSeverity,
    RecoveryComplexity,
    ConfidenceReport,
    ConfidenceFactor,
    AttackNarrative,
    NarrativeEvent,
    AnalystFeedback,
    ReportFormat,
)


class TestAnalystModels:
    """Test data model creation and serialization."""

    def test_attack_chain_stage_defaults(self):
        """Test AttackChainStage default values."""
        stage = AttackChainStage()
        assert stage.stage_name == ""
        assert stage.kill_chain_order == 0
        assert stage.confidence == 0.0
        assert stage.is_observed is False
        assert stage.is_inferred is False
        assert stage.techniques == []

    def test_attack_chain_stage_to_dict(self):
        """Test AttackChainStage serialization."""
        stage = AttackChainStage(
            stage_name="Initial Access",
            kill_chain_order=3,
            mitre_tactic="initial_access",
            evidence=["phishing email detected"],
            confidence=0.85,
            is_observed=True,
        )
        d = stage.to_dict()
        assert d["stage_name"] == "Initial Access"
        assert d["kill_chain_order"] == 3
        assert d["confidence"] == 0.85
        assert d["is_observed"] is True
        assert d["is_inferred"] is False

    def test_attack_chain_defaults(self):
        """Test AttackChain default values."""
        chain = AttackChain()
        assert chain.model == AttackChainModel.MITRE_ATTACK
        assert chain.stages == []
        assert chain.overall_confidence == 0.0

    def test_attack_chain_to_dict(self):
        """Test AttackChain serialization."""
        stage = AttackChainStage(stage_name="Execution", confidence=0.7, is_observed=True)
        chain = AttackChain(
            investigation_id="inv-123",
            stages=[stage],
            initial_access_vector="Phishing email",
            overall_confidence=0.75,
        )
        d = chain.to_dict()
        assert d["investigation_id"] == "inv-123"
        assert d["initial_access_vector"] == "Phishing email"
        assert d["stage_count"] == 1
        assert d["overall_confidence"] == 0.75
        assert d["observed_stages"] == 1

    def test_hypothesis_defaults(self):
        """Test Hypothesis default values."""
        h = Hypothesis()
        assert h.title == ""
        assert h.confidence == 0.0
        assert h.status == HypothesisStatus.ACTIVE
        assert h.supporting_evidence == []

    def test_hypothesis_to_dict(self):
        """Test Hypothesis serialization."""
        h = Hypothesis(
            title="Credential Phishing",
            confidence=0.91,
            status=HypothesisStatus.LIKELY,
            reasoning="Email IOC with MFA failure",
        )
        d = h.to_dict()
        assert d["title"] == "Credential Phishing"
        assert d["confidence"] == 0.91
        assert d["status"] == "likely"
        assert d["reasoning"] == "Email IOC with MFA failure"

    def test_hypothesis_status_values(self):
        """Test all HypothesisStatus values."""
        assert HypothesisStatus.ACTIVE.value == "active"
        assert HypothesisStatus.LIKELY.value == "likely"
        assert HypothesisStatus.UNLIKELY.value == "unlikely"
        assert HypothesisStatus.REJECTED.value == "rejected"
        assert HypothesisStatus.CONFIRMED.value == "confirmed"

    def test_blast_radius_defaults(self):
        """Test BlastRadius default values."""
        br = BlastRadius()
        assert br.affected_users == []
        assert br.exposure_score == 0.0
        assert br.total_affected == 0

    def test_blast_radius_to_dict(self):
        """Test BlastRadius serialization."""
        br = BlastRadius(
            investigation_id="inv-456",
            affected_domains=["evil.com", "phish.net"],
            affected_identities=["user@corp.com"],
            exposure_score=65.5,
            total_affected=3,
        )
        d = br.to_dict()
        assert d["investigation_id"] == "inv-456"
        assert d["affected_domain_count"] == 2
        assert d["affected_identity_count"] == 1
        assert d["exposure_score"] == 65.5

    def test_business_impact_defaults(self):
        """Test BusinessImpact default values."""
        bi = BusinessImpact()
        assert bi.overall_severity == ImpactSeverity.NONE
        assert bi.overall_priority == "low"
        assert bi.recovery_complexity == RecoveryComplexity.LOW

    def test_business_impact_to_dict(self):
        """Test BusinessImpact serialization."""
        bi = BusinessImpact(
            overall_severity=ImpactSeverity.HIGH,
            overall_priority="high",
            recovery_complexity=RecoveryComplexity.MEDIUM,
            confidence=0.8,
        )
        d = bi.to_dict()
        assert d["overall_severity"] == "high"
        assert d["overall_priority"] == "high"
        assert d["recovery_complexity"] == "medium"
        assert d["confidence"] == 0.8

    def test_confidence_report_defaults(self):
        """Test ConfidenceReport default values."""
        cr = ConfidenceReport()
        assert cr.overall_confidence == 0.0
        assert cr.factors == []
        assert cr.rule_agreement == 0.0

    def test_confidence_report_to_dict(self):
        """Test ConfidenceReport serialization."""
        factor = ConfidenceFactor(name="Evidence Quality", score=0.85, weight=0.2)
        cr = ConfidenceReport(
            overall_confidence=0.82,
            factors=[factor],
            missing_evidence=["IOC correlation data"],
            explanation="Strong evidence quality with gaps",
        )
        d = cr.to_dict()
        assert d["overall_confidence"] == 0.82
        assert len(d["factors"]) == 1
        assert d["factors"][0]["name"] == "Evidence Quality"
        assert d["missing_evidence"] == ["IOC correlation data"]

    def test_attack_narrative_to_dict(self):
        """Test AttackNarrative serialization."""
        event = NarrativeEvent(
            timestamp="2026-07-30T08:41:00",
            event_type="initial_access",
            description="Phishing email opened",
            confidence=0.85,
        )
        narrative = AttackNarrative(
            investigation_id="inv-789",
            events=[event],
            summary="Phishing attack narrative",
            confidence=0.8,
        )
        d = narrative.to_dict()
        assert d["event_count"] == 1
        assert d["events"][0]["event_type"] == "initial_access"
        assert d["confidence"] == 0.8

    def test_analyst_feedback_to_dict(self):
        """Test AnalystFeedback serialization."""
        fb = AnalystFeedback(
            investigation_id="inv-101",
            analyst="jane.doe",
            rating=4,
            hypothesis_confirmed=True,
            comments="Good analysis, confirmed the phishing hypothesis",
        )
        d = fb.to_dict()
        assert d["investigation_id"] == "inv-101"
        assert d["rating"] == 4
        assert d["hypothesis_confirmed"] is True

    def test_analyst_report_defaults(self):
        """Test AnalystReport default values."""
        report = AnalystReport()
        assert report.risk_score == 0.0
        assert report.risk_level == ""
        assert report.overall_confidence == 0.0
        assert report.hypotheses == []
        assert report.recommendations == []

    def test_analyst_report_to_dict(self):
        """Test AnalystReport serialization."""
        h = Hypothesis(title="Phishing", confidence=0.9)
        report = AnalystReport(
            investigation_id="inv-202",
            incident_id="inc-303",
            event_id="evt-404",
            hypotheses=[h],
            risk_score=85.0,
            risk_level="high",
            overall_confidence=0.85,
            executive_summary="Executive summary text",
            analyst_notes="Analyst notes text",
            root_cause_summary="Phishing Campaign",
        )
        d = report.to_dict()
        assert d["investigation_id"] == "inv-202"
        assert d["risk_score"] == 85.0
        assert d["risk_level"] == "high"
        assert d["overall_confidence"] == 0.85
        assert d["top_hypothesis"]["title"] == "Phishing"

    def test_report_format_values(self):
        """Test ReportFormat enum values."""
        assert ReportFormat.JSON.value == "json"
        assert ReportFormat.MARKDOWN.value == "markdown"
        assert ReportFormat.STRUCTURED.value == "structured"

    def test_attack_chain_model_values(self):
        """Test AttackChainModel enum values."""
        assert AttackChainModel.MITRE_ATTACK.value == "mitre_attack"
        assert AttackChainModel.CYBER_KILL_CHAIN.value == "cyber_kill_chain"
        assert AttackChainModel.DIAMOND.value == "diamond"

    def test_impact_severity_values(self):
        """Test ImpactSeverity enum values."""
        assert ImpactSeverity.NONE.value == "none"
        assert ImpactSeverity.LOW.value == "low"
        assert ImpactSeverity.MEDIUM.value == "medium"
        assert ImpactSeverity.HIGH.value == "high"
        assert ImpactSeverity.CRITICAL.value == "critical"

    def test_recovery_complexity_values(self):
        """Test RecoveryComplexity enum values."""
        assert RecoveryComplexity.TRIVIAL.value == "trivial"
        assert RecoveryComplexity.LOW.value == "low"
        assert RecoveryComplexity.MEDIUM.value == "medium"
        assert RecoveryComplexity.HIGH.value == "high"
        assert RecoveryComplexity.EXTREME.value == "extreme"
