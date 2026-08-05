"""Tests for AI Analyst Report Generator."""

from __future__ import annotations

import pytest

from src.services.enterprise_soc.agent.ai_analyst.report_generator import (
    ReportGenerator,
)
from src.services.enterprise_soc.agent.ai_analyst.analyst_models import (
    AnalystReport,
    ReportFormat,
    AttackChain,
    AttackChainStage,
    Hypothesis,
    BlastRadius,
    BusinessImpact,
    AttackNarrative,
    NarrativeEvent,
)


class TestReportGenerator:
    """Test report generation."""

    @pytest.fixture
    def generator(self):
        return ReportGenerator()

    @pytest.fixture
    def sample_report(self):
        """Create a sample report for testing."""
        chain = AttackChain(
            investigation_id="inv-001",
            initial_access_vector="Phishing email",
            primary_technique="T1566",
            stages=[
                AttackChainStage(stage_name="Initial Access", confidence=0.9, is_observed=True),
                AttackChainStage(stage_name="Execution", confidence=0.7, is_observed=True),
            ],
        )
        hypotheses = [
            Hypothesis(title="Credential Phishing", confidence=0.91),
            Hypothesis(title="Malware Infection", confidence=0.45),
        ]
        br = BlastRadius(exposure_score=60, total_affected=5)
        bi = BusinessImpact(overall_priority="high")
        narrative = AttackNarrative(
            events=[NarrativeEvent(timestamp="2026-01-01T00:00:00", event_type="initial", description="Test")],
        )
        return AnalystReport(
            investigation_id="inv-001",
            incident_id="inc-001",
            event_id="evt-001",
            attack_chain=chain,
            hypotheses=hypotheses,
            blast_radius=br,
            business_impact=bi,
            narrative=narrative,
            recommendations=[
                {"action": "Block domain", "priority": "immediate", "reasoning": "Critical threat"},
                {"action": "Investigate user", "priority": "high", "reasoning": "Potential compromise"},
            ],
            executive_summary="Executive summary content",
            analyst_notes="Analyst notes content",
            root_cause_summary="Phishing Campaign",
            risk_score=85.0,
            risk_level="high",
            overall_confidence=0.85,
            llm_used=True,
        )

    def test_executive_structured(self, generator, sample_report):
        """Test structured executive report generation."""
        result = generator.generate_executive_report(sample_report, ReportFormat.STRUCTURED)
        assert result["report_type"] == "executive"
        assert result["incident_summary"]["risk_score"] == 85.0
        assert result["incident_summary"]["risk_level"] == "high"
        assert len(result["key_recommendations"]) == 2
        assert "llm_used" in result

    def test_executive_json(self, generator, sample_report):
        """Test JSON executive report generation."""
        result = generator.generate_executive_report(sample_report, ReportFormat.JSON)
        assert isinstance(result, str)
        assert '"report_type": "executive"' in result

    def test_executive_markdown(self, generator, sample_report):
        """Test Markdown executive report generation."""
        result = generator.generate_executive_report(sample_report, ReportFormat.MARKDOWN)
        assert isinstance(result, str)
        assert "Executive Security Report" in result
        assert "Key Recommendations" in result

    def test_analyst_structured(self, generator, sample_report):
        """Test structured analyst report generation."""
        result = generator.generate_analyst_report(sample_report, ReportFormat.STRUCTURED)
        assert result["report_type"] == "soc_analyst"
        assert "attack_chain" in result
        assert len(result["hypotheses"]) == 2

    def test_analyst_markdown(self, generator, sample_report):
        """Test Markdown analyst report generation."""
        result = generator.generate_analyst_report(sample_report, ReportFormat.MARKDOWN)
        assert isinstance(result, str)
        assert "SOC Analyst Report" in result
        assert "Hypotheses Ranking" in result
        assert "Recommendations" in result

    def test_technical_structured(self, generator, sample_report):
        """Test structured technical report generation."""
        result = generator.generate_technical_report(sample_report, ReportFormat.STRUCTURED)
        assert result["report_type"] == "technical"
        assert "full_attack_chain" in result
        assert "all_hypotheses" in result
        assert result["llm_used"] is True

    def test_next_actions(self, generator, sample_report):
        """Test next action generation."""
        actions = generator._get_next_actions(sample_report)
        assert len(actions) >= 1
        assert "IMMEDIATE" in actions[0]

    def test_empty_report(self, generator):
        """Test report generation with empty report."""
        report = AnalystReport()
        result = generator.generate_executive_report(report)
        assert result["report_type"] == "executive"
        assert result["incident_summary"]["risk_score"] == 0.0

    def test_threat_intel_summary(self, generator, sample_report):
        """Test threat intelligence summary extraction."""
        summary = generator._get_threat_intel_summary(sample_report)
        assert isinstance(summary, dict)

    def test_mitre_summary(self, generator, sample_report):
        """Test MITRE ATT&CK summary extraction."""
        summary = generator._get_mitre_summary(sample_report)
        assert summary["total_stages"] == 2
        assert summary["observed_stages"] >= 1
