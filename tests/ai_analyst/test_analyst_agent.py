"""Integration tests for AI Analyst Agent."""

from __future__ import annotations

import pytest

from src.services.enterprise_soc.agent.ai_analyst import AIAnalystAgent
from src.services.enterprise_soc.agent.ai_analyst.analyst_models import (
    AnalystReport,
    ReportFormat,
    HypothesisStatus,
)


class TestAnalystAgentIntegration:
    """Integration tests for the AI Analyst Agent."""

    def test_agent_initialization(self):
        """Test agent initializes without dependencies."""
        agent = AIAnalystAgent()
        assert agent is not None
        assert agent._memory is not None
        assert agent._investigation is None
        assert agent._reasoning is None

    def test_agent_status(self):
        """Test agent status report."""
        agent = AIAnalystAgent()
        status = agent.get_analyst_status()
        assert status["analyst_version"] == "1.0.0"
        assert "total_analyses" in status
        assert "llm_available" in status

    def test_empty_report_creation(self):
        """Test empty report creation for failed analysis."""
        report = AIAnalystAgent._empty_report(
            incident_id="inc-001",
            event_id="evt-001",
            reason="Investigation engine unavailable",
        )
        assert isinstance(report, AnalystReport)
        assert report.incident_id == "inc-001"
        assert report.event_id == "evt-001"
        assert "unavailable" in report.executive_summary

    def test_fallback_recommendations_critical(self):
        """Test fallback recommendation generation for critical risk."""
        from src.services.enterprise_soc.agent.ai_analyst.analyst_models import (
            AttackChain, AttackChainStage,
        )

        agent = AIAnalystAgent()

        class MockReport:
            risk_score = 95
            confidence = 0.9
            event_id = "evt-001"
            root_cause = None

        chain = AttackChain(
            stages=[AttackChainStage(stage_name="Initial Access", confidence=0.9, is_observed=True,
                                      techniques=[{"technique_name": "Phishing"}])],
            initial_access_vector="Phishing email",
        )

        recs = agent._build_fallback_recommendations(MockReport(), chain, None)
        assert len(recs) >= 3
        assert any("immediate" in r.get("priority", "") for r in recs)
        assert any("incident response" in r.get("action", "").lower() for r in recs)

    def test_fallback_recommendations_low_risk(self):
        """Test fallback recommendation generation for low risk."""
        agent = AIAnalystAgent()

        class MockReport:
            risk_score = 20
            confidence = 0.5
            event_id = "evt-002"
            root_cause = None

        recs = agent._build_fallback_recommendations(MockReport(), None, None)
        assert len(recs) >= 1  # Should at least have documentation recommendation

    def test_provide_feedback(self):
        """Test feedback storage."""
        agent = AIAnalystAgent()
        result = agent.provide_feedback(
            investigation_id="inv-001",
            analyst="jane.doe",
            rating=4,
            comments="Good analysis",
            hypothesis_confirmed=True,
        )
        assert result is True
        assert len(agent._memory._feedback) == 1

    def test_build_executive_summary(self):
        """Test executive summary building."""
        agent = AIAnalystAgent()

        class MockReport:
            risk_score = 85
            confidence = 0.8
            event_id = "evt-001"
            root_cause = None

        from src.services.enterprise_soc.agent.ai_analyst.analyst_models import (
            Hypothesis, BusinessImpact, ImpactSeverity, AttackChain, AttackChainStage,
        )

        hypothesis = type('Hyp', (), {
            'title': 'Credential Phishing', 'confidence': 0.91, 'reasoning': 'Test'
        })()

        chain = AttackChain(
            stages=[AttackChainStage(stage_name="Recon", confidence=0.5, is_observed=True)],
        )

        bi = BusinessImpact(
            overall_severity=ImpactSeverity.HIGH,
            financial_impact={"estimated_loss_low": 50000, "estimated_loss_high": 500000},
        )

        summary = agent._build_executive_summary(MockReport(), hypothesis, chain, bi)
        assert summary != ""
        assert "Credential Phishing" in summary
        assert "$50,000" in summary

    def test_publish_analyst_event_no_bus(self):
        """Test event publishing doesn't fail without event bus."""
        agent = AIAnalystAgent()
        report = AnalystReport(investigation_id="inv-001")
        # Should not raise
        agent._publish_analyst_event("TEST_EVENT", report)

    def test_get_report_not_found(self):
        """Test get_report returns None for missing report."""
        agent = AIAnalystAgent()
        assert agent._get_report("nonexistent") is None

    def test_generate_summary_not_found(self):
        """Test generate_summary returns error for missing investigation."""
        agent = AIAnalystAgent()
        result = agent.generate_summary("nonexistent")
        assert "error" in result
