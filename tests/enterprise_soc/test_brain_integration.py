"""Integration tests for the SOC Brain engine."""

from __future__ import annotations

import pytest
from src.services.enterprise_soc.brain import SOCBrain
from src.services.enterprise_soc.brain.brain_models import BrainDecisionType


class TestSOCBrainIntegration:
    """Integration tests for SOC Brain."""

    def setup_method(self):
        self.brain = SOCBrain()

    def test_brain_initialization(self):
        """Test that SOC Brain initializes with all components."""
        status = self.brain.get_status()
        assert status["status"] == "ready"
        assert "health" in status
        assert status["decisions_made"] == 0

    def test_brain_components_healthy(self):
        """Test that all brain components report healthy."""
        status = self.brain.get_status()
        components = status.get("health", {}).get("components", {})
        assert len(components) > 0
        for name, health in components.items():
            assert health.get("status") == "healthy", f"Component {name} not healthy"

    def test_brain_make_decision(self):
        """Test making a simple decision."""
        decision = self.brain.decide(
            source_type="alert",
            source_id="test-alert-1",
            source_summary="Suspicious login attempt detected",
            context={"domain": "example.com", "confidence": 0.85},
        )
        assert decision.decision_id is not None
        valid_types = [t.value for t in BrainDecisionType]
        assert decision.decision_type.value in valid_types

    def test_brain_get_metrics(self):
        """Test getting brain metrics."""
        metrics = self.brain.get_metrics()
        assert isinstance(metrics, dict)

    def test_brain_get_policies(self):
        """Test getting brain policies."""
        policies = self.brain.get_policies()
        assert isinstance(policies, list)

    def test_brain_health_check(self):
        """Test the brain health check via status endpoint."""
        status = self.brain.get_status()
        assert "health" in status
        health = status["health"]
        assert "components" in health

    def test_brain_provide_feedback(self):
        """Test providing feedback on a decision."""
        decision = self.brain.decide(
            source_type="test",
            source_id="test-feedback-1",
            source_summary="Feedback test",
            context={"domain": "test.com"},
        )
        feedback = self.brain.provide_feedback(
            decision_id=decision.decision_id,
            source="test",
            feedback_type="accuracy",
            rating=1,
            comment="Good decision",
            created_by="test-analyst",
        )
        assert feedback is not None
        assert feedback.rating == 1

    def test_brain_emergency_mode(self):
        """Test toggling emergency mode."""
        self.brain.set_emergency_mode(True)
        status = self.brain.get_status()
        assert status["status"] == "emergency"
        self.brain.set_emergency_mode(False)
        status = self.brain.get_status()
        assert status["status"] == "ready"
