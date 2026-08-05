"""
PhishGuard AI – Tests for Response Validation
================================================
Phase 12.4: Tests for security validation of response actions.

Tests:
  - Missing evidence for high/critical risk fails
  - Missing reasoning fails
  - Low confidence fails
  - Invalid target fails
  - Duplicate action detection
  - Unauthorized role fails
  - Valid action passes all checks
"""

from __future__ import annotations

import pytest

from src.services.enterprise_soc.agent.response.response_models import (
    ResponseAction,
    ResponseActionType,
    RiskLevel,
)
from src.services.enterprise_soc.agent.response.action_validator import (
    ActionValidator,
    ValidationResult,
)


@pytest.fixture
def validator() -> ActionValidator:
    return ActionValidator()


class TestResponseValidation:
    """Tests for response action validation security checks."""

    def test_valid_action_passes(self, validator):
        """A fully valid action should pass all checks."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            confidence=0.85,
            reasoning="Phishing domain detected with credential harvesting form",
            risk_level=RiskLevel.CRITICAL,
            evidence_refs=["evidence-001", "evidence-002"],
            requires_approval=True,
        )
        result = validator.validate(action)
        assert result.is_valid is True
        assert result.confidence_ok is True
        assert result.evidence_ok is True
        assert result.target_valid is True
        assert result.not_duplicate is True

    def test_missing_evidence_for_critical_fails(self, validator):
        """Critical risk action without evidence should fail."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            confidence=0.85,
            reasoning="Block malicious domain",
            risk_level=RiskLevel.CRITICAL,
            evidence_refs=[],
        )
        result = validator.validate(action)
        assert result.evidence_ok is False
        assert result.is_valid is False

    def test_missing_evidence_for_high_fails(self, validator):
        """High risk action without evidence should fail."""
        action = ResponseAction(
            action_type=ResponseActionType.ISOLATE_HOST,
            target="host-001",
            confidence=0.85,
            reasoning="Isolate compromised host",
            risk_level=RiskLevel.HIGH,
            evidence_refs=[],
        )
        result = validator.validate(action)
        assert result.evidence_ok is False
        assert result.is_valid is False

    def test_low_risk_missing_evidence_has_warning(self, validator):
        """Low risk action without evidence should get warning, not fail."""
        action = ResponseAction(
            action_type=ResponseActionType.DOCUMENT_FINDINGS,
            target="case-001",
            confidence=0.5,
            reasoning="Document findings",
            risk_level=RiskLevel.LOW,
            evidence_refs=[],
        )
        result = validator.validate(action)
        assert result.evidence_ok is True
        assert len(result.warnings) > 0

    def test_missing_reasoning_fails(self, validator):
        """Action without reasoning should fail."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            confidence=0.85,
            reasoning="",
            risk_level=RiskLevel.CRITICAL,
            evidence_refs=["evidence-001"],
        )
        result = validator.validate(action)
        assert result.is_valid is False
        assert any("reasoning" in e.lower() for e in result.errors)

    def test_blank_reasoning_fails(self, validator):
        """Action with whitespace-only reasoning should fail."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            confidence=0.85,
            reasoning="   ",
            risk_level=RiskLevel.CRITICAL,
            evidence_refs=["evidence-001"],
        )
        result = validator.validate(action)
        assert result.is_valid is False

    def test_low_confidence_fails(self, validator):
        """Low confidence should fail validation."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            confidence=0.3,
            reasoning="Low confidence observation",
            risk_level=RiskLevel.CRITICAL,
            evidence_refs=["evidence-001"],
        )
        result = validator.validate(action)
        assert result.confidence_ok is False
        assert result.is_valid is False

    def test_empty_target_fails(self, validator):
        """Empty target should fail validation."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="",
            confidence=0.85,
            reasoning="Valid reasoning",
            risk_level=RiskLevel.HIGH,
            evidence_refs=["evidence-001"],
        )
        result = validator.validate(action)
        assert result.target_valid is False
        assert result.is_valid is False

    def test_whitespace_target_fails(self, validator):
        """Whitespace-only target should fail validation."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="   ",
            confidence=0.85,
            reasoning="Valid reasoning",
            risk_level=RiskLevel.HIGH,
            evidence_refs=["evidence-001"],
        )
        result = validator.validate(action)
        assert result.target_valid is False
        assert result.is_valid is False

    def test_long_target_fails(self, validator):
        """Target > 1024 chars should fail validation."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="x" * 1025,
            confidence=0.85,
            reasoning="Valid reasoning",
            risk_level=RiskLevel.HIGH,
            evidence_refs=["evidence-001"],
        )
        result = validator.validate(action)
        assert result.target_valid is False
        assert result.is_valid is False

    def test_duplicate_action_detected(self, validator):
        """Duplicate action (same type + target) should generate warning."""
        action1 = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            confidence=0.85,
            reasoning="Block domain",
            evidence_refs=["ev-001"],
        )
        action2 = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            confidence=0.85,
            reasoning="Block domain duplicate",
            evidence_refs=["ev-001"],
        )
        result = validator.validate(action2, existing_actions=[action1])
        assert result.not_duplicate is False
        assert len(result.warnings) > 0
        assert "duplicate" in result.warnings[0].lower()

    def test_unauthorized_role_fails(self, validator):
        """Action with unauthorized role should fail validation."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            confidence=0.85,
            reasoning="Block malicious domain",
            evidence_refs=["evidence-001"],
            risk_level=RiskLevel.CRITICAL,
        )
        # AUDITOR should not have permission for block actions
        result = validator.validate(action, user_role="AUDITOR")
        assert result.permission_ok is False
        assert result.is_valid is False

    def test_authorized_role_passes(self, validator):
        """Action with authorized role should pass permission check."""
        action = ResponseAction(
            action_type=ResponseActionType.NOTIFY_ANALYST,
            target="analyst@example.com",
            confidence=0.5,
            reasoning="Notify analyst of findings",
            risk_level=RiskLevel.LOW,
        )
        result = validator.validate(action, user_role="ANALYST")
        assert result.permission_ok is True

    def test_validation_result_to_dict(self, validator):
        """ValidationResult.to_dict() should contain all fields."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            confidence=0.85,
            reasoning="Block domain",
            risk_level=RiskLevel.CRITICAL,
            evidence_refs=["ev-001"],
        )
        result = validator.validate(action)
        d = result.to_dict()
        assert "action_id" in d
        assert "is_valid" in d
        assert "confidence_ok" in d
        assert "evidence_ok" in d
        assert "permission_ok" in d
        assert "target_valid" in d
        assert "not_duplicate" in d
        assert "errors" in d
        assert "warnings" in d
