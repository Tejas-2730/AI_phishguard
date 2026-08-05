"""
PhishGuard AI – Tests for Autonomous Response & SOAR Module
=============================================================
Phase 12.4: Tests for ResponsePlanner, ApprovalManager, PlaybookExecutor,
RollbackManager, ActionValidator, ResponseMemory, AutonomousResponseEngine.

Tests:
  - ResponsePlanner phishing analysis → block action
  - ResponsePlanner malware analysis → block action  
  - ResponsePlanner unknown recommendation → default action
  - ApprovalManager low risk → auto-approved
  - ApprovalManager critical risk → requires SOC_MANAGER
  - ApprovalManager insufficient role → rejected
  - ActionValidator valid action → passes
  - ActionValidator low confidence → fails
  - ActionValidator duplicate → warning
  - ActionValidator invalid target → fails
  - PlaybookExecutor executes plan → completion
  - RollbackManager creates rollback action
  - RollbackManager irreversible action
  - ResponseMemory store and retrieve
  - AutonomousResponseEngine full pipeline
  - AutonomousResponseEngine refuse approval
  - Verification: every action has reasoning
  - Verification: no destructive actions without approval
"""

from __future__ import annotations

import pytest
from typing import Any, Dict, List, Optional
from datetime import datetime, timezone

from src.services.enterprise_soc.agent.response.response_models import (
    ResponseAction,
    ResponseActionType,
    ResponseActionCategory,
    ResponsePlan,
    ApprovalRecord,
    ExecutionReport,
    ExecutionStep,
    ActionStatus,
    ApprovalDecision,
    RiskLevel,
    ResponsePriority,
    ROLLBACK_MAP,
    APPROVAL_ROLE_MAP,
)
from src.services.enterprise_soc.agent.response.response_planner import (
    ResponsePlanner,
)
from src.services.enterprise_soc.agent.response.action_validator import (
    ActionValidator,
    ValidationResult,
)
from src.services.enterprise_soc.agent.response.approval_manager import (
    ApprovalManager,
)
from src.services.enterprise_soc.agent.response.playbook_executor import (
    PlaybookExecutor,
)
from src.services.enterprise_soc.agent.response.rollback_manager import (
    RollbackManager,
)
from src.services.enterprise_soc.agent.response.response_memory import (
    ResponseMemory,
)
from src.services.enterprise_soc.agent.response.response_engine import (
    AutonomousResponseEngine,
)
from src.services.enterprise_soc.agent.reasoning.reasoning_models import (
    SecurityReasoningReport,
    ThreatAnalysis,
    AttackClassification,
    Explanation,
    Recommendation,
    RecommendationCategory,
    RecommendationPriority,
    AttackCategory,
    AttackComplexity,
)


# ═════════════════════════════════════════════════════════════════
#  FIXTURES
# ═════════════════════════════════════════════════════════════════


@pytest.fixture
def planner() -> ResponsePlanner:
    return ResponsePlanner()


@pytest.fixture
def validator() -> ActionValidator:
    return ActionValidator()


@pytest.fixture
def approval_manager() -> ApprovalManager:
    return ApprovalManager()


@pytest.fixture
def executor() -> PlaybookExecutor:
    return PlaybookExecutor()


@pytest.fixture
def rollback_manager() -> RollbackManager:
    return RollbackManager()


@pytest.fixture
def memory() -> ResponseMemory:
    return ResponseMemory()


@pytest.fixture
def engine() -> AutonomousResponseEngine:
    return AutonomousResponseEngine()


@pytest.fixture
def phishing_reasoning_report() -> SecurityReasoningReport:
    """A reasoning report for a phishing campaign."""
    return SecurityReasoningReport(
        reasoning_id="reason-001",
        investigation_id="invest-001",
        threat_analysis=ThreatAnalysis(
            attack_category="phishing",
            attacker_goal="Credential theft via fake Google login page",
            attack_complexity=AttackComplexity.LOW,
            affected_assets=["google.com users"],
            severity="critical",
            confidence=0.85,
            explanation="Domain registered 3 days ago with suspicious DNS",
        ),
        attack_classification=AttackClassification(
            category=AttackCategory.INITIAL_ACCESS,
            kill_chain_stage="initial_access",
            confidence=0.8,
            reasoning="Phishing domain with credential harvesting intent",
        ),
        explanation=Explanation(
            executive_summary="This is a phishing campaign.",
            technical_explanation="Domain registered 3 days ago with suspicious DNS",
            analyst_explanation="Investigate related domains and block IOC",
        ),
        recommendations=[
            Recommendation(
                action="Block the malicious domain at the email gateway and web proxy",
                priority=RecommendationPriority.IMMEDIATE,
                category=RecommendationCategory.BLOCK,
                reasoning="Phishing domains require immediate blocking",
                evidence=["malicious-domain.com"],
            ),
            Recommendation(
                action="Alert all users about the active phishing campaign",
                priority=RecommendationPriority.IMMEDIATE,
                category=RecommendationCategory.NOTIFY,
                reasoning="User awareness prevents compromise",
            ),
            Recommendation(
                action="Search for additional related domains",
                priority=RecommendationPriority.INVESTIGATION,
                category=RecommendationCategory.INVESTIGATE,
                reasoning="Attackers often register multiple domains",
            ),
        ],
        confidence=0.8,
        llm_used=False,
        llm_provider="fallback",
        reasoning="Phishing campaign detected with high confidence",
        evidence_summary=["Domain registered 3 days ago"],
    )


@pytest.fixture
def malware_reasoning_report() -> SecurityReasoningReport:
    """A reasoning report for malware infrastructure."""
    return SecurityReasoningReport(
        reasoning_id="reason-002",
        investigation_id="invest-002",
        threat_analysis=ThreatAnalysis(
            attack_category="malware",
            attacker_goal="C2 communication and data exfiltration",
            attack_complexity=AttackComplexity.MEDIUM,
            affected_assets=["internal systems"],
            severity="high",
            confidence=0.75,
            explanation="IP address associated with known C2 infrastructure",
        ),
        recommendations=[
            Recommendation(
                action="Block all associated IP addresses at the network perimeter",
                priority=RecommendationPriority.IMMEDIATE,
                category=RecommendationCategory.BLOCK,
                reasoning="Block C2 infrastructure to prevent data exfiltration",
                evidence=["192.168.1.100", "10.0.0.50"],
            ),
            Recommendation(
                action="Scan endpoint devices for connections to identified C2",
                priority=RecommendationPriority.IMMEDIATE,
                category=RecommendationCategory.INVESTIGATE,
                reasoning="Detecting compromised endpoints is critical",
            ),
        ],
        confidence=0.75,
        llm_used=False,
        llm_provider="fallback",
        reasoning="Malware infrastructure detected",
        evidence_summary=["C2 IP matches known malware signatures"],
    )


@pytest.fixture
def low_risk_reasoning_report() -> SecurityReasoningReport:
    """A low-risk reasoning report."""
    return SecurityReasoningReport(
        reasoning_id="reason-003",
        investigation_id="invest-003",
        threat_analysis=ThreatAnalysis(
            attack_category="reconnaissance",
            attacker_goal="Port scanning and enumeration",
            attack_complexity=AttackComplexity.LOW,
            affected_assets=["web server"],
            severity="low",
            confidence=0.4,
            explanation="Single port scan detected from unknown IP",
        ),
        recommendations=[
            Recommendation(
                action="Document findings in the investigation case",
                priority=RecommendationPriority.LONG_TERM,
                category=RecommendationCategory.REPORT,
                reasoning="Low severity, document for future reference",
            ),
        ],
        confidence=0.4,
        llm_used=False,
        llm_provider="fallback",
        reasoning="Low-risk reconnaissance detected",
        evidence_summary=["Single port scan attempt"],
    )


# ═════════════════════════════════════════════════════════════════
#  TESTS — Response Planner
# ═════════════════════════════════════════════════════════════════


class TestResponsePlanner:
    """Tests for converting AI recommendations to actions."""

    def test_phishing_plan_creates_block_action(self, planner, phishing_reasoning_report):
        """Phishing should generate a block action."""
        actions = planner.plan(phishing_reasoning_report)
        assert len(actions) > 0
        assert actions[0].action_type == ResponseActionType.BLOCK_DOMAIN
        assert actions[0].risk_level == RiskLevel.CRITICAL
        assert actions[0].requires_approval is True
        assert actions[0].rollback_action == ResponseActionType.UNBLOCK_DOMAIN

    def test_phishing_plan_creates_notify_action(self, planner, phishing_reasoning_report):
        """Phishing should also generate notify actions."""
        actions = planner.plan(phishing_reasoning_report)
        action_types = [a.action_type for a in actions]
        assert ResponseActionType.NOTIFY_ANALYST in action_types

    def test_malware_plan_creates_block_ip_action(self, planner, malware_reasoning_report):
        """Malware should generate a block IP action."""
        actions = planner.plan(malware_reasoning_report)
        assert len(actions) > 0
        action_types = [a.action_type for a in actions]
        assert ResponseActionType.BLOCK_IP in action_types

    def test_low_risk_plan_creates_escalate_action(self, planner, low_risk_reasoning_report):
        """Low risk should generate document/escalate actions."""
        actions = planner.plan(low_risk_reasoning_report)
        assert len(actions) >= 1

    def test_plan_actions_have_target(self, planner, phishing_reasoning_report):
        """All planned actions should have a target."""
        actions = planner.plan(phishing_reasoning_report)
        for action in actions:
            assert action.target, f"Action {action.action_type} has no target"

    def test_plan_actions_have_confidence(self, planner, phishing_reasoning_report):
        """All planned actions should have confidence scores."""
        actions = planner.plan(phishing_reasoning_report)
        for action in actions:
            assert action.confidence >= 0.0


# ═════════════════════════════════════════════════════════════════
#  TESTS — Action Validator
# ═════════════════════════════════════════════════════════════════


class TestActionValidator:
    """Tests for pre-flight validation of actions."""

    def test_valid_action_passes(self, validator):
        """A valid action should pass all checks."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            confidence=0.85,
            reasoning="Phishing domain",
            requires_approval=True,
        )
        result = validator.validate(action)
        assert result.is_valid is True
        assert result.confidence_ok is True
        assert result.target_valid is True

    def test_low_confidence_fails(self, validator):
        """Low confidence should fail validation."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            confidence=0.3,
            reasoning="Low confidence observation",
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
        )
        result = validator.validate(action)
        assert result.target_valid is False
        assert result.is_valid is False

    def test_duplicate_action_warning(self, validator):
        """Duplicate action should generate a warning."""
        action1 = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            confidence=0.85,
        )
        action2 = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            confidence=0.85,
        )
        result = validator.validate(action2, existing_actions=[action1])
        assert result.not_duplicate is False
        assert len(result.warnings) > 0

    def test_different_target_no_duplicate(self, validator):
        """Different targets should not be flagged as duplicates."""
        action1 = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious1.com",
            confidence=0.85,
        )
        action2 = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious2.com",
            confidence=0.85,
        )
        result = validator.validate(action2, existing_actions=[action1])
        assert result.not_duplicate is True

    def test_notify_action_lower_threshold(self, validator):
        """Notify actions should have lower confidence thresholds."""
        action = ResponseAction(
            action_type=ResponseActionType.NOTIFY_ANALYST,
            target="analyst@example.com",
            confidence=0.5,
            reasoning="Notify analyst",
        )
        result = validator.validate(action)
        assert result.is_valid is True

    def test_missing_evidence_for_critical_fails(self, validator):
        """Critical risk actions without evidence should fail validation."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            confidence=0.85,
            reasoning="Block malicious domain",
            risk_level=RiskLevel.CRITICAL,
            evidence_refs=[],  # Missing evidence
        )
        result = validator.validate(action)
        # Should fail because critical risk needs evidence
        assert result.evidence_ok is False

    def test_missing_evidence_for_high_fails(self, validator):
        """High risk actions without evidence should fail validation."""
        action = ResponseAction(
            action_type=ResponseActionType.ISOLATE_HOST,
            target="compromised-host-001",
            confidence=0.85,
            reasoning="Isolate compromised host",
            risk_level=RiskLevel.HIGH,
            evidence_refs=[],  # Missing evidence
        )
        result = validator.validate(action)
        assert result.evidence_ok is False

    def test_low_risk_missing_evidence_has_warning_only(self, validator):
        """Low risk actions without evidence should get warning only."""
        action = ResponseAction(
            action_type=ResponseActionType.DOCUMENT_FINDINGS,
            target="investigation-001",
            confidence=0.5,
            reasoning="Document findings",
            risk_level=RiskLevel.LOW,
            evidence_refs=[],  # Missing evidence, but low risk
        )
        result = validator.validate(action)
        assert result.evidence_ok is True  # Low risk passes evidence check
        assert len(result.warnings) > 0  # But has a warning

    def test_missing_reasoning_fails(self, validator):
        """Actions without reasoning should fail validation."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            confidence=0.85,
            reasoning="",  # Missing reasoning
            risk_level=RiskLevel.CRITICAL,
            evidence_refs=["evidence-001"],
        )
        result = validator.validate(action)
        assert result.is_valid is False
        assert any("reasoning" in e.lower() for e in result.errors)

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


# ═════════════════════════════════════════════════════════════════
#  TESTS — Approval Manager
# ═════════════════════════════════════════════════════════════════


class TestApprovalManager:
    """Tests for role-based approval workflow."""

    def test_low_risk_auto_approved(self, approval_manager):
        """Low risk actions should be auto-approved."""
        action = ResponseAction(
            action_type=ResponseActionType.DOCUMENT_FINDINGS,
            target="investigation-001",
            risk_level=RiskLevel.LOW,
            requires_approval=False,
        )
        plan = ResponsePlan(actions=[action])
        requirements = approval_manager.determine_approval_requirements(plan)
        assert requirements[action.id] == "AUTO"
        assert action.status == ActionStatus.APPROVED

    def test_critical_requires_manager(self, approval_manager):
        """Critical risk actions should require SOC_MANAGER."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            risk_level=RiskLevel.CRITICAL,
            requires_approval=True,
        )
        plan = ResponsePlan(actions=[action])
        requirements = approval_manager.determine_approval_requirements(plan)
        assert requirements[action.id] == "SOC_MANAGER"
        assert action.status == ActionStatus.PENDING_APPROVAL

    def test_sufficient_role_approves(self, approval_manager):
        """A SOC manager should be able to approve critical actions."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            risk_level=RiskLevel.CRITICAL,
            requires_approval=True,
        )
        record = approval_manager.approve_action(action, "SOC_MANAGER", "Approved")
        assert record.decision == ApprovalDecision.APPROVED
        assert action.status == ActionStatus.APPROVED

    def test_insufficient_role_rejects(self, approval_manager):
        """An analyst should not be able to approve critical actions."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            risk_level=RiskLevel.CRITICAL,
            requires_approval=True,
        )
        record = approval_manager.approve_action(action, "ANALYST", "I approve")
        assert record.decision == ApprovalDecision.REJECTED
        assert action.status == ActionStatus.REJECTED

    def test_medium_requires_analyst(self, approval_manager):
        """Medium risk should require ANALYST approval."""
        action = ResponseAction(
            action_type=ResponseActionType.NOTIFY_ANALYST,
            target="user@example.com",
            risk_level=RiskLevel.MEDIUM,
            requires_approval=True,
        )
        plan = ResponsePlan(actions=[action])
        requirements = approval_manager.determine_approval_requirements(plan)
        assert requirements[action.id] == "ANALYST"

    def test_approve_plan_all_actions(self, approval_manager):
        """Approving a plan should update all pending actions."""
        actions = [
            ResponseAction(
                action_type=ResponseActionType.BLOCK_DOMAIN,
                target="malicious.com",
                risk_level=RiskLevel.HIGH,
                requires_approval=True,
            ),
            ResponseAction(
                action_type=ResponseActionType.NOTIFY_ANALYST,
                target="analyst@example.com",
                risk_level=RiskLevel.MEDIUM,
                requires_approval=True,
            ),
        ]
        plan = ResponsePlan(actions=actions)
        approval_manager.determine_approval_requirements(plan)

        records = approval_manager.approve_plan(plan, "SOC_MANAGER")
        assert len(records) == 2
        assert all(r.decision == ApprovalDecision.APPROVED for r in records)
        assert all(a.status == ActionStatus.APPROVED for a in plan.actions)


# ═════════════════════════════════════════════════════════════════
#  TESTS — Playbook Executor
# ═════════════════════════════════════════════════════════════════


class TestPlaybookExecutor:
    """Tests for action execution."""

    def test_execute_plan_completes(self, executor):
        """Executing a plan with approved actions should complete."""
        actions = [
            ResponseAction(
                action_type=ResponseActionType.DOCUMENT_FINDINGS,
                target="investigation-001",
                status=ActionStatus.APPROVED,
                confidence=0.8,
            ),
        ]
        plan = ResponsePlan(actions=actions)
        report = executor.execute_plan(plan)
        assert report.status == "completed"
        assert report.completed_steps == 1
        assert report.failed_steps == 0

    def test_execute_skips_non_approved(self, executor):
        """Executing should skip actions that are not approved."""
        actions = [
            ResponseAction(
                action_type=ResponseActionType.DOCUMENT_FINDINGS,
                target="investigation-001",
                status=ActionStatus.APPROVED,
                confidence=0.8,
            ),
            ResponseAction(
                action_type=ResponseActionType.BLOCK_DOMAIN,
                target="malicious.com",
                status=ActionStatus.PENDING_APPROVAL,
                confidence=0.8,
            ),
        ]
        plan = ResponsePlan(actions=actions)
        report = executor.execute_plan(plan)
        assert report.completed_steps == 1
        assert report.total_steps == 1  # Only approved actions counted

    def test_execute_report_has_duration(self, executor):
        """Execution report should have timing info."""
        actions = [
            ResponseAction(
                action_type=ResponseActionType.DOCUMENT_FINDINGS,
                target="investigation-001",
                status=ActionStatus.APPROVED,
                confidence=0.8,
            ),
        ]
        plan = ResponsePlan(actions=actions)
        report = executor.execute_plan(plan)
        assert report.started_at is not None
        assert report.completed_at is not None


# ═════════════════════════════════════════════════════════════════
#  TESTS — Rollback Manager
# ═════════════════════════════════════════════════════════════════


class TestRollbackManager:
    """Tests for action rollback capability."""

    def test_block_domain_has_rollback(self, rollback_manager):
        """Blocking a domain should have an unblock rollback."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            status=ActionStatus.COMPLETED,
        )
        assert rollback_manager.can_rollback(action) is True
        rb = rollback_manager.get_rollback_action(ResponseActionType.BLOCK_DOMAIN)
        assert rb == ResponseActionType.UNBLOCK_DOMAIN

    def test_irreversible_action_no_rollback(self, rollback_manager):
        """Some actions should not have rollback."""
        action = ResponseAction(
            action_type=ResponseActionType.KILL_PROCESS,
            target="malware.exe",
            status=ActionStatus.COMPLETED,
        )
        assert rollback_manager.can_rollback(action) is False
        rb = rollback_manager.get_rollback_action(ResponseActionType.KILL_PROCESS)
        assert rb is None

    def test_rollback_creates_reverse_action(self, rollback_manager):
        """Rolling back should create a reverse action."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            confidence=0.85,
            status=ActionStatus.COMPLETED,
        )
        rb = rollback_manager.rollback_action(action)
        assert rb is not None
        assert rb.action_type == ResponseActionType.UNBLOCK_DOMAIN
        assert rb.target == "malicious.com"

    def test_non_completed_no_rollback(self, rollback_manager):
        """Pending actions should not be rollbackable."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            status=ActionStatus.PENDING,
        )
        assert rollback_manager.can_rollback(action) is False

    def test_rollback_sets_original_rolled_back(self, rollback_manager):
        """After rollback, the original action should be marked rolled_back."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            confidence=0.85,
            status=ActionStatus.COMPLETED,
        )
        rollback_manager.rollback_action(action)
        assert action.status == ActionStatus.ROLLED_BACK


# ═════════════════════════════════════════════════════════════════
#  TESTS — Response Memory
# ═════════════════════════════════════════════════════════════════


class TestResponseMemory:
    """Tests for persistent storage of response data."""

    def test_store_and_retrieve_plan(self, memory):
        plan = ResponsePlan(summary="Test plan")
        memory.store_plan(plan)
        retrieved = memory.get_plan(plan.id)
        assert retrieved is not None
        assert retrieved.id == plan.id
        assert retrieved.summary == "Test plan"

    def test_list_plans(self, memory):
        plan1 = ResponsePlan(summary="Plan 1")
        plan2 = ResponsePlan(summary="Plan 2")
        memory.store_plan(plan1)
        memory.store_plan(plan2)
        plans = memory.list_plans()
        assert len(plans) >= 2

    def test_list_plans_by_status(self, memory):
        plan = ResponsePlan(summary="Completed plan")
        plan.status = "completed"
        memory.store_plan(plan)
        plans = memory.list_plans(status="completed")
        assert any(p.id == plan.id for p in plans)

    def test_store_execution(self, memory):
        report = ExecutionReport(response_id="response-001")
        memory.store_execution(report)
        retrieved = memory.get_execution(report.id)
        assert retrieved is not None

    def test_statistics(self, memory):
        plan = ResponsePlan(
            actions=[
                ResponseAction(action_type=ResponseActionType.BLOCK_DOMAIN,
                               target="test.com"),
            ]
        )
        memory.store_plan(plan)
        stats = memory.get_statistics()
        assert stats["total_plans"] >= 1
        assert stats["total_actions"] >= 1


# ═════════════════════════════════════════════════════════════════
#  TESTS — Response Engine (Full Pipeline)
# ═════════════════════════════════════════════════════════════════


class TestAutonomousResponseEngine:
    """Tests for the complete response pipeline."""

    def test_full_pipeline_phishing(self, engine, phishing_reasoning_report):
        """Full pipeline for phishing should produce a response plan."""
        result = engine.respond(phishing_reasoning_report)
        assert result["status"] is not None
        assert result["action_count"] > 0
        assert result["risk_score"] >= 0
        assert result["execution"] is not None
        # Critical actions require approval, so they may be pending
        assert "rollback_available" in result

    def test_full_pipeline_malware(self, engine, malware_reasoning_report):
        """Full pipeline for malware should produce a response plan."""
        result = engine.respond(malware_reasoning_report)
        assert result["status"] is not None
        assert result["action_count"] > 0

    def test_plan_includes_validation(self, engine, phishing_reasoning_report):
        """Response should include validation results."""
        result = engine.respond(phishing_reasoning_report)
        assert len(result["validation"]) > 0

    def test_plan_includes_approval_summary(self, engine, phishing_reasoning_report):
        """Response should include approval summary."""
        result = engine.respond(phishing_reasoning_report)
        assert "approval_summary" in result
        assert result["approval_summary"]["total"] > 0

    def test_pipeline_stores_in_memory(self, engine, phishing_reasoning_report):
        """Pipeline should store plans in memory."""
        result = engine.respond(phishing_reasoning_report)
        stored_plan = engine.memory.get_plan(result["response_id"])
        assert stored_plan is not None

    def test_list_plans(self, engine, phishing_reasoning_report):
        """Should be able to list stored plans."""
        engine.respond(phishing_reasoning_report)
        plans = engine.list_plans()
        assert len(plans) >= 1

    def test_get_status(self, engine, phishing_reasoning_report):
        """Should be able to get plan status."""
        result = engine.respond(phishing_reasoning_report)
        status = engine.get_status(result["response_id"])
        assert status is not None
        assert status["plan_id"] == result["response_id"]

    def test_approve_action_in_plan(self, engine, phishing_reasoning_report):
        """Should be able to approve actions in a stored plan."""
        result = engine.respond(phishing_reasoning_report)
        plan = engine.memory.get_plan(result["response_id"])
        pending = [a for a in plan.actions if a.status == ActionStatus.PENDING_APPROVAL]
        if pending:
            record = engine.approve_action(
                plan_id=plan.id,
                action_id=pending[0].id,
                approver_role="SOC_MANAGER",
                reason="Approved after review",
            )
            assert record is not None
            assert record.decision == ApprovalDecision.APPROVED


# ═════════════════════════════════════════════════════════════════
#  TESTS — Security Requirements
# ═════════════════════════════════════════════════════════════════


class TestSecurityRequirements:
    """Verify security constraints are enforced."""

    def test_no_destructive_actions_without_approval(self):
        """Destructive actions should always require approval."""
        destructive_types = [
            ResponseActionType.BLOCK_DOMAIN,
            ResponseActionType.BLOCK_IP,
            ResponseActionType.BLOCK_HASH,
            ResponseActionType.DISABLE_ACCOUNT,
            ResponseActionType.ISOLATE_HOST,
            ResponseActionType.KILL_PROCESS,
            ResponseActionType.QUARANTINE_EMAIL,
            ResponseActionType.ADD_TO_BLACKLIST,
            ResponseActionType.FORCE_PASSWORD_RESET,
        ]
        for action_type in destructive_types:
            action = ResponseAction(action_type=action_type, target="test")
            # These should all require approval by default
            assert action.requires_approval is True, f"{action_type.value} should require approval"

    def test_every_action_has_reasoning(self):
        """Every action must have a reasoning field."""
        for action_type in ResponseActionType:
            action = ResponseAction(action_type=action_type, target="test")
            assert hasattr(action, 'reasoning')
            # Note: reasoning defaults to empty, but planner should set it

    def test_every_action_has_confidence(self):
        """Every action must have a confidence field."""
        for action_type in ResponseActionType:
            action = ResponseAction(action_type=action_type, target="test")
            assert hasattr(action, 'confidence')
            assert action.confidence >= 0.0

    def test_every_action_has_status(self):
        """Every action must have a status field."""
        for action_type in ResponseActionType:
            action = ResponseAction(action_type=action_type, target="test")
            assert action.status is not None

    def test_rollback_availability_for_destructive(self):
        """Most destructive actions should have defined rollbacks."""
        destructive_with_rollback = [
            (ResponseActionType.BLOCK_DOMAIN, ResponseActionType.UNBLOCK_DOMAIN),
            (ResponseActionType.BLOCK_IP, ResponseActionType.UNBLOCK_IP),
            (ResponseActionType.DISABLE_ACCOUNT, ResponseActionType.ENABLE_ACCOUNT),
            (ResponseActionType.ISOLATE_HOST, ResponseActionType.RELEASE_HOST),
            (ResponseActionType.QUARANTINE_EMAIL, ResponseActionType.RELEASE_EMAIL),
            (ResponseActionType.ADD_TO_BLACKLIST, ResponseActionType.REMOVE_FROM_BLACKLIST),
        ]
        for forward, reverse in destructive_with_rollback:
            assert ROLLBACK_MAP.get(forward) == reverse, (
                f"{forward.value} should rollback to {reverse.value}"
            )

    def test_irreversible_actions(self):
        """Some actions should have no rollback (null)."""
        irreversible = [
            ResponseActionType.BLOCK_HASH,
            ResponseActionType.FORCE_PASSWORD_RESET,
            ResponseActionType.KILL_PROCESS,
            ResponseActionType.CREATE_CASE,
        ]
        for action_type in irreversible:
            assert ROLLBACK_MAP.get(action_type) is None, (
                f"{action_type.value} should be irreversible"
            )
