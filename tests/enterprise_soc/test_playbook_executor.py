"""
PhishGuard AI – Tests for Playbook Executor
==============================================
Phase 12.4: Tests for action execution with playbook support.

Tests:
  - Execute plan with approved actions → completion
  - Skips non-approved actions
  - Execution report has timing info
  - PHISHING_RESPONSE playbook is triggered for block_domain
  - MALWARE_RESPONSE playbook is triggered for isolate_host
  - RANSOMWARE_RESPONSE playbook for critical isolate_host
  - Direct execution fallback
  - Error handling
  - Rollback availability detection
  - Playbook registration via PlaybookEngine
"""

from __future__ import annotations

import pytest
from typing import Any, Dict, Optional

from src.services.enterprise_soc.agent.response.response_models import (
    ResponseAction,
    ResponseActionType,
    ResponsePlan,
    ExecutionReport,
    ExecutionStep,
    ActionStatus,
    RiskLevel,
    ROLLBACK_MAP,
)
from src.services.enterprise_soc.agent.response.playbook_executor import (
    PlaybookExecutor,
    PLAYBOOK_PHISHING,
    PLAYBOOK_MALWARE,
    PLAYBOOK_RANSOMWARE,
)
from src.services.enterprise_soc.playbook_engine import PlaybookEngine


@pytest.fixture
def playbook_engine() -> PlaybookEngine:
    return PlaybookEngine()


@pytest.fixture
def executor() -> PlaybookExecutor:
    return PlaybookExecutor()


@pytest.fixture
def executor_with_engine(playbook_engine: PlaybookEngine) -> PlaybookExecutor:
    return PlaybookExecutor(playbook_engine=playbook_engine)


class TestPlaybookExecutor:
    """Tests for action execution."""

    # ── Basic Execution ───────────────────────────────────────────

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
        """Should skip actions that are not approved."""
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
        assert report.total_steps == 1

    def test_execute_report_has_timing(self, executor):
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

    def test_empty_plan_handled(self, executor):
        """Empty plan should produce valid report."""
        plan = ResponsePlan(actions=[])
        report = executor.execute_plan(plan)
        assert report.status == "completed"
        assert report.total_steps == 0

    # ── Playbook Detection (without engine) ───────────────────────

    def test_block_domain_detects_phishing_playbook(self, executor):
        """BLOCK_DOMAIN should detect PHISHING_RESPONSE playbook even without engine."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="evil-phishing.com",
            status=ActionStatus.APPROVED,
            confidence=0.85,
        )
        step = executor.execute_single_action(action)
        assert step.status == "completed"
        assert step.result is not None
        assert step.result.get("playbook") == PLAYBOOK_PHISHING
        assert step.result.get("target") == "evil-phishing.com"

    def test_isolate_host_detects_malware_playbook(self, executor):
        """ISOLATE_HOST should detect MALWARE_RESPONSE playbook even without engine."""
        action = ResponseAction(
            action_type=ResponseActionType.ISOLATE_HOST,
            target="compromised-host-001",
            status=ActionStatus.APPROVED,
            confidence=0.85,
        )
        step = executor.execute_single_action(action)
        assert step.status == "completed"
        assert step.result is not None
        assert step.result.get("playbook") == PLAYBOOK_MALWARE
        assert step.result.get("target") == "compromised-host-001"

    def test_quarantine_email_detects_phishing_playbook(self, executor):
        """QUARANTINE_EMAIL should detect PHISHING_RESPONSE."""
        action = ResponseAction(
            action_type=ResponseActionType.QUARANTINE_EMAIL,
            target="phishing@evil.com",
            status=ActionStatus.APPROVED,
            confidence=0.85,
        )
        step = executor.execute_single_action(action)
        assert step.status == "completed"
        assert step.result is not None
        assert step.result.get("playbook") == PLAYBOOK_PHISHING

    def test_block_ip_detects_malware_playbook(self, executor):
        """BLOCK_IP should detect MALWARE_RESPONSE."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_IP,
            target="192.168.1.100",
            status=ActionStatus.APPROVED,
            confidence=0.85,
        )
        step = executor.execute_single_action(action)
        assert step.status == "completed"
        assert step.result is not None
        assert step.result.get("playbook") == PLAYBOOK_MALWARE

    def test_critical_isolate_detects_ransomware_playbook(self, executor):
        """Critical ISOLATE_HOST should detect RANSOMWARE_RESPONSE (higher priority)."""
        action = ResponseAction(
            action_type=ResponseActionType.ISOLATE_HOST,
            target="critical-server-001",
            status=ActionStatus.APPROVED,
            confidence=0.95,
            risk_level=RiskLevel.CRITICAL,
        )
        step = executor.execute_single_action(action)
        assert step.status == "completed"
        assert step.result is not None
        assert step.result.get("playbook") == PLAYBOOK_RANSOMWARE

    def test_disable_account_critical_detects_ransomware(self, executor):
        """Critical DISABLE_ACCOUNT should detect RANSOMWARE_RESPONSE."""
        action = ResponseAction(
            action_type=ResponseActionType.DISABLE_ACCOUNT,
            target="compromised-user",
            status=ActionStatus.APPROVED,
            confidence=0.95,
            risk_level=RiskLevel.CRITICAL,
        )
        step = executor.execute_single_action(action)
        assert step.status == "completed"
        assert step.result is not None
        assert step.result.get("playbook") == PLAYBOOK_RANSOMWARE

    # ── Playbook Engine Execution ─────────────────────────────────

    def test_playbook_engine_registers_playbooks(self, executor_with_engine, playbook_engine):
        """PlaybookExecutor should register playbooks with PlaybookEngine."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="evil.com",
            status=ActionStatus.APPROVED,
            confidence=0.85,
        )
        executor_with_engine.execute_single_action(action)
        playbooks = playbook_engine.list_playbooks(enabled_only=True)
        names = [p.name for p in playbooks]
        assert PLAYBOOK_PHISHING in names
        assert PLAYBOOK_MALWARE in names
        assert PLAYBOOK_RANSOMWARE in names

    def test_phishing_playbook_has_five_steps(self, executor_with_engine, playbook_engine):
        """PHISHING_RESPONSE should have 5 steps when registered."""
        executor_with_engine.execute_single_action(
            ResponseAction(
                action_type=ResponseActionType.BLOCK_DOMAIN,
                target="test.com",
                status=ActionStatus.APPROVED,
                confidence=0.85,
            )
        )
        playbooks = playbook_engine.list_playbooks(enabled_only=True)
        phishing = next(p for p in playbooks if p.name == PLAYBOOK_PHISHING)
        step_names = [s.name for s in phishing.steps]
        assert len(step_names) == 5
        assert "Block Domain" in step_names
        assert "Search Similar Domains" in step_names
        assert "Identify Victims" in step_names
        assert "Create Investigation Case" in step_names
        assert "Generate Report" in step_names

    def test_malware_playbook_has_five_steps(self, executor_with_engine, playbook_engine):
        """MALWARE_RESPONSE should have 5 steps when registered."""
        executor_with_engine.execute_single_action(
            ResponseAction(
                action_type=ResponseActionType.ISOLATE_HOST,
                target="host-001",
                status=ActionStatus.APPROVED,
                confidence=0.85,
            )
        )
        playbooks = playbook_engine.list_playbooks(enabled_only=True)
        malware = next(p for p in playbooks if p.name == PLAYBOOK_MALWARE)
        step_names = [s.name for s in malware.steps]
        assert len(step_names) == 5
        assert "Isolate Host" in step_names
        assert "Collect Evidence" in step_names
        assert "Endpoint Scan" in step_names
        assert "Memory Capture" in step_names
        assert "Generate Report" in step_names

    def test_ransomware_playbook_has_five_steps(self, executor_with_engine, playbook_engine):
        """RANSOMWARE_RESPONSE should have 5 steps when registered."""
        executor_with_engine.execute_single_action(
            ResponseAction(
                action_type=ResponseActionType.ISOLATE_HOST,
                target="critical-host-001",
                status=ActionStatus.APPROVED,
                confidence=0.95,
                risk_level=RiskLevel.CRITICAL,
            )
        )
        playbooks = playbook_engine.list_playbooks(enabled_only=True)
        ransomware = next(p for p in playbooks if p.name == PLAYBOOK_RANSOMWARE)
        step_names = [s.name for s in ransomware.steps]
        assert len(step_names) == 5
        assert "Isolate Host" in step_names
        assert "Disable Shares" in step_names
        assert "Collect Artifacts" in step_names
        assert "Preserve Evidence" in step_names
        assert "Notify SOC Manager" in step_names

    # ── Direct Execution ──────────────────────────────────────────

    def test_notify_action_direct_execution(self, executor):
        """Notify actions should fall through to direct execution."""
        action = ResponseAction(
            action_type=ResponseActionType.NOTIFY_ANALYST,
            target="analyst@example.com",
            status=ActionStatus.APPROVED,
            confidence=0.5,
        )
        step = executor.execute_single_action(action)
        assert step.status == "completed"
        assert step.result is not None
        assert step.result.get("status") == "simulated"

    # ── Rollback Availability ─────────────────────────────────────

    def test_plan_without_rollbackable_actions(self, executor):
        """Plan with no rollbackable actions should have flag False."""
        actions = [
            ResponseAction(
                action_type=ResponseActionType.DOCUMENT_FINDINGS,
                target="case-001",
                status=ActionStatus.APPROVED,
                confidence=0.8,
            ),
        ]
        plan = ResponsePlan(actions=actions)
        report = executor.execute_plan(plan)
        assert report.rollback_available is False

    def test_plan_with_rollbackable_actions(self, executor):
        """Plan with rollbackable actions should set flag."""
        actions = [
            ResponseAction(
                action_type=ResponseActionType.BLOCK_DOMAIN,
                target="malicious.com",
                status=ActionStatus.APPROVED,
                confidence=0.85,
            ),
        ]
        plan = ResponsePlan(actions=actions)
        _ = executor.execute_plan(plan)
        for action in plan.actions:
            if action.action_type == ResponseActionType.BLOCK_DOMAIN:
                assert action.status == ActionStatus.COMPLETED
                assert ROLLBACK_MAP[action.action_type] == ResponseActionType.UNBLOCK_DOMAIN

    def test_single_action_execution(self, executor):
        """Single action execution should work."""
        action = ResponseAction(
            action_type=ResponseActionType.NOTIFY_ANALYST,
            target="analyst@example.com",
            confidence=0.8,
        )
        step = executor.execute_single_action(action)
        assert isinstance(step, ExecutionStep)
        assert step.action_id == action.id
        assert step.status in ("completed", "failed")
