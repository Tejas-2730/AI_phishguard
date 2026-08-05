"""
PhishGuard AI – Tests for Rollback Manager
=============================================
Phase 12.4: Tests for action rollback capability.

Tests:
  - BLOCK_DOMAIN → UNBLOCK_DOMAIN rollback
  - DISABLE_ACCOUNT → ENABLE_ACCOUNT rollback
  - ISOLATE_HOST → RELEASE_HOST rollback
  - Irreversible action (KILL_PROCESS) → no rollback
  - Rollback creates reverse action
  - Non-completed actions cannot be rolled back
  - Rollback marks original as ROLLED_BACK
  - Plan-level rollback reverses all completed actions
  - Rollback history tracking
"""

from __future__ import annotations

import pytest

from src.services.enterprise_soc.agent.response.response_models import (
    ResponseAction,
    ResponseActionType,
    ResponsePlan,
    ActionStatus,
    ROLLBACK_MAP,
)
from src.services.enterprise_soc.agent.response.rollback_manager import (
    RollbackManager,
)


@pytest.fixture
def rollback_manager() -> RollbackManager:
    return RollbackManager()


class TestRollbackManager:
    """Tests for action rollback capability."""

    # ── Rollback Mapping Verification ─────────────────────────────

    def test_block_domain_rollback(self):
        """BLOCK_DOMAIN should rollback to UNBLOCK_DOMAIN."""
        assert ROLLBACK_MAP[ResponseActionType.BLOCK_DOMAIN] == ResponseActionType.UNBLOCK_DOMAIN

    def test_disable_account_rollback(self):
        """DISABLE_ACCOUNT should rollback to ENABLE_ACCOUNT."""
        assert ROLLBACK_MAP[ResponseActionType.DISABLE_ACCOUNT] == ResponseActionType.ENABLE_ACCOUNT

    def test_isolate_host_rollback(self):
        """ISOLATE_HOST should rollback to RELEASE_HOST."""
        assert ROLLBACK_MAP[ResponseActionType.ISOLATE_HOST] == ResponseActionType.RELEASE_HOST

    def test_block_ip_rollback(self):
        """BLOCK_IP should rollback to UNBLOCK_IP."""
        assert ROLLBACK_MAP[ResponseActionType.BLOCK_IP] == ResponseActionType.UNBLOCK_IP

    def test_quarantine_email_rollback(self):
        """QUARANTINE_EMAIL should rollback to RELEASE_EMAIL."""
        assert ROLLBACK_MAP[ResponseActionType.QUARANTINE_EMAIL] == ResponseActionType.RELEASE_EMAIL

    def test_add_to_blacklist_rollback(self):
        """ADD_TO_BLACKLIST should rollback to REMOVE_FROM_BLACKLIST."""
        assert ROLLBACK_MAP[ResponseActionType.ADD_TO_BLACKLIST] == ResponseActionType.REMOVE_FROM_BLACKLIST

    # ── Irreversible Actions ──────────────────────────────────────

    def test_kill_process_irreversible(self):
        """KILL_PROCESS should have no rollback."""
        assert ROLLBACK_MAP[ResponseActionType.KILL_PROCESS] is None

    def test_block_hash_irreversible(self):
        """BLOCK_HASH should have no rollback."""
        assert ROLLBACK_MAP[ResponseActionType.BLOCK_HASH] is None

    def test_force_password_reset_irreversible(self):
        """FORCE_PASSWORD_RESET should have no rollback."""
        assert ROLLBACK_MAP[ResponseActionType.FORCE_PASSWORD_RESET] is None

    def test_create_case_irreversible(self):
        """CREATE_CASE should have no rollback."""
        assert ROLLBACK_MAP[ResponseActionType.CREATE_CASE] is None

    # ── Rollback Checks ───────────────────────────────────────────

    def test_block_domain_can_rollback(self, rollback_manager):
        """Completed block domain should be rollbackable."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            status=ActionStatus.COMPLETED,
        )
        assert rollback_manager.can_rollback(action) is True

    def test_kill_process_cannot_rollback(self, rollback_manager):
        """Completed kill process should NOT be rollbackable."""
        action = ResponseAction(
            action_type=ResponseActionType.KILL_PROCESS,
            target="malware.exe",
            status=ActionStatus.COMPLETED,
        )
        assert rollback_manager.can_rollback(action) is False

    def test_non_completed_no_rollback(self, rollback_manager):
        """Pending actions should NOT be rollbackable."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            status=ActionStatus.PENDING,
        )
        assert rollback_manager.can_rollback(action) is False

    def test_failed_action_no_rollback(self, rollback_manager):
        """Failed actions should NOT be rollbackable."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            status=ActionStatus.FAILED,
        )
        assert rollback_manager.can_rollback(action) is False

    def test_get_rollback_action_exists(self, rollback_manager):
        """Should return correct rollback type."""
        rb = rollback_manager.get_rollback_action(ResponseActionType.BLOCK_DOMAIN)
        assert rb == ResponseActionType.UNBLOCK_DOMAIN

    def test_get_rollback_action_none(self, rollback_manager):
        """Should return None for irreversible actions."""
        rb = rollback_manager.get_rollback_action(ResponseActionType.KILL_PROCESS)
        assert rb is None

    # ── Rollback Execution ────────────────────────────────────────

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

    def test_rollback_sets_original_rolled_back(self, rollback_manager):
        """After rollback, original should be marked ROLLED_BACK."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            confidence=0.85,
            status=ActionStatus.COMPLETED,
        )
        rollback_manager.rollback_action(action)
        assert action.status == ActionStatus.ROLLED_BACK

    def test_rollback_irreversible_returns_none(self, rollback_manager):
        """Rolling back an irreversible action should return None."""
        action = ResponseAction(
            action_type=ResponseActionType.KILL_PROCESS,
            target="malware.exe",
            status=ActionStatus.COMPLETED,
        )
        rb = rollback_manager.rollback_action(action)
        assert rb is None

    def test_rollback_non_completed_returns_none(self, rollback_manager):
        """Rolling back a non-completed action should return None."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            status=ActionStatus.PENDING,
        )
        rb = rollback_manager.rollback_action(action)
        assert rb is None

    # ── Plan-level Rollback ───────────────────────────────────────

    def test_rollback_plan_reverses_all(self, rollback_manager):
        """Plan-level rollback should reverse all completed actions."""
        actions = [
            ResponseAction(
                action_type=ResponseActionType.BLOCK_DOMAIN,
                target="malicious.com",
                confidence=0.85,
                status=ActionStatus.COMPLETED,
            ),
            ResponseAction(
                action_type=ResponseActionType.DISABLE_ACCOUNT,
                target="user@example.com",
                confidence=0.85,
                status=ActionStatus.COMPLETED,
            ),
        ]
        plan = ResponsePlan(actions=actions)
        rollbacks = rollback_manager.rollback_plan(plan)

        # Should have created 2 rollback actions
        assert len(rollbacks) == 2
        assert rollbacks[0].action_type == ResponseActionType.ENABLE_ACCOUNT  # reversed order
        assert rollbacks[1].action_type == ResponseActionType.UNBLOCK_DOMAIN
        assert plan.status == "rolled_back"

    def test_rollback_plan_only_completed(self, rollback_manager):
        """Plan-level rollback should only reverse completed actions."""
        actions = [
            ResponseAction(
                action_type=ResponseActionType.BLOCK_DOMAIN,
                target="malicious.com",
                confidence=0.85,
                status=ActionStatus.COMPLETED,
            ),
            ResponseAction(
                action_type=ResponseActionType.DISABLE_ACCOUNT,
                target="user@example.com",
                confidence=0.85,
                status=ActionStatus.PENDING,
            ),
        ]
        plan = ResponsePlan(actions=actions)
        rollbacks = rollback_manager.rollback_plan(plan)

        # Should only rollback the completed action
        assert len(rollbacks) == 1
        assert rollbacks[0].action_type == ResponseActionType.UNBLOCK_DOMAIN

    # ── Rollback History ──────────────────────────────────────────

    def test_rollback_history_recorded(self, rollback_manager):
        """Rollback operations should be recorded in history."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            confidence=0.85,
            status=ActionStatus.COMPLETED,
        )
        rollback_manager.rollback_action(action)
        history = rollback_manager.get_rollback_history(action.id)
        assert len(history[action.id]) >= 1
        assert history[action.id][0]["original_type"] == "block_domain"
        assert history[action.id][0]["rollback_type"] == "unblock_domain"

    def test_rollback_summary(self, rollback_manager):
        """Rollback summary should reflect operations."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="malicious.com",
            confidence=0.85,
            status=ActionStatus.COMPLETED,
        )
        rollback_manager.rollback_action(action)
        summary = rollback_manager.get_summary()
        assert summary["total_rolled_back_actions"] >= 1
        assert summary["total_rollback_operations"] >= 1
