"""
PhishGuard AI – Tests for Incident Response Workflow Integration
==================================================================
Phase 12.4: Tests that the IncidentResponseEngine is properly integrated
into the SOAR execution workflow.

Tests:
  - Workflow created for phishing response
  - Workflow created for malware response
  - Workflow actions tracked
  - Workflow status management
  - Workflow has evidence attached
"""

from __future__ import annotations

import pytest
from typing import Any, Dict, List

from src.services.enterprise_soc.incident_response import (
    IncidentResponseEngine,
    ResponseWorkflow,
    ResponseAction as IRResponseAction,
    ActionType,
)


@pytest.fixture
def incident_engine() -> IncidentResponseEngine:
    return IncidentResponseEngine()


class TestIncidentWorkflow:
    """Tests for IncidentResponseEngine integration."""

    def test_create_workflow(self, incident_engine):
        """Creating a workflow should return a properly structured workflow."""
        workflow = incident_engine.create_workflow(
            name="PHISHING_RESPONSE: evil-phishing.com",
            target_domain="evil-phishing.com",
            actor="soar_agent",
            initial_actions=[
                {
                    "action_type": "block",
                    "reason": "Phishing domain detected",
                    "evidence": [{"ref": "dns-lookup"}, {"ref": "ssl-cert"}],
                },
            ],
        )
        assert workflow is not None
        assert workflow.name == "PHISHING_RESPONSE: evil-phishing.com"
        assert workflow.target_domain == "evil-phishing.com"
        assert workflow.status == "open"
        assert len(workflow.actions) == 1
        assert workflow.actions[0].action_type == ActionType.BLOCK

    def test_create_malware_workflow(self, incident_engine):
        """Creating a malware workflow should work correctly."""
        workflow = incident_engine.create_workflow(
            name="MALWARE_RESPONSE: infected-host-001",
            target_domain="infected-host-001",
        )
        assert workflow.status == "open"
        assert len(workflow.actions) == 0  # No initial actions

    def test_add_action_to_workflow(self, incident_engine):
        """Should be able to add actions to a workflow."""
        workflow = incident_engine.create_workflow(
            name="Test Workflow",
            target_domain="test.com",
        )
        action = incident_engine.add_action(
            workflow_id=workflow.id,
            action_type=ActionType.INVESTIGATE,
            actor="soar_agent",
            reason="Investigate domain",
        )
        assert action is not None
        assert action.action_type == ActionType.INVESTIGATE
        assert workflow.actions[0].id == action.id

    def test_approve_action_in_workflow(self, incident_engine):
        """Approving an action should update its status."""
        workflow = incident_engine.create_workflow(
            name="Test",
            target_domain="test.com",
            initial_actions=[{"action_type": "block", "reason": "test"}],
        )
        action_id = workflow.actions[0].id
        result = incident_engine.approve_action(action_id, "SOC_MANAGER")
        assert result is True
        assert workflow.actions[0].status == "approved"
        assert workflow.actions[0].approved_by == "SOC_MANAGER"

    def test_execute_action_in_workflow(self, incident_engine):
        """Executing an action should update status and timing."""
        workflow = incident_engine.create_workflow(
            name="Test",
            target_domain="test.com",
            initial_actions=[{"action_type": "block", "reason": "test"}],
        )
        action_id = workflow.actions[0].id
        result = incident_engine.execute_action(action_id, notes="Blocked successfully")
        assert result is True
        assert workflow.actions[0].status == "executed"
        assert workflow.actions[0].executed_at is not None
        assert workflow.actions[0].notes == "Blocked successfully"

    def test_workflow_completion(self, incident_engine):
        """Workflow should complete when all actions are executed."""
        workflow = incident_engine.create_workflow(
            name="Test",
            target_domain="test.com",
            initial_actions=[
                {"action_type": "block", "reason": "block reason"},
                {"action_type": "notify", "reason": "notify reason"},
            ],
        )
        # Execute both actions
        incident_engine.execute_action(workflow.actions[0].id)
        incident_engine.execute_action(workflow.actions[1].id)

        # Refresh and check
        refreshed = incident_engine.get_workflow(workflow.id)
        assert refreshed.status == "completed"

    def test_get_workflow_by_domain(self, incident_engine):
        """Should retrieve workflows by domain."""
        incident_engine.create_workflow(name="Test1", target_domain="evil.com")
        incident_engine.create_workflow(name="Test2", target_domain="evil.com")
        incident_engine.create_workflow(name="Test3", target_domain="other.com")

        workflows = incident_engine.get_domain_workflows("evil.com")
        assert len(workflows) == 2

    def test_get_workflow_stats(self, incident_engine):
        """Workflow stats should reflect current state."""
        incident_engine.create_workflow(name="W1", target_domain="a.com")
        incident_engine.create_workflow(name="W2", target_domain="b.com")
        stats = incident_engine.get_workflow_stats()
        assert stats["total_workflows"] >= 2
        assert stats["by_status"]["open"] >= 2
