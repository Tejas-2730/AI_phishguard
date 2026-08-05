"""
PhishGuard AI – Tests for Playbook Execution with Incident Workflow
=====================================================================
Phase 12.4: Tests for end-to-end playbook execution including
IncidentResponseEngine workflow creation.

Tests:
  - PHISHING_RESPONSE playbook execution
  - MALWARE_RESPONSE playbook execution
  - RANSOMWARE_RESPONSE playbook execution
  - Incident workflow creation during execution
  - Playbook step tracking
  - Error handling during execution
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
)
from src.services.enterprise_soc.agent.response.playbook_executor import (
    PlaybookExecutor,
    PLAYBOOK_PHISHING,
    PLAYBOOK_MALWARE,
    PLAYBOOK_RANSOMWARE,
)
from src.services.enterprise_soc.playbook_engine import PlaybookEngine, PlaybookTrigger
from src.services.enterprise_soc.incident_response import IncidentResponseEngine


@pytest.fixture
def playbook_engine() -> PlaybookEngine:
    return PlaybookEngine()


@pytest.fixture
def incident_engine() -> IncidentResponseEngine:
    return IncidentResponseEngine()


@pytest.fixture
def executor(playbook_engine: PlaybookEngine, incident_engine: IncidentResponseEngine) -> PlaybookExecutor:
    return PlaybookExecutor(
        playbook_engine=playbook_engine,
        incident_response_engine=incident_engine,
    )


class TestPlaybookExecution:
    """Tests for end-to-end playbook execution."""

    def test_phishing_playbook_execution(self, executor, incident_engine):
        """PHISHING_RESPONSE should execute and create incident workflow."""
        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="evil-phishing.com",
            status=ActionStatus.APPROVED,
            confidence=0.85,
            reasoning="Phishing domain targeting users",
            evidence_refs=["dns-evidence", "whois-evidence"],
            risk_level=RiskLevel.CRITICAL,
        )
        step = executor.execute_single_action(action)
        assert step.status == "completed"
        assert step.result is not None
        assert step.result.get("playbook") == PLAYBOOK_PHISHING
        assert step.result.get("status") in ("completed", "simulated")

        # Verify incident workflow was created
        workflows = incident_engine.list_workflows()
        assert len(workflows) >= 1
        matching = [w for w in workflows if "evil-phishing.com" in w.target_domain]
        assert len(matching) >= 1
        assert matching[0].name.startswith(PLAYBOOK_PHISHING)

    def test_malware_playbook_execution(self, executor, incident_engine):
        """MALWARE_RESPONSE should execute and create incident workflow."""
        action = ResponseAction(
            action_type=ResponseActionType.ISOLATE_HOST,
            target="infected-host-001",
            status=ActionStatus.APPROVED,
            confidence=0.85,
            reasoning="C2 communication detected from host",
            evidence_refs=["network-evidence", "process-evidence"],
            risk_level=RiskLevel.HIGH,
        )
        step = executor.execute_single_action(action)
        assert step.status == "completed"
        assert step.result.get("playbook") == PLAYBOOK_MALWARE

        workflows = incident_engine.list_workflows()
        matching = [w for w in workflows if "infected-host-001" in w.target_domain]
        assert len(matching) >= 1

    def test_ransomware_playbook_execution(self, executor, incident_engine):
        """RANSOMWARE_RESPONSE should execute for critical isolates."""
        action = ResponseAction(
            action_type=ResponseActionType.ISOLATE_HOST,
            target="critical-server-001",
            status=ActionStatus.APPROVED,
            confidence=0.95,
            reasoning="Ransomware indicator detected: file encryption in progress",
            evidence_refs=["ransomware-evidence", "encryption-evidence"],
            risk_level=RiskLevel.CRITICAL,
        )
        step = executor.execute_single_action(action)
        assert step.status == "completed"
        assert step.result.get("playbook") == PLAYBOOK_RANSOMWARE

        workflows = incident_engine.list_workflows()
        matching = [w for w in workflows if "critical-server-001" in w.target_domain]
        assert len(matching) >= 1

    def test_playbook_registers_with_engine(self, playbook_engine):
        """PlaybookExecutor should register playbooks on execution."""
        executor = PlaybookExecutor(playbook_engine=playbook_engine)
        executor._ensure_playbooks_registered()

        playbooks = playbook_engine.list_playbooks(enabled_only=True)
        names = [p.name for p in playbooks]
        assert PLAYBOOK_PHISHING in names
        assert PLAYBOOK_MALWARE in names
        assert PLAYBOOK_RANSOMWARE in names

    def test_phishing_playbook_has_correct_steps(self, playbook_engine):
        """PHISHING_RESPONSE should have correct step structure."""
        executor = PlaybookExecutor(playbook_engine=playbook_engine)
        executor._ensure_playbooks_registered()

        phishing = next(p for p in playbook_engine.list_playbooks() if p.name == PLAYBOOK_PHISHING)
        step_names = [s.name for s in phishing.steps]
        assert step_names == [
            "Block Domain",
            "Search Similar Domains",
            "Identify Victims",
            "Create Investigation Case",
            "Generate Report",
        ]

    def test_malware_playbook_has_correct_steps(self, playbook_engine):
        """MALWARE_RESPONSE should have correct step structure."""
        executor = PlaybookExecutor(playbook_engine=playbook_engine)
        executor._ensure_playbooks_registered()

        malware = next(p for p in playbook_engine.list_playbooks() if p.name == PLAYBOOK_MALWARE)
        step_names = [s.name for s in malware.steps]
        assert step_names == [
            "Isolate Host",
            "Collect Evidence",
            "Endpoint Scan",
            "Memory Capture",
            "Generate Report",
        ]

    def test_ransomware_playbook_has_correct_steps(self, playbook_engine):
        """RANSOMWARE_RESPONSE should have correct step structure."""
        executor = PlaybookExecutor(playbook_engine=playbook_engine)
        executor._ensure_playbooks_registered()

        ransomware = next(p for p in playbook_engine.list_playbooks() if p.name == PLAYBOOK_RANSOMWARE)
        step_names = [s.name for s in ransomware.steps]
        assert step_names == [
            "Isolate Host",
            "Disable Shares",
            "Collect Artifacts",
            "Preserve Evidence",
            "Notify SOC Manager",
        ]

    def test_playbook_execution_completes_via_engine(self, playbook_engine, incident_engine):
        """Playbook execution through PlaybookEngine should produce execution report."""
        executor = PlaybookExecutor(
            playbook_engine=playbook_engine,
            incident_response_engine=incident_engine,
        )

        action = ResponseAction(
            action_type=ResponseActionType.BLOCK_DOMAIN,
            target="test-phish.com",
            status=ActionStatus.APPROVED,
            confidence=0.85,
            reasoning="Test phishing",
            evidence_refs=["ev-001"],
            risk_level=RiskLevel.HIGH,
        )
        step = executor.execute_single_action(action)
        assert step.status == "completed"
        assert step.result.get("total_steps", 0) > 0 or step.result.get("status") == "simulated"
