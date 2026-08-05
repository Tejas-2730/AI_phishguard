"""
Tests for Enterprise SOC – Case Management (Phase 10/11).
"""

from __future__ import annotations

import pytest

from src.services.enterprise_soc.case_management import (
    CaseManagementEngine, InvestigationCase, CaseStatus, CasePriority,
)


class TestCaseManagement:
    """Tests for the Case Management Engine."""

    @pytest.fixture
    def engine(self) -> CaseManagementEngine:
        return CaseManagementEngine()

    def test_create_case(self, engine: CaseManagementEngine) -> None:
        case = engine.create_case(
            title="Test Case",
            description="A test investigation",
            priority=CasePriority.HIGH,
            owner="analyst1",
        )
        assert case is not None
        assert case.title == "Test Case"
        assert case.priority == CasePriority.HIGH
        assert case.owner == "analyst1"
        assert case.status == CaseStatus.OPEN

    def test_get_case(self, engine: CaseManagementEngine) -> None:
        case = engine.create_case(title="Find Me")
        found = engine.get_case(case.id)
        assert found is not None
        assert found.id == case.id

    def test_get_nonexistent_case(self, engine: CaseManagementEngine) -> None:
        found = engine.get_case("nonexistent-id")
        assert found is None

    def test_update_case(self, engine: CaseManagementEngine) -> None:
        case = engine.create_case(title="Original Title")
        updated = engine.update_case(case.id, title="Updated Title")
        assert updated is not None
        assert updated.title == "Updated Title"

    def test_update_case_priority(self, engine: CaseManagementEngine) -> None:
        case = engine.create_case(title="Priority Change", priority=CasePriority.LOW)
        updated = engine.update_case(case.id, priority=CasePriority.CRITICAL)
        assert updated is not None
        assert updated.priority == CasePriority.CRITICAL

    def test_delete_case(self, engine: CaseManagementEngine) -> None:
        case = engine.create_case(title="Delete Me")
        assert engine.get_case(case.id) is not None
        deleted = engine.delete_case(case.id)
        assert deleted
        assert engine.get_case(case.id) is None

    def test_change_status(self, engine: CaseManagementEngine) -> None:
        case = engine.create_case(title="Status Change")
        updated = engine.change_status(case.id, CaseStatus.IN_PROGRESS, actor="analyst1")
        assert updated is not None
        assert updated.status == CaseStatus.IN_PROGRESS

    def test_change_status_to_closed(self, engine: CaseManagementEngine) -> None:
        case = engine.create_case(title="Close Me")
        updated = engine.change_status(case.id, CaseStatus.CLOSED, reason="Investigation complete")
        assert updated is not None
        assert updated.status == CaseStatus.CLOSED
        assert updated.closed_at is not None

    def test_assign_case(self, engine: CaseManagementEngine) -> None:
        case = engine.create_case(title="Assign Me", owner="initial")
        assigned = engine.assign_case(case.id, "new_owner", ["analyst2"])
        assert assigned is not None
        assert assigned.owner == "new_owner"
        assert "analyst2" in assigned.analysts

    def test_escalate_case(self, engine: CaseManagementEngine) -> None:
        case = engine.create_case(title="Escalate Me")
        escalated = engine.escalate_case(case.id, reason="Requires senior attention")
        assert escalated is not None
        assert escalated.status == CaseStatus.ESCALATED

    def test_add_note(self, engine: CaseManagementEngine) -> None:
        case = engine.create_case(title="Note Test")
        note = engine.add_note(case.id, "Important finding", author="analyst1")
        assert note is not None
        assert note.content == "Important finding"
        assert note.author == "analyst1"
        assert len(case.notes) == 1

    def test_add_task(self, engine: CaseManagementEngine) -> None:
        case = engine.create_case(title="Task Test")
        task = engine.add_task(
            case.id, "Check IOC", "Verify the domain",
            assigned_to="analyst1", priority=CasePriority.HIGH,
        )
        assert task is not None
        assert task.title == "Check IOC"
        assert task.status == "pending"

    def test_complete_task(self, engine: CaseManagementEngine) -> None:
        case = engine.create_case(title="Complete Task")
        task = engine.add_task(case.id, "Do something")
        completed = engine.complete_task(case.id, task.id)
        assert completed
        assert task.status == "completed"
        assert task.completed_at is not None

    def test_add_evidence(self, engine: CaseManagementEngine) -> None:
        case = engine.create_case(title="Evidence Test")
        ev = engine.add_evidence(case.id, "ioc", "evil.com",
                                 description="Suspicious domain", source="scan")
        assert ev is not None
        assert ev.value == "evil.com"
        assert len(case.evidence) == 1

    def test_link_ioc(self, engine: CaseManagementEngine) -> None:
        case = engine.create_case(title="Link IOC")
        linked = engine.link_ioc(case.id, "ioc-123")
        assert linked
        assert "ioc-123" in case.iocs

    def test_link_threat_actor(self, engine: CaseManagementEngine) -> None:
        case = engine.create_case(title="Link Actor")
        linked = engine.link_threat_actor(case.id, "APT-42")
        assert linked
        assert "APT-42" in case.threat_actors

    def test_link_campaign(self, engine: CaseManagementEngine) -> None:
        case = engine.create_case(title="Link Campaign")
        linked = engine.link_campaign(case.id, "campaign-xyz")
        assert linked
        assert "campaign-xyz" in case.campaigns

    def test_link_domain(self, engine: CaseManagementEngine) -> None:
        case = engine.create_case(title="Link Domain")
        linked = engine.link_domain(case.id, "evil.com")
        assert linked
        assert "evil.com" in case.domains

    def test_list_cases_by_status(self, engine: CaseManagementEngine) -> None:
        engine.create_case(title="Open Case 1")
        engine.create_case(title="Open Case 2")
        c3 = engine.create_case(title="Closed Case")
        engine.change_status(c3.id, CaseStatus.CLOSED)

        open_cases = engine.list_cases(status=CaseStatus.OPEN)
        assert len(open_cases) == 2

        closed_cases = engine.list_cases(status=CaseStatus.CLOSED)
        assert len(closed_cases) == 1

    def test_list_cases_by_priority(self, engine: CaseManagementEngine) -> None:
        engine.create_case(title="Low Prio", priority=CasePriority.LOW)
        engine.create_case(title="Critical Prio", priority=CasePriority.CRITICAL)

        critical = engine.list_cases(priority=CasePriority.CRITICAL)
        assert len(critical) == 1

    def test_get_case_stats(self, engine: CaseManagementEngine) -> None:
        engine.create_case(title="Case 1", priority=CasePriority.HIGH)
        engine.create_case(title="Case 2", priority=CasePriority.LOW)

        stats = engine.get_case_stats()
        assert stats["total"] == 2
        assert stats["by_priority"].get("high", 0) == 1
        assert stats["by_priority"].get("low", 0) == 1

    def test_case_history(self, engine: CaseManagementEngine) -> None:
        case = engine.create_case(title="History Test")
        assert len(case.history) == 1
        engine.change_status(case.id, CaseStatus.IN_PROGRESS, actor="analyst")
        assert len(case.history) == 2
        engine.assign_case(case.id, "new_owner")
        assert len(case.history) >= 3
