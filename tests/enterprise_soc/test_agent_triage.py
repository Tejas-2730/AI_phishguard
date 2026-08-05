"""
Tests for Autonomous SOC Agent – Triage (Phase 12.1).

Tests:
  - Critical alert: risk_score >= 90 should auto_investigate
  - High risk IOC: severity=critical should auto_investigate
  - High risk score: >= 70 should create_investigation
  - Medium risk score: >= 40 should monitor
  - Low risk event: < 40 should log_only
  - Agent orchestrator subscribes to EventBus
  - Agent stores decisions in memory
  - Agent config thresholds
"""

from __future__ import annotations

from typing import Any, Dict, List

import pytest
from datetime import datetime, timezone

from src.services.enterprise_soc.agent.agent_triager import AgentTriager
from src.services.enterprise_soc.agent.agent_memory import AgentMemory
from src.services.enterprise_soc.agent.agent_orchestrator import AgentOrchestrator
from src.services.enterprise_soc.agent.agent_models import (
    AgentAction,
    AgentDecision,
    AgentPriority,
    AgentStatus,
)
from src.services.enterprise_soc.agent.agent_config import (
    RISK_CRITICAL_THRESHOLD,
    RISK_HIGH_THRESHOLD,
    RISK_MEDIUM_THRESHOLD,
    SUPPORTED_EVENT_TYPES,
)
from src.services.enterprise_soc.event_bus import EventBus, EventType
from src.database.database import engine, Base


@pytest.fixture(autouse=True)
def init_db():
    """Ensure all database tables exist for tests requiring DB persistence."""
    import src.database.models  # noqa: F401
    import src.database.models_soc  # noqa: F401
    Base.metadata.create_all(bind=engine)
    yield


class TestAgentTriager:
    """Tests for AgentTriager rule-based evaluation."""

    @pytest.fixture
    def triager(self) -> AgentTriager:
        return AgentTriager()

    # ── Critical Alert Tests ────────────────────────────────────────

    def test_critical_risk_alert_auto_investigate(self, triager: AgentTriager) -> None:
        """risk_score >= 90 → CRITICAL priority → AUTO_INVESTIGATE action."""
        decision = triager.evaluate(
            event_type="alert.generated",
            event_data={
                "priority": "critical",
                "severity": "critical",
                "confidence": 0.95,
                "title": "Critical IOC match detected",
                "domain": "evil.com",
            },
            event_id="event-001",
        )
        assert decision.priority == AgentPriority.CRITICAL
        assert decision.recommended_action == AgentAction.AUTO_INVESTIGATE
        assert decision.risk_score >= RISK_CRITICAL_THRESHOLD
        assert decision.confidence >= 0.8
        assert len(decision.reasoning) > 0
        assert len(decision.evidence) > 0

    def test_critical_ioc_severity_auto_investigate(self, triager: AgentTriager) -> None:
        """IOC with severity=critical → CRITICAL priority → AUTO_INVESTIGATE."""
        decision = triager.evaluate(
            event_type="ioc.created",
            event_data={
                "severity": "critical",
                "ioc_type": "sha256",
                "value": "abcdef1234567890",
                "confidence": 0.9,
            },
            event_id="event-002",
        )
        assert decision.priority == AgentPriority.CRITICAL
        assert decision.recommended_action == AgentAction.AUTO_INVESTIGATE
        assert decision.risk_score >= RISK_CRITICAL_THRESHOLD
        assert decision.confidence >= 0.8

    # ── High Risk Tests ─────────────────────────────────────────────

    def test_high_risk_alert_create_investigation(self, triager: AgentTriager) -> None:
        """risk_score >= 70 → HIGH priority → CREATE_INVESTIGATION."""
        decision = triager.evaluate(
            event_type="alert.generated",
            event_data={
                "priority": "high",
                "severity": "major",
                "confidence": 0.75,
                "title": "Suspicious infrastructure reuse",
                "domain": "phishy.net",
            },
            event_id="event-003",
        )
        assert decision.priority == AgentPriority.HIGH
        assert decision.recommended_action == AgentAction.CREATE_INVESTIGATION
        assert decision.risk_score >= RISK_HIGH_THRESHOLD
        assert decision.risk_score < RISK_CRITICAL_THRESHOLD

    def test_high_risk_ioc_create_investigation(self, triager: AgentTriager) -> None:
        """IOC with severity=high → HIGH priority → CREATE_INVESTIGATION."""
        decision = triager.evaluate(
            event_type="ioc.created",
            event_data={
                "severity": "high",
                "ioc_type": "url",
                "value": "https://evil.com/exploit",
                "confidence": 0.8,
            },
            event_id="event-004",
        )
        assert decision.priority == AgentPriority.HIGH
        assert decision.recommended_action == AgentAction.CREATE_INVESTIGATION
        assert decision.risk_score >= RISK_HIGH_THRESHOLD

    # ── Medium Risk Tests ───────────────────────────────────────────

    def test_medium_risk_alert_monitor(self, triager: AgentTriager) -> None:
        """risk_score >= 40 → MEDIUM priority → MONITOR."""
        decision = triager.evaluate(
            event_type="alert.generated",
            event_data={
                "priority": "medium",
                "severity": "warning",
                "confidence": 0.5,
                "title": "Routine IOC match",
                "domain": "example.com",
            },
            event_id="event-005",
        )
        assert decision.priority == AgentPriority.MEDIUM
        assert decision.recommended_action == AgentAction.MONITOR
        assert decision.risk_score >= RISK_MEDIUM_THRESHOLD
        assert decision.risk_score < RISK_HIGH_THRESHOLD

    def test_medium_risk_ioc_monitor(self, triager: AgentTriager) -> None:
        """IOC with medium severity → MEDIUM priority → MONITOR."""
        decision = triager.evaluate(
            event_type="ioc.created",
            event_data={
                "severity": "medium",
                "ioc_type": "domain",
                "value": "example.com",
                "confidence": 0.5,
            },
            event_id="event-006",
        )
        assert decision.priority == AgentPriority.MEDIUM
        assert decision.recommended_action == AgentAction.MONITOR
        assert decision.risk_score >= RISK_MEDIUM_THRESHOLD

    # ── Low Risk Tests ──────────────────────────────────────────────

    def test_low_risk_event_log_only(self, triager: AgentTriager) -> None:
        """risk_score < 40 → LOW priority → LOG_ONLY."""
        decision = triager.evaluate(
            event_type="alert.generated",
            event_data={
                "priority": "low",
                "severity": "info",
                "confidence": 0.2,
                "title": "Informational event",
                "domain": "benign.com",
            },
            event_id="event-007",
        )
        assert decision.priority == AgentPriority.LOW
        assert decision.recommended_action == AgentAction.LOG_ONLY
        assert decision.risk_score < RISK_MEDIUM_THRESHOLD

    def test_low_risk_scan_log_only(self, triager: AgentTriager) -> None:
        """Safe scan with low risk score → LOW priority → LOG_ONLY."""
        decision = triager.evaluate(
            event_type="scan.processed",
            event_data={
                "domain": "safe.com",
                "verdict": "safe",
                "risk_score": 10,
                "ioc_matches": 0,
            },
            event_id="event-008",
        )
        assert decision.priority == AgentPriority.LOW
        assert decision.recommended_action == AgentAction.LOG_ONLY
        assert decision.risk_score < RISK_MEDIUM_THRESHOLD

    # ── Scan Event Tests ────────────────────────────────────────────

    def test_malicious_scan_critical(self, triager: AgentTriager) -> None:
        """Malicious scan with matches → CRITICAL."""
        decision = triager.evaluate(
            event_type="scan.processed",
            event_data={
                "domain": "evil.com",
                "verdict": "malicious",
                "risk_score": 85,
                "ioc_matches": 5,
            },
            event_id="event-009",
        )
        assert decision.priority == AgentPriority.CRITICAL
        assert decision.recommended_action == AgentAction.AUTO_INVESTIGATE

    # ── Case Event Tests ────────────────────────────────────────────

    def test_high_priority_case(self, triager: AgentTriager) -> None:
        """High priority case with many IOCs → HIGH."""
        decision = triager.evaluate(
            event_type="case.created",
            event_data={
                "title": "Suspicious domain cluster",
                "case_priority": "high",
                "ioc_count": 15,
                "domain_count": 8,
            },
            event_id="event-010",
        )
        assert decision.priority in (AgentPriority.HIGH, AgentPriority.CRITICAL)
        assert decision.risk_score >= RISK_HIGH_THRESHOLD

    # ── Evidence & Reasoning Tests ──────────────────────────────────

    def test_decision_contains_evidence(self, triager: AgentTriager) -> None:
        """Every decision must contain evidence."""
        decision = triager.evaluate(
            event_type="alert.generated",
            event_data={
                "priority": "high",
                "severity": "major",
                "confidence": 0.8,
                "title": "Test alert",
                "domain": "test.com",
            },
            event_id="event-evidence",
        )
        assert len(decision.evidence) > 0
        assert any(e.get("type") == "event_context" for e in decision.evidence)
        assert any(e.get("type") == "alert_details" for e in decision.evidence)

    def test_decision_contains_reasoning(self, triager: AgentTriager) -> None:
        """Every decision must contain reasoning."""
        decision = triager.evaluate(
            event_type="ioc.created",
            event_data={
                "severity": "critical",
                "ioc_type": "sha256",
                "value": "hash123",
                "confidence": 0.95,
            },
            event_id="event-reasoning",
        )
        assert len(decision.reasoning) > 0
        assert "risk score" in decision.reasoning.lower()

    def test_decision_contains_confidence(self, triager: AgentTriager) -> None:
        """Every decision must contain a confidence score."""
        decision = triager.evaluate(
            event_type="scan.processed",
            event_data={
                "domain": "phish.com",
                "verdict": "suspicious",
                "risk_score": 65,
            },
            event_id="event-conf",
        )
        assert decision.confidence > 0.0
        assert decision.confidence <= 1.0


class TestAgentMemory:
    """Tests for AgentMemory storage."""

    @pytest.fixture
    def memory(self) -> AgentMemory:
        mem = AgentMemory()
        # Clear any decisions loaded from shared DB to ensure test isolation
        mem._recent_decisions.clear()
        mem._event_index.clear()
        mem._state.total_decisions = 0
        return mem

    def test_store_and_retrieve_decision(self, memory: AgentMemory) -> None:
        decision = AgentDecision(
            event_id="evt-1",
            event_type="ioc.created",
            priority=AgentPriority.HIGH,
            risk_score=75.0,
            confidence=0.85,
            reasoning="High risk IOC detected",
            recommended_action=AgentAction.AUTO_INVESTIGATE,
        )
        memory.store_decision(decision)
        retrieved = memory.get_decision(decision.decision_id)
        assert retrieved is not None
        assert retrieved.event_id == "evt-1"
        assert retrieved.priority == AgentPriority.HIGH

    def test_get_decision_by_event(self, memory: AgentMemory) -> None:
        decision = AgentDecision(
            event_id="evt-2",
            event_type="alert.generated",
            priority=AgentPriority.MEDIUM,
            risk_score=55.0,
            confidence=0.6,
            reasoning="Medium risk alert",
            recommended_action=AgentAction.MONITOR,
        )
        memory.store_decision(decision)
        retrieved = memory.get_decision_by_event("evt-2")
        assert retrieved is not None
        assert retrieved.decision_id == decision.decision_id

    def test_recent_decisions_filter_by_priority(self, memory: AgentMemory) -> None:
        memory.store_decision(AgentDecision(
            event_id="e1", event_type="ioc.created",
            priority=AgentPriority.LOW, risk_score=20,
            confidence=0.3, reasoning="low", recommended_action=AgentAction.LOG_ONLY,
        ))
        memory.store_decision(AgentDecision(
            event_id="e2", event_type="ioc.created",
            priority=AgentPriority.HIGH, risk_score=75,
            confidence=0.8, reasoning="high", recommended_action=AgentAction.CREATE_INVESTIGATION,
        ))
        memory.store_decision(AgentDecision(
            event_id="e3", event_type="ioc.created",
            priority=AgentPriority.CRITICAL, risk_score=95,
            confidence=0.9, reasoning="critical", recommended_action=AgentAction.AUTO_INVESTIGATE,
        ))

        high_plus = memory.get_recent_decisions(limit=10, min_priority="high")
        assert len(high_plus) == 2
        assert all(d.priority in (AgentPriority.HIGH, AgentPriority.CRITICAL) for d in high_plus)

    def test_agent_state_tracking(self, memory: AgentMemory) -> None:
        state = memory.get_state()
        assert state.status == AgentStatus.IDLE
        assert state.total_decisions == 0

        memory.store_decision(AgentDecision(
            event_id="e1", event_type="ioc.created",
            priority=AgentPriority.HIGH, risk_score=75,
            confidence=0.8, reasoning="test", recommended_action=AgentAction.CREATE_INVESTIGATION,
        ))
        state = memory.get_state()
        assert state.total_decisions == 1

    def test_track_investigation(self, memory: AgentMemory) -> None:
        memory.track_investigation({
            "event_id": "evt-inv",
            "decision_id": "dec-inv",
            "event_type": "alert.generated",
            "priority": "high",
            "status": "pending",
        })
        pending = memory.get_pending_investigations()
        assert len(pending) == 1

    def test_analyst_feedback(self, memory: AgentMemory) -> None:
        decision = AgentDecision(
            event_id="evt-fb", event_type="ioc.created",
            priority=AgentPriority.MEDIUM, risk_score=50,
            confidence=0.5, reasoning="test", recommended_action=AgentAction.MONITOR,
        )
        memory.store_decision(decision)
        memory.store_analyst_feedback(
            decision_id=decision.decision_id,
            feedback="False positive - benign domain",
            analyst="analyst1",
        )
        retrieved = memory.get_decision(decision.decision_id)
        assert retrieved is not None
        assert retrieved.analyst_feedback == "False positive - benign domain"

    def test_entity_context(self, memory: AgentMemory) -> None:
        memory.store_entity_context("evil.com", {
            "risk_score": 85,
            "verdict": "malicious",
            "related_iocs": ["ip1", "ip2"],
        })
        ctx = memory.get_entity_context("evil.com")
        assert ctx is not None
        assert ctx["risk_score"] == 85
        assert ctx["verdict"] == "malicious"


class TestAgentOrchestrator:
    """Tests for AgentOrchestrator integration with EventBus."""

    @pytest.fixture
    def bus(self) -> EventBus:
        bus = EventBus.__new__(EventBus)
        bus._initialized = False
        bus.__init__()
        return bus

    @pytest.fixture
    def orchestrator(self, bus: EventBus) -> AgentOrchestrator:
        return AgentOrchestrator(event_bus_instance=bus)

    def test_agent_subscribes_to_supported_events(
        self, orchestrator: AgentOrchestrator, bus: EventBus
    ) -> None:
        """Agent should subscribe to all supported event types."""
        assert EventType.IOC_CREATED.value in orchestrator._handlers
        assert EventType.ALERT_GENERATED.value in orchestrator._handlers
        assert EventType.CASE_CREATED.value in orchestrator._handlers
        assert EventType.SCAN_PROCESSED.value in orchestrator._handlers

    def test_agent_processes_ioc_created_event(
        self, orchestrator: AgentOrchestrator, bus: EventBus
    ) -> None:
        """Agent should produce a decision when IOC_CREATED is published."""
        event = bus.publish(
            EventType.IOC_CREATED,
            source="test",
            data={
                "ioc_id": "ioc-1",
                "severity": "critical",
                "ioc_type": "sha256",
                "value": "malicious_hash",
                "confidence": 0.95,
            },
        )
        decision = orchestrator.memory.get_decision_by_event(event.id)
        assert decision is not None
        assert decision.priority == AgentPriority.CRITICAL
        assert decision.recommended_action == AgentAction.AUTO_INVESTIGATE

    def test_agent_processes_alert_event(
        self, orchestrator: AgentOrchestrator, bus: EventBus
    ) -> None:
        """Agent should produce a decision when ALERT_GENERATED is published."""
        event = bus.publish(
            EventType.ALERT_GENERATED,
            source="test",
            data={
                "alert_id": "alert-1",
                "title": "Suspicious activity detected",
                "priority": "high",
                "severity": "major",
                "domain": "phishy.com",
            },
        )
        decision = orchestrator.memory.get_decision_by_event(event.id)
        assert decision is not None
        assert decision.priority in (AgentPriority.HIGH, AgentPriority.CRITICAL)
        assert decision.risk_score >= 70

    def test_agent_handles_low_risk_event(
        self, orchestrator: AgentOrchestrator, bus: EventBus
    ) -> None:
        """Agent should log low-risk events only."""
        event = bus.publish(
            EventType.IOC_CREATED,
            source="test",
            data={
                "ioc_id": "ioc-low",
                "severity": "low",
                "ioc_type": "domain",
                "value": "safe.com",
                "confidence": 0.1,
            },
        )
        decision = orchestrator.memory.get_decision_by_event(event.id)
        assert decision is not None
        assert decision.priority == AgentPriority.LOW
        assert decision.recommended_action == AgentAction.LOG_ONLY

    def test_agent_manual_trigger(self, orchestrator: AgentOrchestrator) -> None:
        """Manual trigger should produce a decision."""
        decision = orchestrator.trigger_evaluation(
            event_id="manual-evt",
            event_type="alert.generated",
            event_data={
                "priority": "critical",
                "severity": "critical",
                "title": "Manual trigger test",
            },
        )
        assert decision is not None
        assert decision.event_id == "manual-evt"
        assert len(decision.reasoning) > 0

    def test_agent_get_status(self, orchestrator: AgentOrchestrator) -> None:
        """Agent status should return correct info."""
        status = orchestrator.get_status()
        assert status["agent_status"] in ("idle", "evaluating")
        assert status["agent_name"] == "autonomous-soc-analyst"
        assert "total_decisions" in status

    def test_agent_recent_decisions(
        self, orchestrator: AgentOrchestrator, bus: EventBus
    ) -> None:
        """After processing events, recent decisions should be available."""
        bus.publish(EventType.IOC_CREATED, source="test",
                     data={"severity": "high", "ioc_type": "ipv4", "value": "1.2.3.4"})
        bus.publish(EventType.IOC_CREATED, source="test",
                     data={"severity": "low", "ioc_type": "domain", "value": "test.com"})

        recent = orchestrator.get_recent_decisions(limit=5)
        assert len(recent) >= 2

    def test_agent_event_error_handling(self, orchestrator: AgentOrchestrator, bus: EventBus) -> None:
        """Agent should handle malformed events gracefully."""
        event = bus.publish(
            EventType.IOC_CREATED,
            source="test",
            data={},  # Empty data should not crash
        )
        decision = orchestrator.memory.get_decision_by_event(event.id)
        # Should still produce a decision, just lower priority
        assert decision is not None


class TestAgentConfig:
    """Tests for agent configuration values."""

    def test_supported_event_types(self) -> None:
        assert "ioc.created" in SUPPORTED_EVENT_TYPES
        assert "alert.generated" in SUPPORTED_EVENT_TYPES
        assert "case.created" in SUPPORTED_EVENT_TYPES
        assert "scan.processed" in SUPPORTED_EVENT_TYPES

    def test_threshold_values(self) -> None:
        assert RISK_CRITICAL_THRESHOLD == 90.0
        assert RISK_HIGH_THRESHOLD == 70.0
        assert RISK_MEDIUM_THRESHOLD == 40.0

    def test_priority_threshold_order(self) -> None:
        assert RISK_CRITICAL_THRESHOLD > RISK_HIGH_THRESHOLD > RISK_MEDIUM_THRESHOLD
