"""
PhishGuard AI – Autonomous SOC Agent Orchestrator
===================================================
Phase 12.1: Main orchestrator for the Autonomous AI SOC Analyst.

Subscribes to EventBus for SOC events, sends them to AgentTriager
for evaluation, stores decisions in AgentMemory, and maintains
agent state.

Supported events:
  - IOC_CREATED
  - ALERT_GENERATED
  - CASE_CREATED
  - SCAN_PROCESSED
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from src.services.enterprise_soc.event_bus import EventBus, EventType, event_bus

from src.services.enterprise_soc.agent.agent_config import (
    AGENT_NAME,
    AGENT_VERSION,
    SUPPORTED_EVENT_TYPES,
)
from src.services.enterprise_soc.agent.agent_memory import AgentMemory
from src.services.enterprise_soc.agent.agent_models import (
    AgentAction,
    AgentDecision,
    AgentPriority,
    AgentState,
    AgentStatus,
)
from src.services.enterprise_soc.agent.agent_triager import AgentTriager
from src.services.enterprise_soc.agent.investigation import InvestigationEngine

logger = logging.getLogger(__name__)

# Event type enum values mapped to handler-friendly strings
EVENT_TYPE_MAP: Dict[EventType, str] = {
    EventType.IOC_CREATED: "ioc.created",
    EventType.ALERT_GENERATED: "alert.generated",
    EventType.CASE_CREATED: "case.created",
    EventType.SCAN_PROCESSED: "scan.processed",
}


class AgentOrchestrator:
    """
    Agent Orchestrator — the main controller for the Autonomous SOC Agent.

    Lifecycle:
      1. Subscribe to EventBus for supported event types
      2. On event: extract risk data and pass to AgentTriager
      3. AgentTriager returns an AgentDecision
      4. Store decision in AgentMemory
      5. If critical: publish agent.decision event for downstream consumers

    The agent only recommends actions — it never executes destructive
    operations automatically.
    """

    def __init__(
        self,
        event_bus_instance: Optional[EventBus] = None,
        memory: Optional[AgentMemory] = None,
        triager: Optional[AgentTriager] = None,
        investigation_engine: Optional[InvestigationEngine] = None,
    ) -> None:
        self.event_bus = event_bus_instance or event_bus
        self.memory = memory or AgentMemory()
        self.triager = triager or AgentTriager()
        self.investigation_engine = investigation_engine

        # Track which handlers are registered for cleanup
        self._handlers: Dict[str, Callable] = {}

        # Agent metadata
        self.name = AGENT_NAME
        self.version = AGENT_VERSION
        self.start_time = datetime.now(timezone.utc).isoformat()

        # Subscribe to supported events
        self._subscribe_to_events()

        # Register as wildcard listener for all events (for logging)
        self._subscribe_wildcard()

        self.memory.set_status(AgentStatus.IDLE)

        logger.info(
            "AgentOrchestrator '%s' v%s initialized, subscribed to %d event types",
            self.name, self.version, len(SUPPORTED_EVENT_TYPES),
        )

    # ══════════════════════════════════════════════════════════════
    #  EVENT BUS SUBSCRIPTION
    # ══════════════════════════════════════════════════════════════

    def _subscribe_to_events(self) -> None:
        """Subscribe to all supported SOC event types."""
        event_mappings = {
            EventType.IOC_CREATED: self._on_ioc_created,
            EventType.ALERT_GENERATED: self._on_alert_generated,
            EventType.CASE_CREATED: self._on_case_created,
            EventType.SCAN_PROCESSED: self._on_scan_processed,
        }

        for event_type, handler in event_mappings.items():
            self.event_bus.subscribe(event_type.value, handler)
            self._handlers[event_type.value] = handler

    def _subscribe_wildcard(self) -> None:
        """Subscribe to all events for awareness logging (no evaluation)."""

        def on_any_event(event: Any) -> None:
            logger.debug("Agent observed event: %s", event.event_type.value)

        self.event_bus.subscribe("*", on_any_event)
        self._handlers["*"] = on_any_event

    def unsubscribe_all(self) -> None:
        """Unsubscribe all agent handlers (for cleanup)."""
        for event_type, handler in self._handlers.items():
            self.event_bus.unsubscribe(event_type, handler)
        self._handlers.clear()

    # ══════════════════════════════════════════════════════════════
    #  EVENT HANDLERS
    # ══════════════════════════════════════════════════════════════

    def _on_ioc_created(self, event: Any) -> None:
        """Handle IOC_CREATED events."""
        self._process_event("ioc.created", event)

    def _on_alert_generated(self, event: Any) -> None:
        """Handle ALERT_GENERATED events."""
        self._process_event("alert.generated", event)

    def _on_case_created(self, event: Any) -> None:
        """Handle CASE_CREATED events."""
        self._process_event("case.created", event)

    def _on_scan_processed(self, event: Any) -> None:
        """Handle SCAN_PROCESSED events."""
        self._process_event("scan.processed", event)

    # ══════════════════════════════════════════════════════════════
    #  CORE PROCESSING
    # ══════════════════════════════════════════════════════════════

    def _process_event(self, event_type: str, event: Any) -> AgentDecision:
        """
        Process a SOC event through the triage pipeline.

        1. Extract risk-relevant data from the event
        2. Send to triager for evaluation
        3. Store the resulting decision
        4. Publish agent decision event if critical
        """
        self.memory.set_status(AgentStatus.EVALUATING)

        # Build event data dict for the triager
        event_data = self._build_event_data(event_type, event)

        try:
            # Evaluate with triager
            decision = self.triager.evaluate(
                event_type=event_type,
                event_data=event_data,
                event_id=event.id,
            )

            # Store decision in memory + DB
            self.memory.store_decision(decision)

            # If critical or high priority, publish agent decision event
            if decision.priority in (AgentPriority.CRITICAL, AgentPriority.HIGH):
                self._publish_agent_decision(decision, event)

            # Track investigation if action requires it
            if decision.recommended_action in (
                AgentAction.AUTO_INVESTIGATE,
                AgentAction.CREATE_INVESTIGATION,
            ):
                self.memory.track_investigation({
                    "event_id": event.id,
                    "decision_id": decision.decision_id,
                    "event_type": event_type,
                    "priority": decision.priority.value,
                    "status": "pending",
                    "created_at": decision.created_at,
                })

                # Auto-investigate if investigation engine is available
                if self.investigation_engine and decision.priority == AgentPriority.CRITICAL:
                    self._auto_investigate(decision, event_data)

            logger.info(
                "Agent processed %s event %s: priority=%s action=%s",
                event_type, event.id[:8], decision.priority.value,
                decision.recommended_action.value,
            )

        except Exception as e:
            logger.error("Agent error processing event %s: %s", event.id[:8], e)
            self.memory.add_error(f"Event {event.id}: {e}")
            decision = AgentDecision(
                event_id=event.id,
                event_type=event_type,
                priority=AgentPriority.LOW,
                risk_score=0.0,
                confidence=0.0,
                reasoning=f"Agent encountered an error during evaluation: {e}",
                recommended_action=AgentAction.LOG_ONLY,
            )
            self.memory.store_decision(decision)

        finally:
            self.memory.set_status(AgentStatus.IDLE)
            self.memory.get_state().last_activity = datetime.now(timezone.utc).isoformat()

        return decision

    def _build_event_data(self, event_type: str, event: Any) -> Dict[str, Any]:
        """Build a normalized data dict from the event for the triager."""
        data = dict(event.data or {})

        # Add event metadata
        data["_event_id"] = event.id
        data["_event_type"] = event.event_type.value
        data["_source"] = event.source
        data["_correlation_id"] = event.correlation_id
        data["_timestamp"] = event.timestamp

        # Enrich IOC event data
        if "ioc" in event_type:
            # If the event doesn't have severity/type in data, try to infer
            if "value" in data and "severity" not in data:
                # Value is there; this is likely from a scan pipeline event
                pass

        # Enrich alert event data
        if "alert" in event_type:
            if "alert_id" in data and "title" not in data:
                # Minimal alert event — may need enrichment from alert engine
                pass

        # Enrich scan event data
        if "scan" in event_type:
            if "domain" not in data:
                data["domain"] = event.source

        return data

    # ══════════════════════════════════════════════════════════════
    #  DECISION PUBLISHING
    # ══════════════════════════════════════════════════════════════

    def _publish_agent_decision(self, decision: AgentDecision, event: Any) -> None:
        """Log the decision for downstream consumers.

        In Phase 12.1, decisions are stored in memory and database.
        Future phases will establish a dedicated agent decision event type
        on the EventBus for loose coupling with investigation pipelines.
        """
        logger.info(
            "Agent decision published: event=%s priority=%s action=%s",
            decision.event_id[:8], decision.priority.value,
            decision.recommended_action.value,
        )

    # ══════════════════════════════════════════════════════════════
    #  MANUAL TRIGGER
    # ══════════════════════════════════════════════════════════════

    # ══════════════════════════════════════════════════════════════
    #  AUTO-INVESTIGATION (Phase 12.2)
    # ══════════════════════════════════════════════════════════════

    def _auto_investigate(self, decision: AgentDecision,
                           event_data: Dict[str, Any]) -> None:
        """
        Automatically trigger a full investigation for CRITICAL decisions.

        The investigation engine collects evidence, reconstructs attack paths,
        analyzes root cause, and creates a SOC case if risk_score >= 90.

        This runs asynchronously within the event processing loop.
        """
        if not self.investigation_engine:
            return

        try:
            self.memory.set_status(AgentStatus.INVESTIGATING)
            report = self.investigation_engine.investigate(
                decision=decision,
                event_data=event_data,
            )
            logger.info(
                "Auto-investigation completed: %s evidence=%d cause=%s case=%s",
                report.investigation_id[:8], len(report.evidence),
                report.root_cause.root_cause.value if report.root_cause else "none",
                report.case_id or "none",
            )
        except Exception as e:
            logger.error("Auto-investigation failed: %s", e)
            self.memory.add_error(f"Auto-investigation failed: {e}")
        finally:
            self.memory.set_status(AgentStatus.IDLE)

    # ══════════════════════════════════════════════════════════════
    #  MANUAL TRIGGER
    # ══════════════════════════════════════════════════════════════

    def trigger_evaluation(self, event_id: str, event_type: str,
                           event_data: Dict[str, Any]) -> AgentDecision:
        """
        Manually trigger agent evaluation for a specific event.

        This is used by the POST /api/soc/agent/trigger/{event_id} endpoint.
        """
        decision = self.triager.evaluate(
            event_type=event_type,
            event_data=event_data,
            event_id=event_id,
        )
        self.memory.store_decision(decision)
        return decision

    def trigger_investigation(
        self, decision: AgentDecision, event_data: Dict[str, Any],
    ) -> Any:
        """
        Manually trigger a full investigation for a decision.

        Used by the POST /api/soc/agent/investigate/{event_id} endpoint.
        """
        if not self.investigation_engine:
            raise RuntimeError("Investigation engine not initialized")
        return self.investigation_engine.investigate(
            decision=decision,
            event_data=event_data,
        )

    # ══════════════════════════════════════════════════════════════
    #  STATUS & METRICS
    # ══════════════════════════════════════════════════════════════

    def get_status(self) -> Dict[str, Any]:
        """Get current agent status."""
        state = self.memory.get_state()
        return {
            "agent_name": self.name,
            "agent_version": self.version,
            "started_at": self.start_time,
            "uptime_hours": round(
                (datetime.now(timezone.utc) - datetime.fromisoformat(self.start_time)).total_seconds() / 3600, 2
            ),
            **state.to_dict(),
        }

    def get_decisions(
        self,
        page: int = 1,
        page_size: int = 50,
        event_type: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Get decision history with pagination."""
        return self.memory.get_decisions_paginated(
            page=page, page_size=page_size, event_type=event_type,
        )

    def get_recent_decisions(
        self,
        limit: int = 20,
        min_priority: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Get recent decisions from memory cache."""
        decisions = self.memory.get_recent_decisions(
            limit=limit, min_priority=min_priority,
        )
        return [d.to_dict() for d in decisions]

    def provide_feedback(self, decision_id: str, feedback: str,
                         analyst: str = "") -> bool:
        """Provide feedback on an agent decision."""
        decision = self.memory.get_decision(decision_id)
        if not decision:
            return False
        self.memory.store_analyst_feedback(decision_id, feedback, analyst)
        return True

    def close(self) -> None:
        """Clean up resources."""
        self.unsubscribe_all()
        self.memory.close()
