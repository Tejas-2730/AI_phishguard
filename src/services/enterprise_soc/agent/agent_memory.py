"""
PhishGuard AI – Autonomous SOC Agent Memory
=============================================
Phase 12.1: In-memory storage for agent decisions, investigations,
entity context, and analyst feedback.

Uses the existing SQLAlchemy database pattern for persistent storage
of decisions. In-memory caches provide fast access for recent data.
Does NOT use an external vector database.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from src.database.database import SessionLocal
from src.services.enterprise_soc.agent.agent_config import (
    MAX_RECENT_DECISIONS,
    MAX_RECENT_INVESTIGATIONS,
    MAX_ENTITY_CONTEXT,
)
from src.services.enterprise_soc.agent.agent_models import (
    AgentDecision,
    AgentState,
    AgentStatus,
)

logger = logging.getLogger(__name__)


class AgentMemory:
    """
    Agent Memory — stores recent decisions, investigations, and entity context.

    Uses an in-memory cache for fast access and the SQLAlchemy database
    for persistent storage of decisions.
    """

    def __init__(self, db: Optional[Session] = None) -> None:
        self._db = db or SessionLocal()

        # In-memory caches
        self._recent_decisions: List[AgentDecision] = []
        self._recent_investigations: List[Dict[str, Any]] = []
        self._entity_context: Dict[str, Dict[str, Any]] = {}
        self._analyst_feedback: List[Dict[str, Any]] = []
        self._state: AgentState = AgentState()
        self._event_index: Dict[str, str] = {}  # event_id -> decision_id

        # Load existing decisions from DB on init
        self._load_from_database()

        logger.info("AgentMemory initialized with %d stored decisions", len(self._recent_decisions))

    # ── Decision Storage ──────────────────────────────────────────

    def store_decision(self, decision: AgentDecision) -> None:
        """Store a decision in memory and persist to database."""
        # In-memory cache
        self._recent_decisions.append(decision)
        if len(self._recent_decisions) > MAX_RECENT_DECISIONS:
            self._recent_decisions = self._recent_decisions[-MAX_RECENT_DECISIONS:]

        # Index by event_id
        if decision.event_id:
            self._event_index[decision.event_id] = decision.decision_id

        # Update agent state
        self._state.total_decisions += 1
        self._state.last_activity = datetime.now(timezone.utc).isoformat()

        # Persist to database
        self._persist_decision(decision)

    def get_decision(self, decision_id: str) -> Optional[AgentDecision]:
        """Retrieve a decision by ID from memory cache."""
        for decision in reversed(self._recent_decisions):
            if decision.decision_id == decision_id:
                return decision
        return None

    def get_decision_by_event(self, event_id: str) -> Optional[AgentDecision]:
        """Retrieve a decision by the original event ID."""
        decision_id = self._event_index.get(event_id)
        if decision_id:
            return self.get_decision(decision_id)
        return None

    def get_recent_decisions(
        self,
        limit: int = 50,
        min_priority: Optional[str] = None,
    ) -> List[AgentDecision]:
        """Get recent decisions, optionally filtered by priority."""
        decisions = list(reversed(self._recent_decisions))
        if min_priority:
            priority_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
            min_level = priority_order.get(min_priority, 0)
            decisions = [
                d for d in decisions
                if priority_order.get(d.priority.value, 0) >= min_level
            ]
        return decisions[:limit]

    def get_decisions_paginated(
        self,
        page: int = 1,
        page_size: int = 50,
        event_type: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Get decisions with pagination from DB."""
        from src.database.models_soc import SOCAgentDecision

        query = self._db.query(SOCAgentDecision).order_by(
            SOCAgentDecision.created_at.desc()
        )

        if event_type:
            query = query.filter(SOCAgentDecision.event_type == event_type)

        total = query.count()
        offset = (page - 1) * page_size
        rows = query.offset(offset).limit(page_size).all()

        decisions = []
        for row in rows:
            decisions.append({
                "decision_id": row.id,
                "event_id": row.event_id,
                "event_type": row.event_type,
                "priority": row.decision,
                "risk_score": row.risk_score,
                "confidence": row.confidence,
                "reasoning": row.reasoning,
                "recommended_action": row.action_taken,
                "created_at": row.created_at.isoformat() if row.created_at else "",
                "analyst_feedback": row.analyst_feedback,
            })

        return {
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": max(1, (total + page_size - 1) // page_size),
            "decisions": decisions,
        }

    # ── Investigation Tracking ─────────────────────────────────────

    def track_investigation(self, investigation: Dict[str, Any]) -> None:
        """Track a new investigation in memory."""
        self._recent_investigations.append(investigation)
        if len(self._recent_investigations) > MAX_RECENT_INVESTIGATIONS:
            self._recent_investigations = self._recent_investigations[-MAX_RECENT_INVESTIGATIONS:]
        self._state.pending_investigations = len(
            [i for i in self._recent_investigations if i.get("status") in ("pending", "in_progress")]
        )

    def get_pending_investigations(self) -> List[Dict[str, Any]]:
        """Get investigations that are still pending."""
        return [
            i for i in self._recent_investigations
            if i.get("status") in ("pending", "in_progress")
        ]

    # ── Entity Context ─────────────────────────────────────────────

    def store_entity_context(self, entity_id: str, context: Dict[str, Any]) -> None:
        """Store context about a threat entity."""
        self._entity_context[entity_id] = {
            **context,
            "last_updated": datetime.now(timezone.utc).isoformat(),
        }
        # Evict oldest if over limit
        if len(self._entity_context) > MAX_ENTITY_CONTEXT:
            oldest = min(self._entity_context.items(), key=lambda x: x[1].get("last_updated", ""))
            del self._entity_context[oldest[0]]

    def get_entity_context(self, entity_id: str) -> Optional[Dict[str, Any]]:
        """Get stored context for an entity."""
        return self._entity_context.get(entity_id)

    # ── Analyst Feedback ───────────────────────────────────────────

    def store_analyst_feedback(
        self, decision_id: str, feedback: str, analyst: str = ""
    ) -> None:
        """Store analyst feedback on a decision."""
        entry = {
            "decision_id": decision_id,
            "feedback": feedback,
            "analyst": analyst,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        self._analyst_feedback.append(entry)

        # Also update the in-memory decision
        decision = self.get_decision(decision_id)
        if decision:
            decision.analyst_feedback = feedback

        # Update DB
        try:
            from src.database.models_soc import SOCAgentDecision
            db_decision = self._db.query(SOCAgentDecision).filter(
                SOCAgentDecision.id == decision_id
            ).first()
            if db_decision:
                db_decision.analyst_feedback = feedback
                self._db.commit()
        except Exception as e:
            logger.warning("Failed to store analyst feedback: %s", e)

    # ── Agent State ────────────────────────────────────────────────

    def get_state(self) -> AgentState:
        """Get the current agent state."""
        self._state.active_events = len([
            d for d in self._recent_decisions[-100:]
            if d.recommended_action.value in ("auto_investigate", "create_investigation")
        ])
        self._state.pending_investigations = len(self.get_pending_investigations())
        return self._state

    def set_status(self, status: AgentStatus) -> None:
        """Update agent status."""
        self._state.status = status

    def add_error(self, error: str) -> None:
        """Log an agent error."""
        self._state.errors.append(error)
        logger.error("Agent error: %s", error)

    # ── Database Persistence ───────────────────────────────────────

    def _persist_decision(self, decision: AgentDecision) -> None:
        """Persist a decision to the database."""
        try:
            from src.database.models_soc import SOCAgentDecision

            db_decision = SOCAgentDecision(
                id=decision.decision_id,
                event_id=decision.event_id,
                event_type=decision.event_type,
                decision=decision.priority.value,
                confidence=decision.confidence,
                reasoning=decision.reasoning,
                risk_score=decision.risk_score,
                action_taken=decision.recommended_action.value,
                analyst_feedback=decision.analyst_feedback,
            )
            self._db.add(db_decision)
            self._db.commit()
        except Exception as e:
            self._db.rollback()
            logger.warning("Failed to persist decision: %s", e)

    def _load_from_database(self) -> None:
        """Load existing decisions from database into memory cache."""
        try:
            from src.database.models_soc import SOCAgentDecision

            rows = (
                self._db.query(SOCAgentDecision)
                .order_by(SOCAgentDecision.created_at.desc())
                .limit(MAX_RECENT_DECISIONS)
                .all()
            )

            for row in rows:
                # Convert DB model fields to AgentDecision
                # String values from DB need to be converted to enums
                from src.services.enterprise_soc.agent.agent_models import (
                    AgentPriority, AgentAction,
                )

                priority = AgentPriority.LOW
                if row.decision:
                    try:
                        priority = AgentPriority(row.decision)
                    except ValueError:
                        priority = AgentPriority.LOW

                action = AgentAction.LOG_ONLY
                if row.action_taken:
                    try:
                        action = AgentAction(row.action_taken)
                    except ValueError:
                        action = AgentAction.LOG_ONLY

                decision = AgentDecision(
                    decision_id=row.id,
                    event_id=row.event_id,
                    event_type=row.event_type,
                    priority=priority,
                    risk_score=row.risk_score,
                    confidence=row.confidence,
                    reasoning=row.reasoning,
                    recommended_action=action,
                    action_taken=row.action_taken,
                    analyst_feedback=row.analyst_feedback,
                    created_at=row.created_at.isoformat() if row.created_at else "",
                )
                self._recent_decisions.append(decision)
                if row.event_id:
                    self._event_index[row.event_id] = row.id

        except Exception as e:
            logger.debug("No existing decisions found in DB: %s", e)

    def close(self) -> None:
        """Close the database session."""
        if self._db:
            self._db.close()
