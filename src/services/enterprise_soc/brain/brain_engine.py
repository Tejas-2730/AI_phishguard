"""
PhishGuard AI – Autonomous SOC Brain
=======================================
Phase 16: The central decision engine that coordinates every existing subsystem.

The SOC Brain is NOT another analysis engine.
It is the CENTRAL DECISION ENGINE that coordinates every existing subsystem.

Architecture:
  SOCBrain (coordinator)
    ├── DecisionEngine
    ├── DecisionMemory
    ├── PriorityEngine
    ├── TaskScheduler
    ├── ResourceOptimizer
    ├── PolicyEngine
    ├── PlaybookOptimizer
    ├── ConfidenceCalibrator
    ├── FeedbackEngine
    ├── ContinuousLearning
    ├── Explainability
    ├── Governance
    ├── GoalManager
    ├── BrainMetrics
    ├── BrainReports
    ├── BrainHealth
    ├── BrainEvents
    └── BrainAPI
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.brain.brain_models import (
    BrainDecision,
    BrainDecisionType,
    BrainDecisionOutcome,
    BrainPriority,
    BrainTask,
    BrainTaskType,
    BrainTaskStatus,
    BrainPolicy,
    BrainFeedback,
    ResourceUsage,
)
from src.services.enterprise_soc.brain.decision_engine import DecisionEngine
from src.services.enterprise_soc.brain.decision_memory import DecisionMemory
from src.services.enterprise_soc.brain.task_scheduler import TaskScheduler
from src.services.enterprise_soc.brain.priority_engine import PriorityEngine
from src.services.enterprise_soc.brain.resource_optimizer import ResourceOptimizer
from src.services.enterprise_soc.brain.goal_manager import GoalManager
from src.services.enterprise_soc.brain.policy_engine import PolicyEngine
from src.services.enterprise_soc.brain.playbook_optimizer import PlaybookOptimizer
from src.services.enterprise_soc.brain.confidence_calibration import ConfidenceCalibrator
from src.services.enterprise_soc.brain.feedback_engine import FeedbackEngine
from src.services.enterprise_soc.brain.continuous_learning import ContinuousLearning
from src.services.enterprise_soc.brain.explainability import Explainability
from src.services.enterprise_soc.brain.governance import Governance
from src.services.enterprise_soc.brain.brain_metrics import BrainMetrics
from src.services.enterprise_soc.brain.brain_reports import BrainReports
from src.services.enterprise_soc.brain.brain_health import BrainHealth
from src.services.enterprise_soc.brain.brain_events import BrainEvents
from src.services.enterprise_soc.brain.brain_api import BrainAPI

logger = logging.getLogger(__name__)


@dataclass
class BrainConfig:
    """Configuration for the SOC Brain."""
    name: str = "SOC Brain"
    version: str = "16.0.0"
    enabled: bool = True
    max_parallel_decisions: int = 10
    decision_timeout_ms: float = 30000.0
    task_timeout_ms: float = 60000.0
    learning_enabled: bool = True
    auto_execute: bool = True
    feedback_required: bool = False


class BrainStatus:
    """Brain status enum alternatives."""
    INITIALIZING = "initializing"
    READY = "ready"
    PROCESSING = "processing"
    DEGRADED = "degraded"
    ERROR = "error"
    MAINTENANCE = "maintenance"
    EMERGENCY = "emergency"


class SOCBrain:
    """
    SOC Brain — the central decision engine for the Autonomous Enterprise SOC.

    Responsibilities:
      - Receive every investigation, campaign, hunt, recommendation,
        prediction, and alert
      - Decide what happens next
      - Coordinate all subsystems through the task scheduler
      - Learn from outcomes to improve future decisions
      - Provide full explainability for every decision
      - Maintain governance records for all autonomous actions
    """

    def __init__(self, config: Optional[BrainConfig] = None) -> None:
        self.config = config or BrainConfig()
        self.status = BrainStatus.INITIALIZING
        self._start_time = datetime.now(timezone.utc)
        self._decisions_made: int = 0
        self._decisions_executed: int = 0

        # Initialize all brain subsystems
        self.memory = DecisionMemory()
        self.priority_engine = PriorityEngine()
        self.confidence_calibrator = ConfidenceCalibrator()
        self.policy_engine = PolicyEngine()
        self.explainability = Explainability()
        self.feedback_engine = FeedbackEngine()
        self.continuous_learning = ContinuousLearning()
        self.governance = Governance()
        self.goal_manager = GoalManager()

        self.decision_engine = DecisionEngine(
            decision_memory=self.memory,
            priority_engine=self.priority_engine,
            confidence_calibrator=self.confidence_calibrator,
            policy_engine=self.policy_engine,
            explainability=self.explainability,
        )

        self.task_scheduler = TaskScheduler()
        self.resource_optimizer = ResourceOptimizer()
        self.playbook_optimizer = PlaybookOptimizer()
        self.metrics = BrainMetrics()
        self.reports = BrainReports()
        self.health = BrainHealth()
        self.events = BrainEvents()
        self.api = BrainAPI(self)

        # Register components for health monitoring
        for component in [
            "decision_engine", "task_scheduler", "priority_engine",
            "confidence_calibrator", "policy_engine", "feedback_engine",
            "continuous_learning", "governance", "explainability",
            "memory", "metrics",
        ]:
            self.health.register_component(component)

        self.status = BrainStatus.READY
        logger.info(
            "SOC Brain initialized: %s v%s - %s",
            self.config.name, self.config.version, self.status,
        )

    # ════════════════════════════════════════════════════════════════════════
    #  Core Decision Making
    # ════════════════════════════════════════════════════════════════════════

    def decide(
        self,
        source_type: str,
        source_id: str,
        source_summary: str,
        context: Dict[str, Any],
    ) -> BrainDecision:
        """
        Make a decision based on input from any subsystem.

        Args:
            source_type: What triggered this (alert, hunt, campaign, investigation, prediction, recommendation)
            source_id: ID of the source entity
            source_summary: Summary of what happened
            context: Full context for decision making

        Returns:
            A complete BrainDecision with all metadata
        """
        if self.status in (BrainStatus.ERROR, BrainStatus.MAINTENANCE):
            logger.warning("Brain in %s state, returning safe default", self.status)
            return self._safe_default_decision(source_type, source_id, source_summary)

        self.status = BrainStatus.PROCESSING
        self.health.report_healthy("decision_engine")

        with self.metrics.timer("brain.decision.total"):
            # 1. Make the decision
            decision = self.decision_engine.decide(
                source_type=source_type,
                source_id=source_id,
                source_summary=source_summary,
                context=context,
            )

            # 2. Generate explanation
            explanation = self.explainability.generate_explanation(
                decision_type=decision.decision_type.value,
                reasoning=decision.reasoning,
                confidence=decision.confidence,
                confidence_breakdown=decision.confidence_breakdown,
                supporting_evidence=decision.supporting_evidence,
                alternative_options=decision.alternative_options,
                context={**context, "decision_id": decision.decision_id},
            )

            # 3. Record governance
            governance_record = self.governance.record_action(decision)

            # 4. Schedule tasks
            tasks = self.task_scheduler.schedule_from_decision(decision)
            for task in tasks:
                self.events.publish_task_created(task)

            # 5. Publish events
            self.events.publish_decision_made(decision)

            # 6. Record metrics
            self.metrics.record_decision_metric(
                decision_type=decision.decision_type.value,
                success=True,
                confidence=decision.confidence,
                duration_ms=100.0,  # Will be replaced with actual timing
            )

            # 7. Auto-execute if configured
            if self.config.auto_execute and not decision.requires_approval:
                self._auto_execute(decision)

        self._decisions_made += 1
        self.status = BrainStatus.READY

        logger.info(
            "Brain decision complete: type=%s source=%s/%s confidence=%.3f",
            decision.decision_type.value, source_type, source_id[:8],
            decision.confidence,
        )

        return decision

    def simulate(
        self,
        source_type: str,
        source_id: str,
        source_summary: str,
        context: Dict[str, Any],
        override_decision: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Simulate a decision without executing or storing it.

        Used for "what-if" analysis and decision preview.
        """
        with self.metrics.timer("brain.simulation"):
            result = self.decision_engine.simulate(
                source_type=source_type,
                source_id=source_id,
                source_summary=source_summary,
                context=context,
                override_decision=override_decision,
            )
        return result

    # ════════════════════════════════════════════════════════════════════════
    #  Decision Lifecycle Management
    # ════════════════════════════════════════════════════════════════════════

    def update_decision(
        self,
        decision_id: str,
        status: Optional[str] = None,
        outcome: Optional[BrainDecisionOutcome] = None,
        result: Optional[Dict[str, Any]] = None,
    ) -> Optional[BrainDecision]:
        """Update an existing decision with execution results."""
        decision = self.decision_engine.update_decision(
            decision_id=decision_id,
            status=status,
            outcome=outcome,
            result=result,
        )

        if decision:
            # Record outcome for learning
            if outcome:
                feedback = self.feedback_engine.get_feedback_for_decision(decision_id)
                lesson = self.continuous_learning.learn_from_outcome(
                    decision,
                    feedback[0] if feedback else None,
                )

                # Update governance
                self.governance.update_outcome(
                    decision_id=decision_id,
                    outcome=outcome.value,
                    outcome_details=result,
                )

                # Record metrics
                self.metrics.record_decision_metric(
                    decision_type=decision.decision_type.value,
                    success=outcome == BrainDecisionOutcome.SUCCESS,
                    confidence=decision.confidence,
                    duration_ms=100.0,
                )

                self.events.publish_decision_executed(decision)
                self._decisions_executed += 1

        return decision

    def provide_feedback(
        self,
        decision_id: str,
        source: str,
        feedback_type: str,
        rating: int,
        comment: str = "",
        created_by: str = "",
    ) -> Optional[BrainFeedback]:
        """Provide feedback on a brain decision."""
        return self.feedback_engine.submit_feedback(
            decision_id=decision_id,
            source=source,
            feedback_type=feedback_type,
            rating=rating,
            comment=comment,
            created_by=created_by,
        )

    # ════════════════════════════════════════════════════════════════════════
    #  Task Management
    # ════════════════════════════════════════════════════════════════════════

    def get_tasks(
        self,
        page: int = 1,
        page_size: int = 50,
        task_type: Optional[str] = None,
        status: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Get tasks with pagination and filtering."""
        return self.memory.get_tasks_paginated(
            page=page, page_size=page_size,
            task_type=task_type, status=status,
        )

    def get_pending_tasks(self) -> List[BrainTask]:
        """Get all pending tasks."""
        return self.task_scheduler.get_ready_tasks()

    # ════════════════════════════════════════════════════════════════════════
    #  Policy Management
    # ════════════════════════════════════════════════════════════════════════

    def add_policy(self, policy: BrainPolicy) -> bool:
        """Add a new policy."""
        return self.policy_engine.add_policy(policy)

    def get_policies(self, policy_type: Optional[str] = None) -> List[BrainPolicy]:
        """Get all policies."""
        return self.policy_engine.get_policies(policy_type=policy_type)

    def set_emergency_mode(self, enabled: bool = True) -> None:
        """Set emergency mode."""
        self.policy_engine.set_emergency_mode(enabled)
        self.status = BrainStatus.EMERGENCY if enabled else BrainStatus.READY
        self.events.publish_mode_changed("emergency", enabled)

    def set_maintenance_mode(self, enabled: bool = True) -> None:
        """Set maintenance mode."""
        self.policy_engine.set_maintenance_mode(enabled)
        self.status = BrainStatus.MAINTENANCE if enabled else BrainStatus.READY
        self.events.publish_mode_changed("maintenance", enabled)

    # ════════════════════════════════════════════════════════════════════════
    #  Metrics & Reporting
    # ════════════════════════════════════════════════════════════════════════

    def get_metrics(self) -> Dict[str, Any]:
        """Get all brain metrics."""
        return {
            "counters": dict(self.metrics._counters),
            "gauges": dict(self.metrics._gauges),
            "decision_stats": {
                "total_decisions": self._decisions_made,
                "executed_decisions": self._decisions_executed,
                "automation_rate": round(
                    self._decisions_executed / self._decisions_made, 3
                ) if self._decisions_made > 0 else 0.0,
            },
            "learning": self.continuous_learning.get_learning_stats(),
            "feedback": self.feedback_engine.get_feedback_stats(),
            "governance": self.governance.get_summary(),
            "goals": self.goal_manager.get_summary(),
            "resources": self.resource_optimizer.get_summary(),
            "events": self.events.get_stats(),
        }

    def get_status(self) -> Dict[str, Any]:
        """Get comprehensive brain status."""
        return {
            "name": self.config.name,
            "version": self.config.version,
            "status": self.status,
            "uptime_hours": round(
                (datetime.now(timezone.utc) - self._start_time).total_seconds() / 3600, 2
            ),
            "decisions_made": self._decisions_made,
            "decisions_executed": self._decisions_executed,
            "automation_enabled": self.config.auto_execute,
            "learning_enabled": self.config.learning_enabled,
            "health": self.health.get_status(),
            "mode": self.policy_engine.get_mode_status(),
            "tasks": self.task_scheduler.get_task_stats(),
        }

    # ════════════════════════════════════════════════════════════════════════
    #  Internal Helpers
    # ════════════════════════════════════════════════════════════════════════

    def _auto_execute(self, decision: BrainDecision) -> None:
        """Auto-execute a decision that doesn't require approval."""
        decision.action_taken = f"auto_executed_{decision.decision_type.value}"
        self.update_decision(
            decision_id=decision.decision_id,
            status="approved",
            outcome=BrainDecisionOutcome.PENDING,
        )

    def _safe_default_decision(
        self, source_type: str, source_id: str, source_summary: str,
    ) -> BrainDecision:
        """Return a safe default decision when brain is in error state."""
        return BrainDecision(
            decision_type=BrainDecisionType.MONITOR,
            status="error_safe_default",
            source_type=source_type,
            source_id=source_id,
            source_summary=source_summary,
            confidence=0.1,
            reasoning=f"Brain in {self.status} state. Defaulting to monitor.",
            expected_outcome="Safe monitoring until brain is operational",
        )

    def close(self) -> None:
        """Clean up resources."""
        self.memory.close()
        logger.info("SOC Brain shut down")
