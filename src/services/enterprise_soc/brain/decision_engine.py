"""
PhishGuard AI – SOC Brain Decision Engine
===========================================
Phase 16: The brain decides what happens next.

Decision types:
  Investigate, Ignore, Correlate, Escalate, Hunt,
  Contain, Block, Notify, Close, Monitor, Defer

Every decision includes:
  - Confidence
  - Reasoning
  - Supporting evidence
  - Expected outcome
  - Alternative options
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from src.services.enterprise_soc.brain.brain_models import (
    BrainDecision,
    BrainDecisionType,
    BrainDecisionOutcome,
    BrainPriority,
    AlternativeOption,
    PriorityScores,
    ConfidenceBreakdown,
    ResourceUsage,
)
from src.services.enterprise_soc.brain.decision_memory import DecisionMemory
from src.services.enterprise_soc.brain.priority_engine import PriorityEngine
from src.services.enterprise_soc.brain.confidence_calibration import ConfidenceCalibrator
from src.services.enterprise_soc.brain.policy_engine import PolicyEngine
from src.services.enterprise_soc.brain.explainability import Explainability

logger = logging.getLogger(__name__)


class DecisionEngine:
    """
    SOC Brain Decision Engine.

    Processes inputs from all subsystems and produces decisions.
    Each decision includes confidence, reasoning, evidence, expected outcome,
    and alternatives considered.
    """

    def __init__(
        self,
        decision_memory: Optional[DecisionMemory] = None,
        priority_engine: Optional[PriorityEngine] = None,
        confidence_calibrator: Optional[ConfidenceCalibrator] = None,
        policy_engine: Optional[PolicyEngine] = None,
        explainability: Optional[Explainability] = None,
    ) -> None:
        self.memory = decision_memory or DecisionMemory()
        self.priority_engine = priority_engine or PriorityEngine()
        self.confidence_calibrator = confidence_calibrator or ConfidenceCalibrator()
        self.policy_engine = policy_engine or PolicyEngine()
        self.explainability = explainability or Explainability()

        logger.info("DecisionEngine initialized")

    # ════════════════════════════════════════════════════════════════════════
    #  Core Decision Making
    # ════════════════════════════════════════════════════════════════════════

    def decide(
        self,
        source_type: str,
        source_id: str,
        source_summary: str,
        context: Dict[str, Any],
        available_actions: Optional[List[str]] = None,
    ) -> BrainDecision:
        """
        Make a decision based on the given input context.

        Args:
            source_type: What triggered this decision (alert, hunt, campaign, etc.)
            source_id: ID of the source entity
            source_summary: Summary of the source entity
            context: Full context dict with evidence, risk scores, etc.
            available_actions: Optional list of allowed decision types

        Returns:
            A fully-formed BrainDecision
        """
        # 1. Calculate priorities
        priority_scores = self.priority_engine.calculate(context)

        # 2. Calibrate confidence from all subsystems
        confidence_breakdown = self.confidence_calibrator.calibrate(context)
        overall_confidence = confidence_breakdown.overall_confidence

        # 3. Determine the best decision type
        decision_type, alternatives = self._select_decision(
            context=context,
            priority_scores=priority_scores,
            confidence=overall_confidence,
            available_actions=available_actions,
        )

        # 4. Apply policy constraints
        decision_type, priority, requires_approval = self.policy_engine.apply_policies(
            decision_type=decision_type,
            context=context,
            priority_scores=priority_scores,
            confidence=overall_confidence,
        )

        # 5. Generate reasoning
        reasoning = self._generate_reasoning(
            decision_type=decision_type,
            context=context,
            confidence=overall_confidence,
            priority_scores=priority_scores,
        )

        # 6. Calculate expected outcome
        expected_outcome = self._calculate_expected_outcome(
            decision_type=decision_type,
            context=context,
            confidence=overall_confidence,
        )

        # 7. Extract supporting evidence
        supporting_evidence = self._extract_evidence(context)

        # 8. Build the decision
        decision = BrainDecision(
            decision_type=decision_type,
            status="pending",
            priority=priority,
            source_type=source_type,
            source_id=source_id,
            source_summary=source_summary,
            confidence=overall_confidence,
            reasoning=reasoning,
            supporting_evidence=supporting_evidence,
            expected_outcome=expected_outcome,
            alternative_options=alternatives,
            priority_scores=priority_scores,
            confidence_breakdown=confidence_breakdown,
            requires_approval=requires_approval,
        )

        # 9. Store in memory
        self.memory.store_decision(decision)

        logger.info(
            "Decision made: type=%s source=%s/%s confidence=%.3f priority=%s approval=%s",
            decision_type.value, source_type, source_id[:8],
            overall_confidence, priority.value, requires_approval,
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
        Used for "what-if" analysis.
        """
        # Calculate priorities and confidence
        priority_scores = self.priority_engine.calculate(context)
        confidence_breakdown = self.confidence_calibrator.calibrate(context)
        overall_confidence = confidence_breakdown.overall_confidence

        # Determine and evaluate all possible decision types
        all_decisions: List[Dict[str, Any]] = []
        for dt in BrainDecisionType:
            sim_context = dict(context)
            sim_context["_override_decision"] = dt.value if override_decision else None
            sim_priority_scores = priority_scores

            if override_decision and dt.value == override_decision:
                decision_type = dt
            elif not override_decision:
                continue  # Only evaluate what's requested
            else:
                continue

            # Apply policies
            decision_type, priority, requires_approval = self.policy_engine.apply_policies(
                decision_type=dt,
                context=context,
                priority_scores=sim_priority_scores,
                confidence=overall_confidence,
            )

            reasoning = self._generate_reasoning(
                decision_type=dt,
                context=context,
                confidence=overall_confidence,
                priority_scores=sim_priority_scores,
            )

            expected_outcome = self._calculate_expected_outcome(
                decision_type=dt,
                context=context,
                confidence=overall_confidence,
            )

            # Generate explanation
            explanation = self.explainability.generate_explanation(
                decision_type=dt.value,
                reasoning=reasoning,
                confidence=overall_confidence,
                confidence_breakdown=confidence_breakdown,
                supporting_evidence=self._extract_evidence(context),
                alternative_options=self._generate_alternatives(
                    context, sim_priority_scores, overall_confidence, exclude=[dt],
                ),
                context=context,
            )

            all_decisions.append({
                "decision_type": dt.value,
                "confidence": round(overall_confidence, 3),
                "priority": priority.value,
                "requires_approval": requires_approval,
                "reasoning": reasoning,
                "expected_outcome": expected_outcome,
                "explanation": explanation.to_dict() if explanation else {},
                "priority_scores": sim_priority_scores.to_dict(),
                "confidence_breakdown": confidence_breakdown.to_dict(),
            })

        return {
            "source_type": source_type,
            "source_id": source_id,
            "source_summary": source_summary,
            "evaluated_decisions": all_decisions,
            "recommended_decision": self._select_decision(
                context=context,
                priority_scores=priority_scores,
                confidence=overall_confidence,
            )[0].value,
            "simulation_timestamp": datetime.now(timezone.utc).isoformat(),
        }

    # ════════════════════════════════════════════════════════════════════════
    #  Decision Selection
    # ════════════════════════════════════════════════════════════════════════

    def _select_decision(
        self,
        context: Dict[str, Any],
        priority_scores: PriorityScores,
        confidence: float,
        available_actions: Optional[List[str]] = None,
    ) -> Tuple[BrainDecisionType, List[AlternativeOption]]:
        """
        Select the best decision type based on context, priorities, and confidence.

        Uses a weighted scoring approach across multiple dimensions:
          - Risk score and severity
          - Confidence level
          - Threat actor and campaign associations
          - Business impact
          - Policy constraints
        """
        risk_score = context.get("risk_score", 0.0)
        severity = context.get("severity", "low")
        has_threat_actor = context.get("has_threat_actor", False)
        has_campaign = context.get("has_campaign", False)
        is_active_attack = context.get("is_active_attack", False)
        business_critical = context.get("business_criticality", 0.0)
        blast_radius = context.get("blast_radius", 0.0)
        global_priority = priority_scores.global_priority

        # Generate all viable alternatives
        alternatives = self._generate_alternatives(
            context, priority_scores, confidence,
            exclude=[],
        )

        # Scoring-based selection
        if is_active_attack or risk_score >= 90 or severity == "critical":
            if context.get("can_block", False):
                return BrainDecisionType.BLOCK, alternatives
            elif context.get("can_contain", False):
                return BrainDecisionType.CONTAIN, alternatives
            return BrainDecisionType.ESCALATE, alternatives

        if risk_score >= 75 and (has_threat_actor or has_campaign):
            if context.get("can_hunt", False):
                return BrainDecisionType.HUNT, alternatives
            return BrainDecisionType.INVESTIGATE, alternatives

        if risk_score >= 60 and confidence >= 0.7:
            return BrainDecisionType.INVESTIGATE, alternatives

        if risk_score >= 50 and global_priority >= 0.5:
            return BrainDecisionType.CORRELATE, alternatives

        if has_threat_actor or has_campaign:
            alternative = self._find_alternative(alternatives, BrainDecisionType.INVESTIGATE)
            if alternative and alternative.confidence >= 0.5:
                return BrainDecisionType.INVESTIGATE, alternatives

        if risk_score < 30 and confidence < 0.3:
            return BrainDecisionType.IGNORE, alternatives

        if risk_score < 20:
            return BrainDecisionType.CLOSE, alternatives

        if context.get("needs_notification", False):
            return BrainDecisionType.NOTIFY, alternatives

        if context.get("can_monitor", True):
            return BrainDecisionType.MONITOR, alternatives

        return BrainDecisionType.MONITOR, alternatives

    def _generate_alternatives(
        self,
        context: Dict[str, Any],
        priority_scores: PriorityScores,
        confidence: float,
        exclude: Optional[List[BrainDecisionType]] = None,
    ) -> List[AlternativeOption]:
        """Generate alternative decision options that were considered."""
        exclude = exclude or []
        risk_score = context.get("risk_score", 0.0)
        alternatives = []

        all_options = [
            (BrainDecisionType.INVESTIGATE, 0.7, "Full investigation to gather all evidence"),
            (BrainDecisionType.CORRELATE, 0.6, "Correlate with existing intelligence"),
            (BrainDecisionType.HUNT, 0.5, "Proactive threat hunting across infrastructure"),
            (BrainDecisionType.ESCALATE, 0.4, "Escalate to senior analyst or team lead"),
            (BrainDecisionType.CONTAIN, 0.3, "Immediate containment actions"),
            (BrainDecisionType.BLOCK, 0.3, "Block indicators across security tools"),
            (BrainDecisionType.NOTIFY, 0.8, "Notify relevant stakeholders"),
            (BrainDecisionType.MONITOR, 0.9, "Continue monitoring for changes"),
            (BrainDecisionType.IGNORE, 0.5, "No action required - low risk"),
            (BrainDecisionType.CLOSE, 0.4, "Close this investigation"),
        ]

        for dtype, alt_conf, alt_reason in all_options:
            if dtype in exclude:
                continue

            # Adjust confidence based on context
            adjusted_conf = alt_conf * min(1.0, confidence + 0.2)
            if risk_score < 30:
                adjusted_conf = alt_conf * 0.5

            outcome = f"Expected outcome: {self._calculate_expected_outcome(dtype, context, adjusted_conf)}"

            alternatives.append(AlternativeOption(
                decision_type=dtype,
                confidence=adjusted_conf,
                reasoning=f"Alternative: {alt_reason}",
                expected_outcome=outcome,
            ))

        # Sort by confidence descending
        alternatives.sort(key=lambda a: a.confidence, reverse=True)
        return alternatives[:5]

    def _find_alternative(
        self, alternatives: List[AlternativeOption], decision_type: BrainDecisionType,
    ) -> Optional[AlternativeOption]:
        """Find a specific alternative by decision type."""
        for alt in alternatives:
            if alt.decision_type == decision_type:
                return alt
        return None

    # ════════════════════════════════════════════════════════════════════════
    #  Reasoning Generation
    # ════════════════════════════════════════════════════════════════════════

    def _generate_reasoning(
        self,
        decision_type: BrainDecisionType,
        context: Dict[str, Any],
        confidence: float,
        priority_scores: PriorityScores,
    ) -> str:
        """Generate human-readable reasoning for the decision."""
        risk_score = context.get("risk_score", 0.0)
        severity = context.get("severity", "low")
        domain = context.get("domain", "")
        alert_title = context.get("title", "")
        mitigation = context.get("mitigation_confidence", 0.0)

        reasons = []
        reasons.append(f"Decision: {decision_type.value.upper()}")
        reasons.append(f"Risk Score: {risk_score:.1f}/100 | Severity: {severity}")

        if risk_score >= 75:
            reasons.append(f"High risk score ({risk_score:.1f}) requires immediate action")
        elif risk_score >= 50:
            reasons.append(f"Moderate risk score ({risk_score:.1f}) warrants investigation")
        else:
            reasons.append(f"Low risk score ({risk_score:.1f}) - routine monitoring")

        reasons.append(f"Confidence: {confidence:.1%}")
        reasons.append(f"Global Priority: {priority_scores.global_priority:.3f}")

        if domain:
            reasons.append(f"Domain: {domain}")
        if alert_title:
            reasons.append(f"Alert: {alert_title}")

        if context.get("has_threat_actor"):
            reasons.append("Known threat actor associated")
        if context.get("has_campaign"):
            reasons.append("Active campaign correlation")
        if context.get("is_active_attack"):
            reasons.append("Indicators suggest active attack in progress")
        if context.get("business_criticality", 0) > 0.7:
            reasons.append("High business criticality")

        if mitigation > 0:
            reasons.append(f"Mitigation success probability: {mitigation:.1%}")

        # Policy context
        policy_hit = context.get("_policy_hit")
        if policy_hit:
            reasons.append(f"Policy applied: {policy_hit}")

        return "\n".join(reasons)

    def _calculate_expected_outcome(
        self,
        decision_type: BrainDecisionType,
        context: Dict[str, Any],
        confidence: float,
    ) -> str:
        """Calculate the expected outcome of a decision."""
        outcomes = {
            BrainDecisionType.INVESTIGATE: (
                f"Collection of evidence, identification of root cause, "
                f"and creation of investigation case with {confidence:.0%} confidence"
            ),
            BrainDecisionType.IGNORE: (
                f"No action required. Confidence {confidence:.0%} that this is benign."
            ),
            BrainDecisionType.CORRELATE: (
                f"Cross-referencing with {context.get('ioc_count', 0)} IOCs, "
                f"campaign data, and threat intelligence"
            ),
            BrainDecisionType.ESCALATE: (
                f"Escalation to senior analyst with full evidence package. "
                f"Risk score: {context.get('risk_score', 0):.1f}"
            ),
            BrainDecisionType.HUNT: (
                f"Proactive threat hunting across {context.get('infrastructure_count', 0)} "
                f"infrastructure nodes"
            ),
            BrainDecisionType.CONTAIN: (
                f"Isolation of affected systems and prevention of lateral movement"
            ),
            BrainDecisionType.BLOCK: (
                f"Blocking indicators across all connected security tools"
            ),
            BrainDecisionType.NOTIFY: (
                f"Notification sent to {context.get('stakeholder_count', 1)} stakeholders"
            ),
            BrainDecisionType.CLOSE: (
                f"Case closed with resolution documentation"
            ),
            BrainDecisionType.MONITOR: (
                f"Continuous monitoring with periodic reassessment every "
                f"{context.get('monitor_interval_hours', 24)} hours"
            ),
            BrainDecisionType.DEFER: (
                f"Decision deferred for {context.get('defer_hours', 24)} hours "
                f"pending additional information"
            ),
        }
        return outcomes.get(decision_type, "Outcome pending further analysis")

    def _extract_evidence(self, context: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Extract supporting evidence from context."""
        evidence = []

        # Extract from various context fields
        for key in ["evidence", "iocs", "findings", "observations"]:
            items = context.get(key, [])
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict):
                        evidence.append(item)
                    elif isinstance(item, str):
                        evidence.append({"value": item, "source": key})
            elif isinstance(items, dict):
                evidence.append(items)

        # Add risk score as evidence
        if "risk_score" in context:
            evidence.append({
                "type": "risk_score",
                "value": context["risk_score"],
                "source": "risk_analysis",
            })

        # Add severity as evidence
        if "severity" in context:
            evidence.append({
                "type": "severity",
                "value": context["severity"],
                "source": "classification",
            })

        # Limit to most relevant evidence
        return evidence[:50]

    # ════════════════════════════════════════════════════════════════════════
    #  Decision Updates
    # ════════════════════════════════════════════════════════════════════════

    def update_decision(
        self,
        decision_id: str,
        status: Optional[str] = None,
        outcome: Optional[BrainDecisionOutcome] = None,
        result: Optional[Dict[str, Any]] = None,
        executed_by: Optional[str] = None,
    ) -> Optional[BrainDecision]:
        """Update an existing decision with execution results."""
        decision = self.memory.get_decision(decision_id)
        if not decision:
            logger.warning("Decision %s not found for update", decision_id[:8])
            return None

        if status:
            decision.status = status
        if outcome:
            decision.outcome = outcome
        if result:
            decision.result.update(result)
        if executed_by:
            decision.executed_by = executed_by

        decision.executed_at = datetime.now(timezone.utc).isoformat()
        decision.updated_at = datetime.now(timezone.utc).isoformat()

        self.memory.update_decision(decision)
        return decision

    def get_decision(self, decision_id: str) -> Optional[BrainDecision]:
        return self.memory.get_decision(decision_id)

    def get_decisions(
        self,
        page: int = 1,
        page_size: int = 50,
        source_type: Optional[str] = None,
        decision_type: Optional[str] = None,
    ) -> Dict[str, Any]:
        return self.memory.get_decisions_paginated(
            page=page, page_size=page_size,
            source_type=source_type, decision_type=decision_type,
        )
