"""
PhishGuard AI – AI Security Analyst Agent
===========================================
Phase 13: Main orchestrator for the Tier-2/Tier-3 SOC analyst behavior.

The AI Analyst transforms SOC events into complete, analyst-quality
investigations by orchestrating existing engines and adding new
analytical capabilities.

Pipeline:
  Collect Evidence → Correlate → Generate Hypotheses → Score Hypotheses →
  Determine Most Likely Attack → Build Attack Chain → Map MITRE ATT&CK →
  Estimate Blast Radius → Estimate Business Impact → Estimate Confidence →
  Generate Recommendations → Generate Reports → Store Learning

Every major decision includes reasoning.
Every recommendation includes confidence.
Every report is auditable.
"""

from __future__ import annotations

import logging
import time
from typing import Any, Dict, List, Optional
from datetime import datetime, timezone

from src.services.enterprise_soc.agent.ai_analyst.analyst_models import (
    AnalystReport,
    AnalystFeedback,
    AttackChain,
    AttackChainModel,
    BlastRadius,
    BusinessImpact,
    ConfidenceReport,
    Hypothesis,
    AttackNarrative,
    ReportFormat,
)
from src.services.enterprise_soc.agent.ai_analyst.analyst_memory import (
    AnalystMemory,
)
from src.services.enterprise_soc.agent.ai_analyst.hypothesis_engine import (
    HypothesisEngine,
)
from src.services.enterprise_soc.agent.ai_analyst.attack_chain_builder import (
    AttackChainBuilder,
)
from src.services.enterprise_soc.agent.ai_analyst.blast_radius_estimator import (
    BlastRadiusEstimator,
)
from src.services.enterprise_soc.agent.ai_analyst.business_impact_analyzer import (
    BusinessImpactAnalyzer,
)
from src.services.enterprise_soc.agent.ai_analyst.confidence_estimator import (
    ConfidenceEstimator,
)
from src.services.enterprise_soc.agent.ai_analyst.attack_narrative import (
    AttackNarrativeGenerator,
)
from src.services.enterprise_soc.agent.ai_analyst.report_generator import (
    ReportGenerator,
)

logger = logging.getLogger(__name__)


class AIAnalystAgent:
    """
    AI Security Analyst Agent — behaves like a Tier-2/Tier-3 SOC Analyst.

    Orchestrates existing engines (InvestigationEngine, AIReasoningEngine)
    and new analytical modules to produce complete incident analysis.

    The agent only analyzes, correlates, explains, and recommends —
    it never executes destructive operations.
    """

    def __init__(
        self,
        investigation_engine: Optional[Any] = None,
        reasoning_engine: Optional[Any] = None,
        recommendation_engine: Optional[Any] = None,
        llm_provider: Optional[Any] = None,
        memory: Optional[AnalystMemory] = None,
        event_bus: Optional[Any] = None,
    ) -> None:
        # Existing engine references
        self._investigation = investigation_engine
        self._reasoning = reasoning_engine
        self._recommendation = recommendation_engine
        self._llm = llm_provider
        self._event_bus = event_bus

        # Analyst sub-engines
        self._memory = memory or AnalystMemory()
        self._hypothesis = HypothesisEngine()
        self._attack_chain = AttackChainBuilder(
            attack_classifier=getattr(reasoning_engine, '_attack_classifier', None) if reasoning_engine else None,
        )
        self._blast_radius = BlastRadiusEstimator()
        self._business_impact = BusinessImpactAnalyzer()
        self._confidence = ConfidenceEstimator(
            llm_provider=llm_provider,
            historical_memory=self._memory,
        )
        self._narrative = AttackNarrativeGenerator()
        self._reports = ReportGenerator()

        logger.info(
            "AIAnalystAgent initialized (investigation=%s, reasoning=%s, recommendation=%s, llm=%s)",
            bool(investigation_engine),
            bool(reasoning_engine),
            bool(recommendation_engine),
            llm_provider.name if llm_provider and hasattr(llm_provider, 'is_available') and llm_provider.is_available else "none",
        )

    # ══════════════════════════════════════════════════════════════
    #  PUBLIC API
    # ══════════════════════════════════════════════════════════════

    def analyze_incident(
        self,
        event_data: Dict[str, Any],
        incident_id: str = "",
        event_id: str = "",
    ) -> AnalystReport:
        """
        Execute the full AI analyst pipeline for an incident.

        Pipeline:
          1. Collect evidence (via InvestigationEngine)
          2. Correlate evidence
          3. Generate competing hypotheses
          4. Score and rank hypotheses
          5. Determine most likely attack
          6. Build attack chain (MITRE ATT&CK)
          7. Estimate blast radius
          8. Estimate business impact
          9. Estimate confidence
          10. Generate recommendations
          11. Generate narrative
          12. Generate reports
          13. Store learning

        Args:
            event_data: Event data with domain, ioc_value, alert_id, etc.
            incident_id: Optional incident identifier
            event_id: Optional event identifier

        Returns:
            Complete AnalystReport with all analysis
        """
        start_time = time.time()

        logger.info("AI Analyst starting analysis for incident %s", incident_id or event_id[:8] if event_id else "N/A")

        # Step 1: Collect evidence via InvestigationEngine
        investigation_report = self._run_investigation(event_data, event_id)
        if not investigation_report:
            return self._empty_report(incident_id, event_id, "Investigation engine unavailable")

        # Step 2-4: Generate and score hypotheses
        hypotheses = self._hypothesis.generate_hypotheses(investigation_report)

        # Step 5: Determine most likely attack
        top_hypothesis = HypothesisEngine.get_top_hypothesis(hypotheses)

        # Step 6: Build attack chain
        attack_chain = self._attack_chain.build_mitre_attack_chain(investigation_report)

        # Step 7: Map MITRE ATT&CK (also done in attack chain builder)
        # Already included in attack chain stages

        # Step 8: Estimate blast radius
        blast_radius = self._blast_radius.estimate(investigation_report)

        # Step 9: Estimate business impact
        business_impact = self._business_impact.analyze(investigation_report)

        # Step 10: Estimate confidence
        confidence_report = self._confidence.estimate(investigation_report)

        # Step 11: Generate recommendations
        recommendations = self._generate_recommendations(
            investigation_report, attack_chain, top_hypothesis,
        )

        # Step 12: Generate narrative
        narrative = self._narrative.generate(investigation_report)

        # Step 13: Build executive summary
        executive_summary = self._build_executive_summary(
            investigation_report, top_hypothesis, attack_chain, business_impact,
        )

        # Step 14: Build analyst notes
        analyst_notes = self._build_analyst_notes(
            investigation_report, hypotheses, confidence_report,
        )

        # Step 15: Assemble report
        risk_level = "critical" if investigation_report.risk_score >= 90 else \
                     "high" if investigation_report.risk_score >= 70 else \
                     "medium" if investigation_report.risk_score >= 40 else "low"

        report = AnalystReport(
            investigation_id=investigation_report.investigation_id,
            incident_id=incident_id,
            event_id=event_id or investigation_report.event_id,
            attack_chain=attack_chain,
            hypotheses=hypotheses,
            blast_radius=blast_radius,
            business_impact=business_impact,
            confidence_report=confidence_report,
            narrative=narrative,
            recommendations=recommendations,
            executive_summary=executive_summary,
            analyst_notes=analyst_notes,
            root_cause_summary=(
                investigation_report.root_cause.root_cause.value.replace("_", " ").title()
                if investigation_report.root_cause else "Unknown"
            ),
            risk_score=investigation_report.risk_score,
            risk_level=risk_level,
            overall_confidence=confidence_report.overall_confidence,
            processing_time_ms=(time.time() - start_time) * 1000,
            llm_used=bool(self._llm and hasattr(self._llm, 'is_available') and self._llm.is_available),
        )

        # Step 16: Store in learning memory
        self._memory.store_report(report)

        # Step 17: Publish event if event bus available
        self._publish_analyst_event("ANALYSIS_COMPLETED", report)

        elapsed = (time.time() - start_time) * 1000
        logger.info(
            "AI Analyst analysis complete: event=%s risk=%.0f confidence=%.1f%% time=%.0fms llm=%s",
            event_id[:8] if event_id else "N/A",
            report.risk_score, report.overall_confidence * 100, elapsed,
            report.llm_used,
        )

        return report

    # ══════════════════════════════════════════════════════════════
    #  REPORT / SUMMARY / CHAIN / IMPACT ACCESSORS
    # ══════════════════════════════════════════════════════════════

    def generate_report(
        self,
        investigation_id: str,
        fmt: ReportFormat = ReportFormat.STRUCTURED,
    ) -> Any:
        """Generate a complete report for an investigation."""
        report = self._memory.get_report_by_investigation_id(investigation_id) if hasattr(self._memory, 'get_report_by_investigation_id') else None
        if not report:
            # Try looking up by report_id
            for r in self._memory._reports.values():
                if r.investigation_id == investigation_id:
                    report = r
                    break
        if not report:
            return {"error": f"Investigation {investigation_id} not found"}

        return self._reports.generate_executive_report(report, fmt)

    def generate_summary(
        self,
        investigation_id: str,
    ) -> Dict[str, Any]:
        """Generate an executive summary for an investigation."""
        report = self._get_report(investigation_id)
        if not report:
            return {"error": f"Investigation {investigation_id} not found"}

        return {
            "investigation_id": investigation_id,
            "report_id": report.report_id,
            "executive_summary": report.executive_summary,
            "risk_score": report.risk_score,
            "risk_level": report.risk_level,
            "overall_confidence": report.overall_confidence,
            "root_cause": report.root_cause_summary,
            "top_hypothesis": report.hypotheses[0].to_dict() if report.hypotheses else None,
            "business_impact_severity": report.business_impact.overall_severity.value if report.business_impact else "unknown",
            "blast_radius_score": report.blast_radius.exposure_score if report.blast_radius else 0,
            "recommendation_count": len(report.recommendations),
            "generated_at": report.created_at,
        }

    def generate_attack_chain(
        self,
        investigation_id: str,
    ) -> Optional[Dict[str, Any]]:
        """Get the MITRE ATT&CK attack chain for an investigation."""
        report = self._get_report(investigation_id)
        if not report or not report.attack_chain:
            return None
        return report.attack_chain.to_dict()

    def generate_attack_narrative(
        self,
        investigation_id: str,
    ) -> Optional[Dict[str, Any]]:
        """Get the attack narrative for an investigation."""
        report = self._get_report(investigation_id)
        if not report or not report.narrative:
            return None
        return report.narrative.to_dict()

    def estimate_business_impact(
        self,
        investigation_id: str,
    ) -> Optional[Dict[str, Any]]:
        """Get the business impact assessment for an investigation."""
        report = self._get_report(investigation_id)
        if not report or not report.business_impact:
            return None
        return report.business_impact.to_dict()

    def estimate_blast_radius(
        self,
        investigation_id: str,
    ) -> Optional[Dict[str, Any]]:
        """Get the blast radius assessment for an investigation."""
        report = self._get_report(investigation_id)
        if not report or not report.blast_radius:
            return None
        return report.blast_radius.to_dict()

    def generate_recommendations(
        self,
        investigation_id: str,
    ) -> List[Dict[str, Any]]:
        """Get recommendations for an investigation."""
        report = self._get_report(investigation_id)
        if not report:
            return []
        return report.recommendations

    def provide_feedback(
        self,
        investigation_id: str,
        analyst: str,
        rating: int = 0,
        comments: str = "",
        hypothesis_confirmed: bool = False,
        action_taken: str = "",
    ) -> bool:
        """Provide feedback on an analysis."""
        feedback = AnalystFeedback(
            investigation_id=investigation_id,
            analyst=analyst,
            rating=rating,
            comments=comments,
            hypothesis_confirmed=hypothesis_confirmed,
            action_taken=action_taken,
        )
        self._memory.store_feedback(feedback)
        logger.info("Feedback stored: investigation=%s rating=%d", investigation_id, rating)
        return True

    def get_analyst_status(self) -> Dict[str, Any]:
        """Get status of the AI Analyst."""
        stats = self._memory.get_pattern_statistics() if hasattr(self._memory, 'get_pattern_statistics') else {}
        return {
            "analyst_version": "1.0.0",
            "total_analyses": stats.get("total_reports", 0),
            "total_feedback": stats.get("total_feedback", 0),
            "llm_available": bool(self._llm and hasattr(self._llm, 'is_available') and self._llm.is_available),
            "patterns_learned": sum(stats.get("patterns", {}).values()) if stats.get("patterns") else 0,
        }

    # ══════════════════════════════════════════════════════════════
    #  INTERNAL PIPELINE METHODS
    # ══════════════════════════════════════════════════════════════

    def _run_investigation(
        self,
        event_data: Dict[str, Any],
        event_id: str = "",
    ) -> Optional[Any]:
        """Run the investigation pipeline via InvestigationEngine."""
        if not self._investigation:
            logger.warning("Investigation engine not available — cannot collect evidence")
            return None

        try:
            from src.services.enterprise_soc.agent.agent_models import (
                AgentDecision, AgentPriority, AgentAction,
            )

            # Build a basic AgentDecision from event data
            priority_str = event_data.get("priority", "medium").lower()
            try:
                priority = AgentPriority(priority_str)
            except ValueError:
                priority = AgentPriority.MEDIUM

            decision = AgentDecision(
                event_id=event_id or event_data.get("_event_id", ""),
                event_type=event_data.get("event_type", event_data.get("_event_type", "manual")),
                priority=priority,
                risk_score=float(event_data.get("risk_score", event_data.get("score", 50))),
                confidence=float(event_data.get("confidence", 0.6)),
                reasoning="AI Analyst triggered investigation",
                recommended_action=AgentAction.AUTO_INVESTIGATE,
            )

            # Run investigation
            report = self._investigation.investigate(
                decision=decision,
                event_data=event_data,
            )
            return report

        except Exception as e:
            logger.error("Investigation pipeline failed: %s", e)
            return None

    def _generate_recommendations(
        self,
        investigation_report: Any,
        attack_chain: Optional[AttackChain],
        top_hypothesis: Optional[Hypothesis],
    ) -> List[Dict[str, Any]]:
        """Generate prioritized recommendations for the incident."""
        recs: List[Dict[str, Any]] = []

        # Try using the RecommendationEngine first
        if self._recommendation:
            try:
                reasonings = self._recommendation.generate(investigation_report)
                for r in reasonings:
                    rec = r.to_dict() if hasattr(r, 'to_dict') else r if isinstance(r, dict) else {}
                    if rec:
                        recs.append(rec)
            except Exception as e:
                logger.debug("Recommendation engine failed: %s", e)

        # Fallback: generate recommendations based on analysis
        if not recs:
            recs = self._build_fallback_recommendations(
                investigation_report, attack_chain, top_hypothesis,
            )

        return recs

    def _build_fallback_recommendations(
        self,
        report: Any,
        attack_chain: Optional[AttackChain],
        hypothesis: Optional[Hypothesis],
    ) -> List[Dict[str, Any]]:
        """Build fallback recommendations from analysis data."""
        recs: List[Dict[str, Any]] = []

        risk = report.risk_score if hasattr(report, 'risk_score') else 50

        if risk >= 90:
            recs.append({
                "action": "Initiate formal incident response process — critical threat detected",
                "priority": "immediate",
                "category": "remediate",
                "reasoning": f"Critical risk score ({risk:.0f}/100) requires immediate response",
            })
        if risk >= 70:
            recs.append({
                "action": "Block all associated domains and IPs at network perimeter",
                "priority": "immediate",
                "category": "block",
                "reasoning": "High-confidence threat indicators identified",
            })
        if attack_chain and attack_chain.stages:
            recs.append({
                "action": f"Investigate {attack_chain.initial_access_vector} — primary attack vector identified",
                "priority": "high",
                "category": "investigate",
                "reasoning": "Understanding the initial vector helps prevent future attacks",
            })
        if hypothesis:
            recs.append({
                "action": f"Prioritize investigation of {hypothesis.title} hypothesis ({hypothesis.confidence:.0%} confidence)",
                "priority": "high",
                "category": "investigate",
                "reasoning": hypothesis.reasoning[:200],
            })

        recs.append({
            "action": "Document all findings in investigation case",
            "priority": "medium",
            "category": "document",
            "reasoning": "Thorough documentation supports audit and compliance",
        })

        return recs

    def _build_executive_summary(
        self,
        report: Any,
        hypothesis: Optional[Hypothesis],
        attack_chain: Optional[AttackChain],
        business_impact: Optional[BusinessImpact],
    ) -> str:
        """Build an executive-level summary of the analysis."""
        parts: List[str] = []

        root_cause_label = (
            report.root_cause.root_cause.value.replace("_", " ").title()
            if report.root_cause else "Unknown Activity"
        )

        parts.append(
            f"The AI Security Analyst has completed an investigation of "
            f"{'the detected incident' if not report.event_id else report.event_id[:8]}."
        )

        parts.append(
            f"The investigation identified {root_cause_label} "
            f"with a risk score of {report.risk_score:.0f}/100 "
            f"and overall confidence of {max(report.confidence, 0.5):.0%}."
        )

        if hypothesis:
            parts.append(
                f"The leading hypothesis is {hypothesis.title} "
                f"({hypothesis.confidence:.0%} confidence)."
            )

        if attack_chain:
            observed = sum(1 for s in attack_chain.stages if s.is_observed)
            parts.append(
                f"The attack chain spans {len(attack_chain.stages)} MITRE ATT&CK stages, "
                f"with {observed} stages confirmed by evidence."
            )

        if business_impact and business_impact.overall_severity.value != "none":
            parts.append(
                f"Business impact assessment: {business_impact.overall_severity.value.upper()} severity "
                f"with estimated financial impact between "
                f"${business_impact.financial_impact['estimated_loss_low']:,} and "
                f"${business_impact.financial_impact['estimated_loss_high']:,}."
            )

        parts.append("Immediate analyst review and recommended actions should be prioritized.")

        return " ".join(parts)

    def _build_analyst_notes(
        self,
        report: Any,
        hypotheses: List[Hypothesis],
        confidence_report: ConfidenceReport,
    ) -> str:
        """Build detailed analyst notes from the analysis."""
        parts: List[str] = []

        parts.append(f"=== AI ANALYST INVESTIGATION NOTES ===")
        parts.append(f"")
        parts.append(f"Investigation ID: {report.investigation_id if hasattr(report, 'investigation_id') else 'N/A'}")
        parts.append(f"Event ID: {report.event_id if hasattr(report, 'event_id') else 'N/A'}")
        parts.append(f"Risk Score: {report.risk_score:.0f}/100")
        parts.append(f"Confidence: {confidence_report.overall_confidence:.1%}")
        parts.append(f"")

        parts.append("--- Hypothesis Ranking ---")
        for i, h in enumerate(hypotheses, 1):
            parts.append(f"{i}. {h.title} — {h.confidence:.1%} ({h.status.value})")
            parts.append(f"   Reasoning: {h.reasoning[:200]}")
        parts.append(f"")

        if confidence_report.factors:
            parts.append("--- Confidence Factors ---")
            for f in confidence_report.factors:
                parts.append(f"  • {f.name}: {f.score:.0%} (weight: {f.weight:.0%})")
                parts.append(f"    {f.explanation}")

        if confidence_report.limitations:
            parts.append(f"")
            parts.append("--- Limitations ---")
            for lim in confidence_report.limitations:
                parts.append(f"  • {lim}")

        if confidence_report.missing_evidence:
            parts.append(f"")
            parts.append("--- Missing Evidence ---")
            for m in confidence_report.missing_evidence:
                parts.append(f"  • {m}")

        return "\n".join(parts)

    def _publish_analyst_event(
        self, event_name: str, report: AnalystReport,
    ) -> None:
        """Publish an analyst analysis event to the EventBus."""
        if not self._event_bus:
            return
        try:
            self._event_bus.publish(
                event_name,
                source="ai_analyst",
                data={
                    "report_id": report.report_id,
                    "investigation_id": report.investigation_id,
                    "risk_score": report.risk_score,
                    "confidence": report.overall_confidence,
                    "hypothesis_count": len(report.hypotheses),
                    "recommendation_count": len(report.recommendations),
                },
            )
        except Exception as e:
            logger.debug("Failed to publish analyst event: %s", e)

    def _get_report(self, investigation_id: str) -> Optional[AnalystReport]:
        """Get a stored report by investigation ID."""
        for report in self._memory._reports.values():
            if report.investigation_id == investigation_id:
                return report
        return None

    @staticmethod
    def _empty_report(
        incident_id: str, event_id: str, reason: str,
    ) -> AnalystReport:
        """Create an empty report when analysis cannot be completed."""
        return AnalystReport(
            investigation_id=incident_id,
            incident_id=incident_id,
            event_id=event_id,
            executive_summary=f"Analysis could not be completed: {reason}",
            analyst_notes=f"AI Analyst encountered an error: {reason}",
        )
