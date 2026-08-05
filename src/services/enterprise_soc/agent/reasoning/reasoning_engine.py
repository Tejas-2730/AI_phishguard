"""
PhishGuard AI – AI Reasoning Engine
=====================================
Phase 12.3: Main orchestrator for AI-powered security reasoning.

Takes an InvestigationReport and produces a SecurityReasoningReport
with threat analysis, MITRE ATT&CK classification, multi-level
explanations, and prioritized recommendations.

Pipeline: InvestigationReport → ThreatAnalyzer → AttackClassifier →
          ExplanationGenerator → RecommendationEngine → SecurityReasoningReport

Architecture:
  - All components have rule-based analysis (always available)
  - LLM enhancement is optional via LLMProvider abstraction
  - No destructive actions — only analyze, explain, and recommend
"""

from __future__ import annotations

import logging
import time
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.reasoning.reasoning_models import (
    AttackClassification,
    Recommendation,
    SecurityReasoningReport,
    ThreatAnalysis,
)
from src.services.enterprise_soc.agent.reasoning.reasoning_memory import (
    ReasoningMemory,
)
from src.services.enterprise_soc.agent.reasoning.threat_analyzer import (
    ThreatAnalyzer,
)
from src.services.enterprise_soc.agent.reasoning.attack_classifier import (
    AttackClassifier,
)
from src.services.enterprise_soc.agent.reasoning.explanation_generator import (
    ExplanationGenerator,
)
from src.services.enterprise_soc.agent.reasoning.recommendation_engine import (
    RecommendationEngine,
)
from src.services.enterprise_soc.agent.reasoning.llm_provider import (
    LLMProvider,
    create_llm_provider,
)
from src.services.enterprise_soc.agent.investigation.investigation_models import (
    InvestigationReport,
)

logger = logging.getLogger(__name__)


class AIReasoningEngine:
    """
    AI Reasoning Engine — produces comprehensive security reasoning.

    Transforms an InvestigationReport into a SecurityReasoningReport with:
      - Threat analysis (category, severity, goal, complexity, assets)
      - Attack classification (MITRE ATT&CK techniques and tactics)
      - Multi-level explanations (executive, technical, analyst)
      - Prioritized recommendations (immediate, investigation, long-term)

    The engine only analyzes, explains, and recommends — it never
    executes destructive operations.
    """

    def __init__(
        self,
        llm_provider: Optional[LLMProvider] = None,
        memory: Optional[ReasoningMemory] = None,
    ) -> None:
        self._llm = llm_provider or create_llm_provider()
        self._memory = memory or ReasoningMemory()

        # Sub-engines
        self._threat_analyzer = ThreatAnalyzer(llm_provider=self._llm)
        self._attack_classifier = AttackClassifier(llm_provider=self._llm)
        self._explanation_generator = ExplanationGenerator(llm_provider=self._llm)
        self._recommendation_engine = RecommendationEngine()

        logger.info(
            "AIReasoningEngine initialized (LLM: %s, available: %s)",
            self._llm.name, self._llm.is_available,
        )

    # ══════════════════════════════════════════════════════════════
    #  MAIN REASONING PIPELINE
    # ══════════════════════════════════════════════════════════════

    def reason(
        self,
        report: InvestigationReport,
    ) -> SecurityReasoningReport:
        """
        Execute the full AI reasoning pipeline for an investigation report.

        Pipeline:
          1. Threat analysis (category, severity, goal, complexity, assets)
          2. Attack classification (MITRE ATT&CK techniques)
          3. Explanation generation (executive, technical, analyst)
          4. Recommendation generation (immediate, investigation, long-term)
          5. Assemble and store SecurityReasoningReport

        Args:
            report: Completed investigation report from Phase 12.2

        Returns:
            SecurityReasoningReport with all AI analysis
        """
        start_time = time.time()

        logger.info(
            "Starting AI reasoning for investigation %s",
            report.investigation_id[:8],
        )

        # Step 1: Threat analysis
        threat_analysis = self._threat_analyzer.analyze(report)

        # Step 2: Attack classification
        attack_classification = self._attack_classifier.classify(report)

        # Step 3: Explanation generation
        explanation = self._explanation_generator.generate(
            report, threat_analysis,
        )

        # Step 4: Recommendation generation
        recommendations = self._recommendation_engine.generate(report)

        # Step 5: Assemble report
        reasoning_report = SecurityReasoningReport(
            investigation_id=report.investigation_id,
            threat_analysis=threat_analysis,
            attack_classification=attack_classification,
            explanation=explanation,
            recommendations=recommendations,
            confidence=self._calculate_overall_confidence(
                threat_analysis, attack_classification, explanation,
            ),
            llm_used=self._llm.is_available and self._llm.name != "fallback",
            llm_provider=self._llm.name,
            reasoning=self._build_global_reasoning(
                threat_analysis, attack_classification,
            ),
            evidence_summary=[ev.summary for ev in report.evidence[:5]],
        )

        # Step 6: Calculate execution time
        elapsed = (time.time() - start_time) * 1000
        reasoning_report.execution_time_ms = elapsed

        # Step 7: Store the report
        self._memory.store_reasoning(reasoning_report)

        logger.info(
            "AI reasoning completed: %s confidence=%.2f techniques=%d "
            "recommendations=%d time=%.0fms llm=%s",
            reasoning_report.reasoning_id[:8],
            reasoning_report.confidence,
            len(attack_classification.techniques) if attack_classification else 0,
            len(recommendations),
            elapsed,
            self._llm.name,
        )

        return reasoning_report

    # ══════════════════════════════════════════════════════════════
    #  CONFIDENCE FUSION
    # ══════════════════════════════════════════════════════════════

    def _calculate_overall_confidence(
        self,
        threat_analysis: ThreatAnalysis,
        attack_classification: AttackClassification,
        explanation: Any,
    ) -> float:
        """Calculate overall confidence from all analysis components."""
        confidences = [
            threat_analysis.confidence,
            attack_classification.confidence,
            explanation.confidence if hasattr(explanation, 'confidence') else 0.0,
        ]
        return sum(confidences) / len(confidences)

    # ══════════════════════════════════════════════════════════════
    #  GLOBAL REASONING
    # ══════════════════════════════════════════════════════════════

    def _build_global_reasoning(
        self,
        threat_analysis: ThreatAnalysis,
        attack_classification: AttackClassification,
    ) -> str:
        """Build a global reasoning string for the report."""
        parts = [
            f"AI reasoning completed across {self._llm.name} provider.",
        ]

        if threat_analysis:
            parts.append(
                f"Threat analysis: {threat_analysis.attack_category} "
                f"(severity: {threat_analysis.severity}, "
                f"complexity: {threat_analysis.attack_complexity.value})."
            )

        if attack_classification:
            parts.append(
                f"Attack classification: {attack_classification.category.value.replace('_', ' ').title()} "
                f"with {len(attack_classification.techniques)} MITRE ATT&CK techniques identified."
            )

        return " | ".join(parts)

    # ══════════════════════════════════════════════════════════════
    #  DELEGATED ACCESS
    # ══════════════════════════════════════════════════════════════

    def get_reasoning(self, reasoning_id: str) -> Optional[SecurityReasoningReport]:
        """Get a stored reasoning report."""
        return self._memory.get_reasoning(reasoning_id)

    def get_reasoning_by_investigation(
        self, investigation_id: str,
    ) -> Optional[SecurityReasoningReport]:
        """Get reasoning report for an investigation."""
        return self._memory.get_reasoning_by_investigation(investigation_id)

    def find_similar_attacks(
        self, attack_category: str = "", hours_back: int = 720,
    ) -> List[Dict[str, Any]]:
        """Find similar attack patterns from past reasoning."""
        return self._memory.find_similar_attacks(
            attack_category=attack_category, hours_back=hours_back,
        )

    def get_recommendations(self, reasoning_id: str) -> List[Dict[str, Any]]:
        """Get recommendations for a reasoning report."""
        return self._memory.get_recommendations(reasoning_id)

    def update_recommendation_status(
        self, recommendation_id: str, status: str,
    ) -> bool:
        """Update recommendation status."""
        return self._memory.update_recommendation_status(
            recommendation_id, status,
        )

    def close(self) -> None:
        """Clean up resources."""
        self._memory.close()
