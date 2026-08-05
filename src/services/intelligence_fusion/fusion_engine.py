"""
PhishGuard AI – Fusion Engine
===============================
Main orchestrator for the Intelligence Fusion Engine.

Ties together:
  1. Evidence Graph       - Builds graph from collector outputs
  2. Evidence Linker      - Links related evidence
  3. Contradiction Detector - Detects contradictions
  4. Confidence Propagator - Propagates confidence
  5. Evidence Weighting   - Computes dynamic weights
  6. Risk Reasoner        - Identifies risks
  7. Trust Reasoner       - Classifies signals
  8. Decision Explainer   - Generates explanations
  9. Quality Engine V2    - Evaluates quality
  10. Fusion API          - Exposes graph APIs
  11. Reasoning Report    - Generates reports

Usage:
    engine = FusionEngine()
    result = engine.analyze(url="https://example.com", evidence_blocks=[...])
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.services.intelligence_fusion.evidence_graph import (
    EvidenceGraph,
    EvidenceNode,
    EvidenceType,
    RelationshipType,
)
from src.services.intelligence_fusion.evidence_linker import EvidenceLinker
from src.services.intelligence_fusion.contradiction_detector import (
    ContradictionDetector,
    Contradiction,
)
from src.services.intelligence_fusion.confidence_propagator import ConfidencePropagator
from src.services.intelligence_fusion.evidence_weighting import EvidenceWeighting
from src.services.intelligence_fusion.risk_reasoner import RiskReasoner, Risk, RiskChain
from src.services.intelligence_fusion.trust_reasoner import TrustReasoner, Signal
from src.services.intelligence_fusion.decision_explainer import DecisionExplainer
from src.services.intelligence_fusion.quality_engine_v2 import QualityEngineV2
from src.services.intelligence_fusion.fusion_api import FusionAPI
from src.services.intelligence_fusion.reasoning_report import ReasoningReport

logger = logging.getLogger(__name__)


class FusionEngine:
    """
    Main Intelligence Fusion Engine orchestrator.

    Processes evidence from all collectors through a pipeline of
    reasoning modules to produce a unified, explainable trust decision.

    The pipeline:
      Evidence Blocks → Evidence Graph → Evidence Linking →
      Contradiction Detection → Confidence Propagation →
      Evidence Weighting → Risk Reasoning → Trust Reasoning →
      Decision Explanation → Quality Evaluation → Reasoning Report
    """

    def __init__(self) -> None:
        self.linker = EvidenceLinker()
        self.contradiction_detector = ContradictionDetector()
        self.confidence_propagator = ConfidencePropagator()
        self.weighting = EvidenceWeighting()
        self.risk_reasoner = RiskReasoner()
        self.trust_reasoner = TrustReasoner()
        self.explainer = DecisionExplainer()
        self.quality_engine = QualityEngineV2()
        self.api = FusionAPI()
        self.report_generator = ReasoningReport()

    def analyze(
        self,
        url: str = "",
        domain: str = "",
        evidence_blocks: Optional[List[Dict[str, Any]]] = None,
        collector_outputs: Optional[Dict[str, Any]] = None,
        existing_graph: Optional[EvidenceGraph] = None,
    ) -> Dict[str, Any]:
        """
        Run the full fusion pipeline on evidence.

        Args:
            url: The URL being analyzed
            domain: The domain being analyzed
            evidence_blocks: List of normalized evidence dicts from V2 collectors
            collector_outputs: Raw collector outputs (from WebsiteAnalysisService)
            existing_graph: An already-built evidence graph (skip graph building)

        Returns:
            Complete fusion result with all analyses
        """
        # Step 1: Build or use existing evidence graph
        graph = existing_graph or EvidenceGraph(url=url, domain=domain)

        if evidence_blocks and not existing_graph:
            self._build_graph(graph, evidence_blocks, collector_outputs or {})

        # Step 2: Link related evidence
        link_count = self.linker.link_all(graph)
        logger.debug("Evidence linking created %d edges", link_count)

        # Step 3: Detect contradictions
        contradictions = self.contradiction_detector.detect_all(graph)
        logger.debug("Contradiction detection found %d issues", len(contradictions))

        # Step 4: Propagate confidence
        adjusted_confidences = self.confidence_propagator.propagate(graph)
        logger.debug("Confidence propagation adjusted %d nodes",
                     len(adjusted_confidences))

        # Step 5: Compute dynamic weights
        weights = self.weighting.compute_weights(graph)
        logger.debug("Dynamic weights computed for %d categories", len(weights))

        # Step 6: Analyze risks
        risk_analysis = self.risk_reasoner.analyze(graph)
        logger.debug("Risk analysis: %d primary, %d secondary, %d chains",
                     len(risk_analysis["primary_risks"]),
                     len(risk_analysis["secondary_risks"]),
                     len(risk_analysis["risk_chains"]))

        # Step 7: Reason about trust
        trust_reasoning = self.trust_reasoner.reason(graph)
        logger.debug("Trust reasoning: %d total signals",
                     len(trust_reasoning["signals"]))

        # Step 8: Compute trust score from signals
        trust_score = self._compute_trust_score(
            trust_reasoning["signals"], weights
        )

        # Step 9: Generate explanation
        explanation = self.explainer.explain(graph, trust_score)

        # Step 10: Evaluate quality
        quality = self.quality_engine.evaluate(graph)

        # Step 11: Generate reasoning report
        all_risks = (
            risk_analysis["primary_risks"] + risk_analysis["secondary_risks"]
        )
        report = self.report_generator.generate(
            graph=graph,
            trust_score=trust_score,
            contradictions=contradictions,
            risks=all_risks,
            risk_chains=risk_analysis["risk_chains"],
            signals=trust_reasoning["signals"],
            weights=weights,
        )

        # Step 12: Build API graphs
        api_graphs = self.api.get_all_graphs(
            graph=graph,
            contradictions=contradictions,
            adjusted_confidences=adjusted_confidences,
            primary_risks=risk_analysis["primary_risks"],
            risk_chains=risk_analysis["risk_chains"],
        )

        return {
            "trust_score": trust_score,
            "evidence_graph": graph.to_dict(),
            "visualization": graph.to_visualization(),
            "api_graphs": api_graphs,
            "contradictions": [self._contradiction_to_dict(c) for c in contradictions],
            "confidence_propagation": adjusted_confidences,
            "dynamic_weights": weights,
            "risk_analysis": risk_analysis,
            "trust_reasoning": trust_reasoning,
            "explanation": explanation,
            "quality_report": quality,
            "reasoning_report": report,
            "pipeline_metadata": {
                "evidence_count": graph.node_count(),
                "relationship_count": graph.edge_count(),
                "collectors_used": graph.get_collectors_used(),
                "contradictions_found": len(contradictions),
                "risks_identified": len(all_risks),
            },
        }

    def _build_graph(
        self,
        graph: EvidenceGraph,
        evidence_blocks: List[Dict[str, Any]],
        collector_outputs: Dict[str, Any],
    ) -> None:
        """Build the evidence graph from collector outputs."""
        for block in evidence_blocks:
            if not isinstance(block, dict):
                continue

            node = EvidenceNode(
                collector=block.get("source", "unknown"),
                evidence_type=self._map_type(block.get("source", "")),
                value=block.get("score", 0),
                confidence=block.get("confidence", 50) / 100.0,
                quality=block.get("quality", 50) / 100.0,
                severity="positive" if block.get("success", True) else "negative",
                timestamp=block.get("timestamp", datetime.now(timezone.utc).isoformat()),
                source=block.get("source", "unknown"),
                category=self._map_category(block.get("source", "")),
                description=block.get("reason", block.get("source", "Unknown evidence")),
                metadata={
                    "errors": block.get("errors", []),
                    "warnings": block.get("warnings", []),
                    "execution_time_ms": block.get("execution_time_ms", 0),
                    **block.get("raw_evidence", {}),
                },
            )
            graph.add_node(node)

    @staticmethod
    def _map_type(source: str) -> EvidenceType:
        """Map a collector name to an EvidenceType."""
        mapping = {
            "whois": EvidenceType.WHOIS, "whois_v2": EvidenceType.WHOIS,
            "ssl": EvidenceType.SSL, "ssl_v2": EvidenceType.SSL,
            "dns": EvidenceType.DNS, "dns_v2": EvidenceType.DNS,
            "http": EvidenceType.HTTP, "http_v2": EvidenceType.HTTP,
            "security_headers_v2": EvidenceType.SECURITY,
            "threat_intel": EvidenceType.THREAT_INTEL,
            "popularity": EvidenceType.POPULARITY,
            "popularity_v2": EvidenceType.POPULARITY,
            "business": EvidenceType.BUSINESS,
            "business_v2": EvidenceType.BUSINESS,
            "privacy": EvidenceType.PRIVACY,
            "shopping": EvidenceType.SHOPPING,
            "reviews": EvidenceType.REVIEWS,
            "hosting": EvidenceType.HOSTING,
            "technology": EvidenceType.TECHNOLOGY,
            "brand": EvidenceType.BRAND,
            "contact": EvidenceType.CONTACT,
            "ml_ensemble": EvidenceType.AI_PREDICTION,
        }
        base = source.split("_v2")[0].split("_v")[0]
        return mapping.get(source, mapping.get(base, EvidenceType.UNKNOWN))

    @staticmethod
    def _map_category(source: str) -> str:
        """Map a collector name to a trust category."""
        mapping = {
            "whois": "technical", "whois_v2": "technical",
            "ssl": "technical", "ssl_v2": "technical",
            "dns": "technical", "dns_v2": "technical",
            "http": "technical", "http_v2": "technical",
            "security_headers_v2": "technical",
            "threat_intel": "threat_intelligence",
            "popularity": "popularity", "popularity_v2": "popularity",
            "business": "business", "business_v2": "business",
            "privacy": "privacy",
            "shopping": "shopping",
            "reviews": "community",
            "hosting": "technical",
            "technology": "technical",
            "brand": "business",
            "contact": "business",
            "ml_ensemble": "ai_prediction",
        }
        base = source.split("_v2")[0].split("_v")[0]
        return mapping.get(source, mapping.get(base, "technical"))

    @staticmethod
    def _compute_trust_score(signals: List[Signal],
                              weights: Dict[str, float]) -> int:
        """Compute a final trust score from signals and weights."""
        if not signals:
            return 50  # Neutral default

        # Group signals by category
        from collections import defaultdict
        category_signals: Dict[str, List[Signal]] = defaultdict(list)
        for s in signals:
            cat = "technical"  # Default category
            if "whois" in s.collector or "ssl" in s.collector or "dns" in s.collector:
                cat = "technical"
            elif "threat" in s.collector:
                cat = "threat_intelligence"
            elif "popularity" in s.collector:
                cat = "popularity"
            elif "business" in s.collector:
                cat = "business"
            elif "privacy" in s.collector:
                cat = "privacy"
            elif "shopping" in s.collector:
                cat = "shopping"
            elif "community" in s.collector or "review" in s.collector:
                cat = "community"
            elif "ml" in s.collector or "ensemble" in s.collector:
                cat = "ai_prediction"
            category_signals[cat].append(s)

        # Score each category
        category_scores = {}
        for cat, sigs in category_signals.items():
            if not sigs:
                category_scores[cat] = 50
                continue
            # Average confidence, adjusted for positive/negative
            pos = sum(s.confidence * 100 for s in sigs if s.type == "positive")
            neg = sum((1 - s.confidence) * 100 for s in sigs if s.type == "negative")
            neutral = len([s for s in sigs if s.type == "neutral"]) * 50
            total = len(sigs)
            category_scores[cat] = (pos + neg + neutral) / max(total, 1)

        # Weighted average
        score = 0
        total_weight = 0
        for cat, cat_score in category_scores.items():
            w = weights.get(cat, 0.1)
            score += cat_score * w
            total_weight += w

        score = score / max(total_weight, 0.01) if total_weight > 0 else 50
        return max(0, min(100, int(score)))

    @staticmethod
    def _contradiction_to_dict(c: Contradiction) -> Dict[str, Any]:
        return {
            "type": c.type.value,
            "severity": c.severity,
            "description": c.description,
            "evidence_ids": c.evidence_ids,
            "explanation": c.explanation,
            "recommendation": c.recommendation,
        }
