"""
PhishGuard AI – Reasoning Report
==================================
Generates a complete reasoning report for a single analysis.

Report includes:
  - Why trusted (positive evidence summary)
  - Why suspicious (negative evidence summary)
  - Most important evidence (highest impact)
  - Strongest contradiction (biggest conflict)
  - Evidence confidence (overall confidence assessment)
  - Reasoning chain (step-by-step reasoning)
  - Decision confidence (confidence in the final decision)
  - Alternative interpretations (what else could explain the evidence)
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.services.intelligence_fusion.evidence_graph import (
    EvidenceGraph,
    EvidenceNode,
    EvidenceType,
    RelationshipType,
)
from src.services.intelligence_fusion.contradiction_detector import (
    Contradiction,
    ContradictionType,
)
from src.services.intelligence_fusion.risk_reasoner import Risk, RiskChain
from src.services.intelligence_fusion.trust_reasoner import Signal

logger = logging.getLogger(__name__)


class ReasoningReport:
    """
    Generates comprehensive, human-readable reasoning reports.

    Combines outputs from all IFE modules into a single,
    structured report that answers:
      - Should I trust this website?
      - Why should I trust (or not trust) it?
      - What is the most important evidence?
      - Are there any contradictions?
      - How confident is this assessment?
    """

    def generate(
        self,
        graph: EvidenceGraph,
        trust_score: int,
        contradictions: List[Contradiction],
        risks: List[Risk],
        risk_chains: List[RiskChain],
        signals: List[Signal],
        weights: Dict[str, float],
    ) -> Dict[str, Any]:
        """
        Generate a complete reasoning report.

        Args:
            graph: The evidence graph
            trust_score: Final trust score (0-100)
            contradictions: Detected contradictions
            risks: Identified risks
            risk_chains: Risk chains
            signals: Classified trust signals
            weights: Dynamic evidence weights

        Returns:
            Complete reasoning report dict
        """
        positive_signals = [s for s in signals if s.type == "positive"]
        negative_signals = [s for s in signals if s.type == "negative"]
        unknown_signals = [s for s in signals if s.type == "unknown"]

        return {
            "report_metadata": {
                "url": graph.url,
                "domain": graph.domain,
                "timestamp": graph.created_at,
                "evidence_count": graph.node_count(),
                "collectors_used": graph.get_collectors_used(),
            },
            "why_trusted": self._why_trusted(positive_signals, trust_score),
            "why_suspicious": self._why_suspicious(negative_signals, trust_score),
            "most_important_evidence": self._most_important_evidence(graph),
            "strongest_contradiction": self._strongest_contradiction(contradictions, graph),
            "evidence_confidence": self._evidence_confidence(graph),
            "reasoning_chain": self._reasoning_chain(graph, trust_score, signals),
            "decision_confidence": self._decision_confidence(graph, contradictions, trust_score),
            "alternative_interpretations": self._alternative_interpretations(
                trust_score, contradictions, risk_chains
            ),
            "evidence_weighting": {
                "weights": {k: round(v, 3) for k, v in weights.items()},
                "explanation": self._weight_explanation(weights),
            },
            "signal_summary": {
                "positive": len(positive_signals),
                "negative": len(negative_signals),
                "unknown": len(unknown_signals),
                "total": len(signals),
            },
            "risk_summary": {
                "total": len(risks),
                "critical": sum(1 for r in risks if r.severity == "critical"),
                "high": sum(1 for r in risks if r.severity == "high"),
                "medium": sum(1 for r in risks if r.severity == "medium"),
                "chains": len(risk_chains),
            },
            "contradiction_summary": {
                "total": len(contradictions),
                "critical": sum(1 for c in contradictions if c.severity == "critical"),
                "high": sum(1 for c in contradictions if c.severity == "high"),
            },
            "recommendation": self._recommendation(trust_score, risks),
        }

    def _why_trusted(self, positive_signals: List[Signal],
                      trust_score: int) -> str:
        """Explain why the website is trusted."""
        if not positive_signals:
            return "No positive trust signals were identified."

        # Sort by confidence
        top = sorted(positive_signals, key=lambda s: s.confidence, reverse=True)[:3]

        reasons = []
        for s in top:
            if s.explanation:
                reasons.append(s.explanation[:120])

        if reasons:
            return "Trust is supported by: " + " ".join(reasons[:3])
        return f"Based on {len(positive_signals)} positive trust signals."

    def _why_suspicious(self, negative_signals: List[Signal],
                         trust_score: int) -> str:
        """Explain why the website is suspicious."""
        if not negative_signals:
            return "No suspicious signals were detected."

        top = sorted(negative_signals, key=lambda s: s.confidence, reverse=True)[:3]
        reasons = []
        for s in top:
            if s.explanation:
                reasons.append(s.explanation[:100])

        if reasons:
            return "Suspicious indicators: " + "; ".join(reasons[:3])
        return f"Based on {len(negative_signals)} negative trust signals."

    def _most_important_evidence(self, graph: EvidenceGraph) -> Dict[str, Any]:
        """Identify the single most important piece of evidence."""
        if not graph.nodes:
            return {"description": "No evidence collected", "confidence": 0}

        # Score nodes by confidence * relationships
        scored = []
        for n in graph.nodes.values():
            importance = n.confidence
            importance += 0.05 * len(n.relationships.get("confirms", []))
            importance += 0.03 * len(n.relationships.get("corroborates", []))
            scored.append((importance, n))

        scored.sort(key=lambda x: x[0], reverse=True)
        top = scored[0][1]

        return {
            "collector": top.collector,
            "description": top.description[:120],
            "confidence": top.confidence,
            "severity": top.severity,
            "importance_score": round(scored[0][0], 3),
            "why_important": (
                f"This evidence has the highest impact because it comes from "
                f"'{top.collector}' with {top.confidence:.0%} confidence and "
                f"is corroborated by {len(top.relationships.get('confirms', []))} "
                f"other evidence items."
            ),
        }

    def _strongest_contradiction(self, contradictions: List[Contradiction],
                                   graph: EvidenceGraph) -> Optional[Dict[str, Any]]:
        """Identify the strongest contradiction."""
        if not contradictions:
            return None

        severities = {"critical": 5, "high": 4, "medium": 3, "low": 2}
        strongest = max(contradictions,
                        key=lambda c: severities.get(c.severity, 0))

        return {
            "type": strongest.type.value,
            "severity": strongest.severity,
            "description": strongest.description,
            "explanation": strongest.explanation,
            "recommendation": strongest.recommendation,
        }

    def _evidence_confidence(self, graph: EvidenceGraph) -> Dict[str, Any]:
        """Assess overall evidence confidence."""
        confidences = [n.confidence for n in graph.nodes.values()]
        if not confidences:
            return {"level": "none", "score": 0}

        avg = sum(confidences) / len(confidences)
        high_count = sum(1 for c in confidences if c >= 0.8)
        low_count = sum(1 for c in confidences if c < 0.5)

        if avg >= 0.8:
            level = "high"
        elif avg >= 0.5:
            level = "moderate"
        else:
            level = "low"

        return {
            "level": level,
            "average_confidence": round(avg, 3),
            "high_confidence_items": high_count,
            "low_confidence_items": low_count,
            "total_items": len(confidences),
        }

    def _reasoning_chain(self, graph: EvidenceGraph, trust_score: int,
                          signals: List[Signal]) -> List[Dict[str, Any]]:
        """Build a step-by-step reasoning chain."""
        chain = []

        # Step 1: Infrastructure
        ssl_nodes = graph.get_nodes_by_type(EvidenceType.SSL)
        if ssl_nodes:
            s = ssl_nodes[0]
            chain.append({
                "step": 1,
                "area": "Infrastructure & Security",
                "finding": s.description[:80],
                "confidence": s.confidence,
                "impact": "positive" if s.severity == "positive" else "negative",
            })

        # Step 2: Identity
        whois_nodes = graph.get_nodes_by_type(EvidenceType.WHOIS)
        if whois_nodes:
            w = whois_nodes[0]
            chain.append({
                "step": 2,
                "area": "Domain Identity",
                "finding": w.description[:80],
                "confidence": w.confidence,
                "impact": "positive" if w.severity == "positive" else "negative",
            })

        # Step 3: External validation
        ti_nodes = graph.get_nodes_by_type(EvidenceType.THREAT_INTEL)
        if ti_nodes:
            t = ti_nodes[0]
            chain.append({
                "step": 3,
                "area": "External Validation",
                "finding": t.description[:80],
                "confidence": t.confidence,
                "impact": "positive" if t.severity == "positive" else "negative",
            })

        # Step 4: Business verification
        bus_nodes = graph.get_nodes_by_type(EvidenceType.BUSINESS)
        if bus_nodes:
            b = bus_nodes[0]
            chain.append({
                "step": 4,
                "area": "Business Verification",
                "finding": b.description[:80],
                "confidence": b.confidence,
                "impact": "positive" if b.severity == "positive" else "negative",
            })

        # Step 5: Overall
        chain.append({
            "step": 5,
            "area": "Overall Assessment",
            "finding": f"Trust score: {trust_score}/100",
            "confidence": sum(s.confidence for s in signals) / max(len(signals), 1),
            "impact": "positive" if trust_score >= 50 else "negative",
        })

        return chain

    def _decision_confidence(self, graph: EvidenceGraph,
                              contradictions: List[Contradiction],
                              trust_score: int) -> Dict[str, Any]:
        """Assess confidence in the final decision."""
        factors = {
            "evidence_count": graph.node_count(),
            "contradiction_count": len(contradictions),
            "collector_count": len(graph.get_collectors_used()),
            "trust_score": trust_score,
        }

        # Confidence decreases with contradictions, increases with evidence
        base = min(graph.node_count() / 20, 1.0)  # Max at 20+ evidence items
        contradiction_penalty = min(len(contradictions) * 0.15, 0.6)
        collector_bonus = min(len(graph.get_collectors_used()) * 0.05, 0.2)

        confidence = base - contradiction_penalty + collector_bonus
        confidence = max(0.0, min(1.0, confidence))

        if confidence >= 0.8:
            level = "high"
        elif confidence >= 0.5:
            level = "moderate"
        else:
            level = "low"

        return {
            "level": level,
            "score": round(confidence, 3),
            "factors": factors,
        }

    def _alternative_interpretations(
        self,
        trust_score: int,
        contradictions: List[Contradiction],
        risk_chains: List[RiskChain],
    ) -> List[str]:
        """Generate alternative interpretations of the evidence."""
        alternatives = []

        if contradictions:
            alternatives.append(
                "The contradictions in the evidence suggest that the website "
                "may be a compromised legitimate site rather than purpose-built "
                "malicious infrastructure."
            )

        if trust_score < 40:
            alternatives.append(
                "Low trust scores can also occur for legitimate but new or "
                "niche websites that lack established web presence."
            )

        if trust_score > 80 and len(contradictions) == 0:
            alternatives.append(
                "The evidence consistently supports trustworthiness with no "
                "contradictions. Deception is unlikely."
            )

        if not alternatives:
            alternatives.append(
                "The evidence supports the current assessment. No strong "
                "alternative interpretations are indicated."
            )

        return alternatives

    @staticmethod
    def _weight_explanation(weights: Dict[str, float]) -> str:
        """Explain how evidence weights were determined."""
        top = sorted(weights.items(), key=lambda x: x[1], reverse=True)[:3]
        return (
            f"The trust score is most influenced by "
            f"{', '.join(f'{k} ({v:.0%})' for k, v in top)}."
        )

    @staticmethod
    def _recommendation(trust_score: int, risks: List[Risk]) -> str:
        """Generate a final recommendation."""
        critical_risks = [r for r in risks if r.severity == "critical"]

        if critical_risks:
            return (
                "WARNING: Critical risks detected. Do not visit this website. "
                "Threat intelligence sources have independently verified "
                "malicious activity."
            )
        elif trust_score < 40:
            return (
                "CAUTION: Elevated risk level. Exercise caution when interacting "
                "with this website. Avoid submitting personal or financial information."
            )
        elif trust_score < 70:
            return (
                "MODERATE RISK: The website shows mixed signals. Verify through "
                "independent channels before trusting with sensitive information."
            )
        else:
            return (
                "SAFE: The website demonstrates strong trustworthiness. "
                "All evidence supports the website's legitimacy."
            )
