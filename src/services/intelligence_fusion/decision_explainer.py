"""
PhishGuard AI – Decision Explainer
====================================
Generates human-readable, explainable reasoning for trust decisions.

Unlike simple additive scoring (WHOIS=10 + SSL=20 = Trust=30),
the explanation engine produces narrative reasoning that explains
WHY a trust score was assigned.

Example output:
  "The website demonstrates long-term operational stability supported
   by a 12-year registration history, a valid EV certificate, consistent
   business identity, and strong independent popularity indicators.
   Minor concerns include WHOIS privacy and limited transparency
   regarding hosting."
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

logger = logging.getLogger(__name__)


class DecisionExplainer:
    """
    Generates human-readable explanations for trust decisions.

    The explanation focuses on:
      - Why trusted (positive signals)
      - Why suspicious (negative signals)
      - What's missing (unknown signals)
      - Key contradictions
      - Overall confidence
    """

    def explain(self, graph: EvidenceGraph, trust_score: int) -> Dict[str, str]:
        """
        Generate a complete decision explanation.

        Args:
            graph: The evidence graph
            trust_score: The final trust score (0-100)

        Returns:
            Dict with executive_summary, why_trusted, why_suspicious,
            most_important_evidence, and decision_confidence
        """
        positive_nodes = graph.get_positive_nodes()
        negative_nodes = graph.get_negative_nodes()

        return {
            "executive_summary": self._executive_summary(
                trust_score, positive_nodes, negative_nodes, graph
            ),
            "why_trusted": self._why_trusted(positive_nodes),
            "why_suspicious": self._why_suspicious(negative_nodes),
            "most_important_evidence": self._most_important_evidence(graph),
            "strongest_contradiction": self._strongest_contradiction(graph),
            "evidence_confidence": self._evidence_confidence(graph),
            "reasoning_chain": self._reasoning_chain(graph, trust_score),
            "alternative_interpretations": self._alternative_interpretations(
                trust_score, graph
            ),
        }

    def _executive_summary(
        self,
        trust_score: int,
        positive: List[EvidenceNode],
        negative: List[EvidenceNode],
        graph: EvidenceGraph,
    ) -> str:
        """Generate the executive summary."""
        pos_count = len(positive)
        neg_count = len(negative)
        contradictions = graph.contradiction_count()

        if trust_score >= 80 and neg_count == 0:
            return (
                f"The website demonstrates strong trustworthiness with "
                f"{pos_count} positive signals and no warning indicators. "
                f"All collected evidence supports the website's legitimacy."
            )
        elif trust_score >= 60 and neg_count <= 2:
            return (
                f"The website shows generally positive characteristics with "
                f"{pos_count} positive signals outweighing {neg_count} minor "
                f"concerns. {contradictions} contradictions were noted but "
                f"do not significantly impact the overall assessment."
            )
        elif trust_score < 40 or neg_count > pos_count:
            return (
                f"The website raises significant concerns with "
                f"{neg_count} warning signals versus {pos_count} positive "
                f"indicators. The evidence strongly suggests elevated risk."
            )
        else:
            return (
                f"The website presents a mixed profile with "
                f"{pos_count} positive and {neg_count} negative signals. "
                f"{contradictions} contradictions in the evidence suggest "
                f"the need for additional investigation."
            )

    def _why_trusted(self, positive: List[EvidenceNode]) -> str:
        """Explain why the website is trusted."""
        if not positive:
            return "No positive trust signals were identified."

        parts = []
        strong_positive = [n for n in positive if n.confidence >= 0.8][:3]

        if strong_positive:
            reasons = []
            for n in strong_positive:
                if "SSL" in n.collector.upper():
                    reasons.append("a valid SSL/TLS certificate")
                elif "WHOIS" in n.collector.upper():
                    reasons.append("long-term domain registration history")
                elif "POPULARITY" in n.collector.upper():
                    reasons.append("strong independent popularity indicators")
                elif "BUSINESS" in n.collector.upper():
                    reasons.append("verified business identity")
                elif "DNS" in n.collector.upper():
                    reasons.append("properly configured DNS records")
                else:
                    reasons.append(n.description[:40].lower())

            if len(reasons) == 1:
                parts.append(f"The website demonstrates trust through {reasons[0]}.")
            elif len(reasons) == 2:
                parts.append(f"The website demonstrates trust through {reasons[0]} and {reasons[1]}.")
            else:
                parts.append(
                    f"The website demonstrates trust through {', '.join(reasons[:-1])}, "
                    f"and {reasons[-1]}."
                )

        remaining = [n for n in positive if n.confidence < 0.8]
        if remaining:
            parts.append(
                f"Additional positive signals include "
                f"{' and '.join(n.description[:40].lower() for n in remaining[:2])}."
            )

        return " ".join(parts)

    def _why_suspicious(self, negative: List[EvidenceNode]) -> str:
        """Explain why the website is suspicious."""
        if not negative:
            return "No suspicious signals were detected."

        parts = []
        for n in negative[:3]:
            if "threat" in n.collector.lower() or n.severity == "negative":
                parts.append(n.description[:80])

        if parts:
            return "Concerns include: " + "; ".join(parts) + "."
        return "Suspicious signals were detected in the collected evidence."

    def _most_important_evidence(self, graph: EvidenceGraph) -> str:
        """Identify the single most important piece of evidence."""
        all_nodes = list(graph.nodes.values())
        if not all_nodes:
            return "No evidence was collected."

        # Highest confidence evidence with supporting relationships
        scored = []
        for n in all_nodes:
            support = len(n.relationships.get("confirms", [])) + len(n.relationships.get("corroborates", []))
            score = n.confidence * (1 + support * 0.1)
            scored.append((score, n))

        scored.sort(key=lambda x: x[0], reverse=True)
        top = scored[0][1]

        return (
            f"The most important evidence is from {top.collector}: "
            f"'{top.description[:80]}' with {top.confidence:.0%} confidence "
            f"and {len(top.relationships.get('confirms', []))} corroborating sources."
        )

    def _strongest_contradiction(self, graph: EvidenceGraph) -> str:
        """Identify the strongest contradiction in the evidence."""
        contradictions = graph.get_edges(RelationshipType.CONTRADICTS)
        if not contradictions:
            return "No contradictions were found in the evidence."

        strongest = max(contradictions, key=lambda e: e.weight)
        source = graph.get_node(strongest.source_id)
        target = graph.get_node(strongest.target_id)

        if source and target:
            return (
                f"The strongest contradiction is between '{source.description[:50]}' "
                f"({source.collector}) and '{target.description[:50]}' "
                f"({target.collector}). {strongest.explanation}"
            )
        return f"A contradiction was detected: {strongest.explanation}"

    def _evidence_confidence(self, graph: EvidenceGraph) -> str:
        """Summarize overall evidence confidence."""
        confidences = [n.confidence for n in graph.nodes.values()]
        if not confidences:
            return "No evidence to assess confidence."

        avg = sum(confidences) / len(confidences)
        high = sum(1 for c in confidences if c >= 0.8)

        if avg >= 0.8:
            return f"High confidence ({high} pieces of evidence with strong corroboration)."
        elif avg >= 0.5:
            return f"Moderate confidence with {high} well-supported evidence items."
        else:
            return (
                f"Low confidence due to limited evidence or contradictory findings."
            )

    def _reasoning_chain(self, graph: EvidenceGraph, trust_score: int) -> str:
        """Generate the chain of reasoning that led to the trust decision."""
        nodes = list(graph.nodes.values())
        if not nodes:
            return "No evidence was available for reasoning."

        # Build reasoning chain based on evidence types
        chain_parts = []

        # 1. Infrastructure assessment
        ssl = graph.get_nodes_by_type(EvidenceType.SSL)
        if ssl:
            ssl_node = ssl[0]
            chain_parts.append(
                f"Infrastructure: {ssl_node.description[:60]} "
                f"(confidence: {ssl_node.confidence:.0%})"
            )

        # 2. Identity assessment
        whois = graph.get_nodes_by_type(EvidenceType.WHOIS)
        if whois:
            w = whois[0]
            chain_parts.append(
                f"Identity: {w.description[:60]} "
                f"(confidence: {w.confidence:.0%})"
            )

        # 3. External validation
        ti = graph.get_nodes_by_type(EvidenceType.THREAT_INTEL)
        if ti:
            t = ti[0]
            chain_parts.append(
                f"Threat intelligence: {t.description[:60]} "
                f"(confidence: {t.confidence:.0%})"
            )

        if chain_parts:
            return "Reasoning chain:\\n" + "\\n".join(f"  - {p}" for p in chain_parts)
        return "Reasoning based on collected evidence."

    def _alternative_interpretations(self, trust_score: int,
                                      graph: EvidenceGraph) -> str:
        """Discuss alternative interpretations of the evidence."""
        contradictions = graph.contradiction_count()

        if contradictions > 0:
            return (
                f"The presence of {contradictions} contradictions means the evidence "
                f"can be interpreted differently. Positive signals could indicate a "
                f"legitimate website that has been compromised, while negative signals "
                f"could be false positives from over-sensitive threat detection."
            )
        elif trust_score < 40:
            return (
                "The evidence consistently points to elevated risk. "
                "However, new or niche websites may show similar patterns "
                "to malicious sites due to limited web presence."
            )
        elif trust_score > 80:
            return (
                "The evidence consistently supports trustworthiness. "
                "No alternative interpretations are strongly supported "
                "by the available evidence."
            )
        else:
            return (
                "The mixed evidence allows for multiple interpretations. "
                "Additional investigation may clarify the website's "
                "true nature."
            )

    def generate_report(self, graph: EvidenceGraph, trust_score: int) -> Dict[str, Any]:
        """
        Generate a complete decision explanation report.

        This is the main entry point for the DecisionExplainer.

        Args:
            graph: The evidence graph
            trust_score: The final trust score (0-100)

        Returns:
            Complete explanation report dict
        """
        return self.explain(graph, trust_score)
