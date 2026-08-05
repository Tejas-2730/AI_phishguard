"""
PhishGuard AI – Risk Reasoner
===============================
Produces structured risk analysis including primary risks,
secondary risks, risk chains, root causes, and evidence paths.

Not simple additive scoring — actual reasoning about risk.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from collections import defaultdict

from src.services.intelligence_fusion.evidence_graph import (
    EvidenceGraph,
    EvidenceNode,
    EvidenceType,
    RelationshipType,
)

logger = logging.getLogger(__name__)


@dataclass
class Risk:
    """A single identified risk with supporting evidence."""
    title: str
    severity: str  # "critical", "high", "medium", "low"
    category: str  # "phishing", "malware", "deception", "infrastructure", "privacy"
    description: str
    supporting_evidence: List[str] = field(default_factory=list)
    contradicting_evidence: List[str] = field(default_factory=list)
    root_cause: str = ""
    recommendation: str = ""


@dataclass
class RiskChain:
    """A chain of risks showing how threats compound."""
    risks: List[Risk] = field(default_factory=list)
    chain_description: str = ""
    overall_severity: str = "low"

    def add_risk(self, risk: Risk) -> None:
        self.risks.append(risk)
        severities = {"critical": 5, "high": 4, "medium": 3, "low": 2}
        avg_sev = sum(severities.get(r.severity, 2) for r in self.risks) / max(len(self.risks), 1)
        self.overall_severity = {5: "critical", 4: "high", 3: "medium", 2: "low"}.get(
            round(avg_sev), "low"
        )


class RiskReasoner:
    """
    Analyzes the evidence graph to identify and explain risks.

    Produces:
      - Primary Risks (high/critical severity)
      - Secondary Risks (medium/low severity)
      - Risk Chains (how risks compound)
      - Root Causes (underlying issues)
    """

    def analyze(self, graph: EvidenceGraph) -> Dict[str, Any]:
        """
        Perform complete risk analysis on the evidence graph.

        Args:
            graph: The evidence graph to analyze

        Returns:
            Dict with primary_risks, secondary_risks, risk_chains,
            root_causes, evidence_paths
        """
        all_risks = self._identify_risks(graph)
        primary = [r for r in all_risks if r.severity in ("critical", "high")]
        secondary = [r for r in all_risks if r.severity in ("medium", "low")]

        risk_chains = self._build_risk_chains(all_risks, graph)
        root_causes = self._identify_root_causes(all_risks, graph)
        evidence_paths = self._build_evidence_paths(graph)

        return {
            "primary_risks": [self._risk_to_dict(r) for r in primary],
            "secondary_risks": [self._risk_to_dict(r) for r in secondary],
            "risk_chains": [self._chain_to_dict(c) for c in risk_chains],
            "root_causes": root_causes,
            "evidence_paths": evidence_paths,
            "risk_summary": self._summarize_risks(all_risks, risk_chains),
        }

    def _identify_risks(self, graph: EvidenceGraph) -> List[Risk]:
        """Identify all risks from the evidence graph."""
        risks: List[Risk] = []

        # Risk: Blacklist presence
        for node in graph.get_nodes_by_type(EvidenceType.THREAT_INTEL):
            if node.severity == "negative":
                supporting = [n.id for n in graph.get_nodes_by_type(EvidenceType.THREAT_INTEL)]
                contradicting = [n.id for n in graph.get_positive_nodes()[:3]]
                risks.append(Risk(
                    title=f"Threat intelligence flagged: {node.description[:60]}",
                    severity="critical",
                    category="phishing",
                    description=node.description,
                    supporting_evidence=supporting,
                    contradicting_evidence=contradicting,
                    root_cause="Website flagged by external threat intelligence sources",
                    recommendation="Do not visit this URL. Threat intelligence sources "
                                   "have independently verified malicious activity.",
                ))
                break

        # Risk: Invalid SSL
        for node in graph.get_nodes_by_type(EvidenceType.SSL):
            if node.severity == "negative":
                risks.append(Risk(
                    title="Invalid or missing SSL certificate",
                    severity="high",
                    category="infrastructure",
                    description=node.description,
                    supporting_evidence=[node.id],
                    root_cause="SSL/TLS certificate validation failed",
                    recommendation="Do not submit sensitive information. The connection "
                                   "is not properly encrypted.",
                ))
                break

        # Risk: New domain + hidden WHOIS
        for node in graph.get_nodes_by_type(EvidenceType.WHOIS):
            if isinstance(node.metadata, dict):
                age = node.metadata.get("domain_age_days", 0) or 0
                hidden = node.metadata.get("owner_hidden", False)
                if isinstance(age, (int, float)) and 0 < age < 90 and hidden:
                    risks.append(Risk(
                        title="Very new domain with hidden WHOIS",
                        severity="high",
                        category="deception",
                        description=f"Domain is only {int(age)} days old with hidden owner details",
                        supporting_evidence=[node.id],
                        root_cause=f"Domain registered {int(age)} days ago with privacy protection",
                        recommendation="New domains with hidden ownership are a common "
                                       "pattern for phishing and scam websites.",
                    ))
                break

        # Risk: No privacy policy
        for node in graph.get_nodes_by_type(EvidenceType.PRIVACY):
            if node.severity == "negative":
                risks.append(Risk(
                    title="Privacy policy not found",
                    severity="medium",
                    category="privacy",
                    description="Website does not have a published privacy policy",
                    supporting_evidence=[node.id],
                    root_cause="No privacy policy detected on the website",
                    recommendation="Be cautious about providing personal information.",
                ))
                break

        # Risk: Phishing signal cluster
        contradictions = graph.get_edges(RelationshipType.CONTRADICTS)
        if len(contradictions) >= 2:
            risks.append(Risk(
                title="Multiple contradictory signals detected",
                severity="medium",
                category="deception",
                description=f"{len(contradictions)} contradictions found in evidence",
                supporting_evidence=[e.source_id for e in contradictions[:5]],
                root_cause="Evidence inconsistencies suggest possible deception",
                recommendation="Review the contradiction analysis for detailed findings.",
            ))

        return risks

    def _build_risk_chains(self, risks: List[Risk], graph: EvidenceGraph) -> List[RiskChain]:
        """Build chains showing how risks compound."""
        chains = []

        # Chain: SSL -> Phishing (SSL issues enable phishing)
        ssl_risks = [r for r in risks if r.category == "infrastructure"]
        phishing_risks = [r for r in risks if r.category == "phishing"]
        if ssl_risks and phishing_risks:
            chain = RiskChain()
            for r in ssl_risks + phishing_risks:
                chain.add_risk(r)
            chain.chain_description = (
                "Infrastructure weaknesses (SSL) combined with threat intelligence "
                "flags indicate a sophisticated phishing operation."
            )
            chains.append(chain)

        # Chain: Deception -> Privacy
        deception = [r for r in risks if r.category == "deception"]
        privacy = [r for r in risks if r.category == "privacy"]
        if deception and privacy:
            chain = RiskChain()
            for r in deception + privacy:
                chain.add_risk(r)
            chain.chain_description = (
                "Deceptive domain registration practices combined with "
                "privacy concerns suggest possible scam operations."
            )
            chains.append(chain)

        return chains

    def _identify_root_causes(self, risks: List[Risk], graph: EvidenceGraph) -> List[Dict[str, Any]]:
        """Identify underlying root causes from risk analysis."""
        causes: Dict[str, List[str]] = defaultdict(list)

        for risk in risks:
            cause = risk.root_cause
            if cause:
                causes[cause].append(risk.title)

        return [
            {
                "root_cause": cause,
                "evidence": titles,
                "risk_count": len(titles),
            }
            for cause, titles in causes.items()
        ]

    def _build_evidence_paths(self, graph: EvidenceGraph) -> List[Dict[str, Any]]:
        """Build evidence paths showing how conclusions are reached."""
        paths = []
        for rel_type in [RelationshipType.SUPPORTS, RelationshipType.CONTRADICTS]:
            edges = graph.get_edges(rel_type)
            if edges:
                for edge in edges[:5]:  # Limit to top 5 per type
                    source = graph.get_node(edge.source_id)
                    target = graph.get_node(edge.target_id)
                    if source and target:
                        paths.append({
                            "from_collector": source.collector,
                            "from_description": source.description[:80],
                            "to_collector": target.collector,
                            "to_description": target.description[:80],
                            "relationship": rel_type.value,
                            "explanation": edge.explanation,
                        })
        return paths

    @staticmethod
    def _risk_to_dict(risk: Risk) -> Dict[str, Any]:
        return {
            "title": risk.title,
            "severity": risk.severity,
            "category": risk.category,
            "description": risk.description,
            "supporting_evidence_count": len(risk.supporting_evidence),
            "contradicting_evidence_count": len(risk.contradicting_evidence),
            "root_cause": risk.root_cause,
            "recommendation": risk.recommendation,
        }

    @staticmethod
    def _chain_to_dict(chain: RiskChain) -> Dict[str, Any]:
        return {
            "risk_count": len(chain.risks),
            "overall_severity": chain.overall_severity,
            "chain_description": chain.chain_description,
            "risks": [r.title for r in chain.risks],
        }

    @staticmethod
    def _summarize_risks(risks: List[Risk], chains: List[RiskChain]) -> Dict[str, Any]:
        return {
            "total_risks": len(risks),
            "critical_count": sum(1 for r in risks if r.severity == "critical"),
            "high_count": sum(1 for r in risks if r.severity == "high"),
            "medium_count": sum(1 for r in risks if r.severity == "medium"),
            "low_count": sum(1 for r in risks if r.severity == "low"),
            "risk_chains": len(chains),
            "highest_chain_severity": max(
                (c.overall_severity for c in chains),
                key=lambda s: {"critical": 5, "high": 4, "medium": 3, "low": 2}.get(s, 0),
                default="low",
            ),
        }
