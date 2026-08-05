"""
PhishGuard AI – Contradiction Detector
========================================
Automatically detects contradictions between evidence items.

Contradictions detected:
  - Business claims USA, server located Russia (geo mismatch)
  - Certificate org empty, business claims Fortune 500 (org mismatch)
  - WHOIS privacy enabled, claims government website
  - High trust score, multiple blacklist hits
  - Domain age 2 days, claims popularity extremely high
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional

from src.services.intelligence_fusion.evidence_graph import (
    EvidenceGraph,
    EvidenceNode,
    RelationshipType,
    EvidenceType,
)

logger = logging.getLogger(__name__)


class ContradictionType(str, Enum):
    GEO_MISMATCH = "geo_mismatch"                       # Claims country A, hosted in country B
    ORG_MISMATCH = "org_mismatch"                       # Empty cert org vs claims large business
    WHOIS_PRIVACY_GOVERNMENT = "whois_privacy_government" # Hidden WHOIS + government claim
    AGE_POPULARITY_PARADOX = "age_popularity_paradox"    # Very new domain + high popularity
    TRUST_BLACKLIST_PARADOX = "trust_blacklist_paradox"  # High trust + blacklist hits
    SSL_MISMATCH = "ssl_mismatch"                       # Claims HTTPS but SSL invalid
    BUSINESS_CONTENT_MISMATCH = "business_content_mismatch" # Claims big company, amateur site
    PHISHING_SIGNAL_CLUSTER = "phishing_signal_cluster"  # Multiple weak phishing signals combine
    REPUTATION_AGE_MISMATCH = "reputation_age_mismatch" # High reputation but very new domain


@dataclass
class Contradiction:
    """A detected contradiction between two or more evidence items."""
    type: ContradictionType
    severity: str  # "critical", "high", "medium", "low"
    description: str
    evidence_ids: List[str]
    explanation: str
    recommendation: str


class ContradictionDetector:
    """
    Detects contradictions across all evidence in the graph.

    Each contradiction is scored for severity and explained
    in human-readable terms.
    """

    def detect_all(self, graph: EvidenceGraph) -> List[Contradiction]:
        """
        Run all contradiction detection strategies.

        Args:
            graph: The evidence graph to analyze

        Returns:
            List of detected contradictions
        """
        contradictions: List[Contradiction] = []
        contradictions.extend(self._detect_geo_mismatch(graph))
        contradictions.extend(self._detect_org_mismatch(graph))
        contradictions.extend(self._detect_age_popularity_paradox(graph))
        contradictions.extend(self._detect_trust_blacklist_paradox(graph))
        contradictions.extend(self._detect_whois_privacy_government(graph))
        contradictions.extend(self._detect_phishing_cluster(graph))

        # Add contradictions as edges in the graph
        for c in contradictions:
            for i in range(len(c.evidence_ids)):
                for j in range(i + 1, len(c.evidence_ids)):
                    graph.add_edge(
                        c.evidence_ids[i], c.evidence_ids[j],
                        RelationshipType.CONTRADICTS,
                        weight=self._severity_to_weight(c.severity),
                        explanation=c.description,
                    )

        return contradictions

    def _detect_geo_mismatch(self, graph: EvidenceGraph) -> List[Contradiction]:
        """Detect geographic contradictions."""

        # Find business country claim
        business_country = self._extract_country_from_nodes(
            graph.get_nodes_by_type(EvidenceType.BUSINESS)
        )
        # Find hosting country
        hosting_country = self._extract_country_from_nodes(
            graph.get_nodes_by_type(EvidenceType.HOSTING)
        )
        # Find WHOIS country
        whois_country = self._extract_country_from_nodes(
            graph.get_nodes_by_type(EvidenceType.WHOIS)
        )

        found = []
        if business_country and hosting_country and business_country != hosting_country:
            evidence_ids = [n.id for n in graph.get_nodes_by_type(EvidenceType.BUSINESS)]
            evidence_ids += [n.id for n in graph.get_nodes_by_type(EvidenceType.HOSTING)]
            found.append(Contradiction(
                type=ContradictionType.GEO_MISMATCH,
                severity="high",
                description=f"Business claims {business_country} but server is in {hosting_country}",
                evidence_ids=evidence_ids,
                explanation=f"The business claims to be based in {business_country}, "
                           f"but the server is physically located in {hosting_country}. "
                           f"This geographic discrepancy is unusual for legitimate businesses.",
                recommendation="Verify business registration in the claimed country "
                               f"and investigate why servers are in {hosting_country}.",
            ))

        if whois_country and hosting_country and whois_country != hosting_country:
            pass  # Less concerning, skip for now

        return found

    def _detect_org_mismatch(self, graph: EvidenceGraph) -> List[Contradiction]:
        """Detect organization identity contradictions."""
        results = []
        ssl_nodes = graph.get_nodes_by_type(EvidenceType.SSL)
        business_nodes = graph.get_nodes_by_type(EvidenceType.BUSINESS)

        ssl_org_present = any(
            isinstance(n.metadata, dict) and n.metadata.get("organization")
            for n in ssl_nodes
        )
        business_claims_big = any(
            isinstance(n.metadata, dict) and n.metadata.get("is_fortune_500")
            for n in business_nodes
        )

        if not ssl_org_present and business_claims_big:
            evidence_ids = [n.id for n in ssl_nodes] + [n.id for n in business_nodes]
            results.append(Contradiction(
                type=ContradictionType.ORG_MISMATCH,
                severity="medium",
                description="Business claims large enterprise but SSL has no organization",
                evidence_ids=evidence_ids,
                explanation="The SSL certificate has no organization field, which is "
                           "unusual for a legitimate enterprise. Most large companies "
                           "use EV or OV certificates that include their organization name.",
                recommendation="Investigate the discrepancy between claimed business "
                               "size and SSL certificate details.",
            ))

        return results

    def _detect_age_popularity_paradox(self, graph: EvidenceGraph) -> List[Contradiction]:
        """Detect contradictions between domain age and popularity."""
        results = []

        whois_nodes = graph.get_nodes_by_type(EvidenceType.WHOIS)
        pop_nodes = graph.get_nodes_by_type(EvidenceType.POPULARITY)

        domain_age = None
        for n in whois_nodes:
            if isinstance(n.metadata, dict):
                domain_age = n.metadata.get("domain_age_days") or n.metadata.get("age_days")

        popularity_score = None
        for n in pop_nodes:
            popularity_score = n.confidence * 100 if n.severity == "positive" else 0

        if domain_age is not None and domain_age < 90 and popularity_score and popularity_score > 80:
            evidence_ids = [n.id for n in whois_nodes] + [n.id for n in pop_nodes]
            results.append(Contradiction(
                type=ContradictionType.AGE_POPULARITY_PARADOX,
                severity="high",
                description=f"Domain only {domain_age} days old but has very high popularity ({popularity_score:.0f}/100)",
                evidence_ids=evidence_ids,
                explanation=f"A domain registered only {domain_age} days ago showing "
                           f"extremely high popularity signals is a strong indicator of "
                           f"artificially inflated traffic or a compromised popular website.",
                recommendation="Verify the domain's traffic sources and investigate "
                               "possible artificial popularity inflation.",
            ))

        return results

    def _detect_trust_blacklist_paradox(self, graph: EvidenceGraph) -> List[Contradiction]:
        """Detect contradictions between high trust score and blacklist presence."""
        results = []

        ti_nodes = graph.get_nodes_by_type(EvidenceType.THREAT_INTEL)
        blacklisted = any(n.severity == "negative" for n in ti_nodes)

        if blacklisted:
            # Find any positive evidence that contradicts blacklist findings
            positive_nodes = graph.get_positive_nodes()
            evidence_ids = [n.id for n in ti_nodes] + [n.id for n in positive_nodes[:3]]
            results.append(Contradiction(
                type=ContradictionType.TRUST_BLACKLIST_PARADOX,
                severity="critical",
                description="Blacklist detections contradict positive trust signals",
                evidence_ids=evidence_ids,
                explanation="The website has positive signals (SSL, domain age, etc.) "
                           "but is also flagged by threat intelligence sources. This "
                           "could indicate a compromised legitimate website or a "
                           "sophisticated phishing site using valid certificates.",
                recommendation="Prioritize threat intelligence findings over positive "
                               "infrastructure signals. Investigate the URL immediately.",
            ))

        return results

    def _detect_whois_privacy_government(self, graph: EvidenceGraph) -> List[Contradiction]:
        """Detect WHOIS privacy on government-like domains."""
        results = []

        whois_nodes = graph.get_nodes_by_type(EvidenceType.WHOIS)
        business_nodes = graph.get_nodes_by_type(EvidenceType.BUSINESS)

        whois_hidden = any(
            isinstance(n.metadata, dict)
            and (n.metadata.get("owner_hidden") or n.metadata.get("whois_privacy"))
            for n in whois_nodes
        )

        is_government = any(
            isinstance(n.metadata, dict) and n.metadata.get("is_government")
            for n in business_nodes
        )

        if whois_hidden and is_government:
            evidence_ids = [n.id for n in whois_nodes] + [n.id for n in business_nodes]
            results.append(Contradiction(
                type=ContradictionType.WHOIS_PRIVACY_GOVERNMENT,
                severity="high",
                description="Government website claim but WHOIS owner details are hidden",
                evidence_ids=evidence_ids,
                explanation="Legitimate government websites do not use WHOIS privacy "
                           "services. Hidden WHOIS details on a site claiming to be "
                           "governmental is a strong impersonation signal.",
                recommendation="Verify government affiliation through independent channels. "
                               "Check official government website listings.",
            ))

        return results

    def _detect_phishing_cluster(self, graph: EvidenceGraph) -> List[Contradiction]:
        """Detect clusters of weak phishing signals that together are suspicious."""
        weak_signals = []

        # Collect weak signals
        for node in graph.nodes.values():
            if node.evidence_type == EvidenceType.SSL and node.severity == "negative":
                weak_signals.append(("No valid SSL", node.id))
            if node.evidence_type == EvidenceType.WHOIS:
                if isinstance(node.metadata, dict):
                    age = node.metadata.get("domain_age_days") or 0
                    if isinstance(age, (int, float)) and 0 < age < 30:
                        weak_signals.append(("Domain < 30 days old", node.id))
                    hidden = node.metadata.get("owner_hidden")
                    if hidden:
                        weak_signals.append(("WHOIS privacy enabled", node.id))
            if node.evidence_type == EvidenceType.HTTP:
                if isinstance(node.metadata, dict):
                    redirects = node.metadata.get("redirect_count", 0)
                    if isinstance(redirects, int) and redirects > 2:
                        weak_signals.append(("Multiple redirects", node.id))

        if len(weak_signals) >= 3:
            evidence_ids = [s[1] for s in weak_signals]
            signals_str = "; ".join(s[0] for s in weak_signals)
            results = [Contradiction(
                type=ContradictionType.PHISHING_SIGNAL_CLUSTER,
                severity="medium",
                description=f"Phishing signal cluster: {len(weak_signals)} weak signals detected",
                evidence_ids=evidence_ids,
                explanation=f"The website exhibits multiple weak phishing indicators: "
                           f"{signals_str}. While each indicator alone is not conclusive, "
                           f"their combination significantly increases phishing risk.",
                recommendation="Each individual signal should be investigated. The cluster "
                               "of signals warrants elevated scrutiny.",
            )]
            return results

        return []

    @staticmethod
    def _extract_country_from_nodes(nodes: List[EvidenceNode]) -> Optional[str]:
        """Extract country code from a list of nodes."""
        for node in nodes:
            if isinstance(node.metadata, dict):
                for field in ["country", "country_code", "registrant_country"]:
                    country = node.metadata.get(field)
                    if country and isinstance(country, str) and len(country) <= 3:
                        return country.upper()
        return None

    @staticmethod
    def _severity_to_weight(severity: str) -> float:
        mapping = {"critical": 1.0, "high": 0.8, "medium": 0.6, "low": 0.4}
        return mapping.get(severity, 0.5)
