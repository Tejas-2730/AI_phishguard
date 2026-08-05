"""
PhishGuard AI – Evidence Linker
=================================
Automatically links related evidence across different collectors.

Relationship types:
  - supports:      Evidence A supports conclusion of Evidence B
  - contradicts:   Evidence A contradicts Evidence B
  - duplicates:    Evidence A duplicates Evidence B
  - depends_on:    Evidence A depends on Evidence B
  - derived_from:  Evidence A is derived from Evidence B
  - confirms:      Evidence A confirms Evidence B
  - weakens:       Evidence A weakens Evidence B
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.services.intelligence_fusion.evidence_graph import (
    EvidenceGraph,
    EvidenceNode,
    RelationshipType,
    EvidenceType,
)

logger = logging.getLogger(__name__)


class EvidenceLinker:
    """
    Automatically discovers and creates relationships between evidence nodes.

    Links are created based on:
      - Same entity mentions (domain, registrar, ASN, etc.)
      - Same evidence values with different sources
      - Contradictory values (different countries, different orgs, etc.)
      - Hierarchical dependencies (WHOIS -> domain history)
    """

    def link_all(self, graph: EvidenceGraph) -> int:
        """
        Run all linking strategies on the graph.

        Args:
            graph: The evidence graph to link

        Returns:
            Number of edges created
        """
        before = graph.edge_count()
        self._link_identical_values(graph)
        self._link_domain_mentions(graph)
        self._link_geo_mentions(graph)
        self._link_org_mentions(graph)
        self._link_ssl_whois(graph)
        self._link_hosting_ip(graph)
        self._link_contact_email(graph)
        self._link_hosting_asn(graph)
        self._link_technology_http(graph)
        return graph.edge_count() - before

    def _link_identical_values(self, graph: EvidenceGraph) -> None:
        """Link nodes that share the same evidence value across collectors."""
        from collections import defaultdict

        # Group nodes by their string value
        value_groups: Dict[str, List[EvidenceNode]] = defaultdict(list)
        for node in graph.nodes.values():
            if isinstance(node.value, str) and len(node.value) > 3:
                value_groups[node.value.lower()].append(node)

        # Create corroborates edges between nodes with same values from different collectors
        for value, nodes in value_groups.items():
            if len(nodes) < 2:
                continue
            for i in range(len(nodes)):
                for j in range(i + 1, len(nodes)):
                    if nodes[i].collector != nodes[j].collector:
                        graph.add_edge(
                            nodes[i].id, nodes[j].id,
                            RelationshipType.CORROBORATES,
                            weight=0.9,
                            explanation=f"Both collectors report same value: '{value[:50]}'",
                        )

    def _link_domain_mentions(self, graph: EvidenceGraph) -> None:
        """Link nodes that mention the same domain name."""
        domain = graph.domain.lower() if graph.domain else ""
        if not domain:
            return

        domain_nodes = []
        for node in graph.nodes.values():
            desc = node.description.lower()
            meta_str = str(node.metadata).lower()
            if domain in desc or domain in meta_str:
                domain_nodes.append(node)

        # Link WHOIS -> DNS -> SSL -> HTTP as supports chain
        type_order = [
            EvidenceType.WHOIS, EvidenceType.DNS,
            EvidenceType.SSL, EvidenceType.HTTP,
            EvidenceType.SECURITY,
        ]
        for source_type in type_order:
            source_nodes = [n for n in domain_nodes if n.evidence_type == source_type]
            for target_type in type_order:
                if type_order.index(target_type) <= type_order.index(source_type):
                    continue
                target_nodes = [n for n in domain_nodes if n.evidence_type == target_type]
                for sn in source_nodes:
                    for tn in target_nodes:
                        graph.add_edge(
                            sn.id, tn.id,
                            RelationshipType.SUPPORTS,
                            weight=0.7,
                            explanation=f"{source_type.value.upper()} evidence supports {target_type.value.upper()} for domain {domain}",
                        )

    def _link_geo_mentions(self, graph: EvidenceGraph) -> None:
        """Link nodes with geographic mentions (country, city, region)."""
        geo_countries: Dict[str, List[EvidenceNode]] = {}
        for node in graph.nodes.values():
            meta = node.metadata
            # Check various metadata fields for country mentions
            for field in ["country", "country_code", "registrant_country", "location"]:
                country = None
                if isinstance(meta, dict):
                    country = meta.get(field)
                if country and isinstance(country, str) and len(country) <= 3:
                    country = country.upper()
                    if country not in geo_countries:
                        geo_countries[country] = []
                    geo_countries[country].append(node)

        for country, nodes in geo_countries.items():
            if len(nodes) < 2:
                continue
            for i in range(len(nodes)):
                for j in range(i + 1, len(nodes)):
                    if nodes[i].collector != nodes[j].collector:
                        graph.add_edge(
                            nodes[i].id, nodes[j].id,
                            RelationshipType.CONFIRMS,
                            weight=0.8,
                            explanation=f"Both collectors agree on country: {country}",
                        )

    def _link_org_mentions(self, graph: EvidenceGraph) -> None:
        """Link nodes that mention the same organization."""
        orgs: Dict[str, List[EvidenceNode]] = {}
        for node in graph.nodes.values():
            meta = node.metadata if isinstance(node.metadata, dict) else {}
            org = (meta.get("organization") or meta.get("registrant_organization")
                   or meta.get("org") or "")
            if isinstance(org, str) and len(org) > 3:
                org = org.lower()
                if org not in orgs:
                    orgs[org] = []
                orgs[org].append(node)

        for org, nodes in orgs.items():
            if len(nodes) < 2:
                continue
            for i in range(len(nodes)):
                for j in range(i + 1, len(nodes)):
                    graph.add_edge(
                        nodes[i].id, nodes[j].id,
                        RelationshipType.CORROBORATES,
                        weight=0.85,
                        explanation=f"Both collectors identify organization: '{org[:40]}'",
                    )

    def _link_ssl_whois(self, graph: EvidenceGraph) -> None:
        """Link SSL certificate organization with WHOIS registrant."""
        ssl_nodes = graph.get_nodes_by_type(EvidenceType.SSL)
        whois_nodes = graph.get_nodes_by_type(EvidenceType.WHOIS)

        for ssl in ssl_nodes:
            ssl_org = ""
            if isinstance(ssl.metadata, dict):
                ssl_org = (ssl.metadata.get("organization", "") or "").lower()
            for whois in whois_nodes:
                whois_org = ""
                if isinstance(whois.metadata, dict):
                    whois_org = (whois.metadata.get("registrant_organization", "") or "").lower()

                if ssl_org and whois_org and ssl_org == whois_org:
                    graph.add_edge(
                        ssl.id, whois.id,
                        RelationshipType.CONFIRMS,
                        weight=0.9,
                        explanation=f"SSL org '{ssl_org}' matches WHOIS registrant",
                    )
                elif ssl_org and whois_org and ssl_org != whois_org:
                    graph.add_edge(
                        ssl.id, whois.id,
                        RelationshipType.WEAKENS,
                        weight=0.6,
                        explanation=f"SSL org '{ssl_org}' differs from WHOIS registrant '{whois_org}'",
                    )

    def _link_hosting_ip(self, graph: EvidenceGraph) -> None:
        """Link hosting provider with IP address evidence."""
        hosting_nodes = graph.get_nodes_by_type(EvidenceType.HOSTING)
        dns_nodes = graph.get_nodes_by_type(EvidenceType.DNS)

        for hosting in hosting_nodes:
            for dns in dns_nodes:
                graph.add_edge(
                    hosting.id, dns.id,
                    RelationshipType.DEPENDS_ON,
                    weight=0.7,
                    explanation="Hosting provider depends on DNS resolution",
                )

    def _link_contact_email(self, graph: EvidenceGraph) -> None:
        """Link WHOIS contact email with domain ownership and brand detection."""
        whois_nodes = graph.get_nodes_by_type(EvidenceType.WHOIS)
        contact_nodes = graph.get_nodes_by_type(EvidenceType.CONTACT)
        brand_nodes = graph.get_nodes_by_type(EvidenceType.BRAND)

        whois_email = None
        for n in whois_nodes:
            if isinstance(n.metadata, dict):
                email = n.metadata.get("registrant_email") or n.metadata.get("admin_email")
                if email:
                    whois_email = email
                    break

        if whois_email:
            # Link WHOIS email to contact verification
            for contact in contact_nodes:
                graph.add_edge(
                    whois_nodes[0].id, contact.id,
                    RelationshipType.SUPPORTS,
                    weight=0.75,
                    explanation=f"WHOIS registrant email '{whois_email}' supports contact verification",
                )

            # Link WHOIS email to brand detection
            for brand in brand_nodes:
                graph.add_edge(
                    whois_nodes[0].id, brand.id,
                    RelationshipType.DERIVED_FROM,
                    weight=0.6,
                    explanation="Domain ownership email provides basis for brand association",
                )

    def _link_hosting_asn(self, graph: EvidenceGraph) -> None:
        """Link hosting ASN with WHOIS registrar to form ownership chain.

        WHOIS registrar -> Hosting ASN -> Certificate organization -> Business registration
        """
        whois_nodes = graph.get_nodes_by_type(EvidenceType.WHOIS)
        hosting_nodes = graph.get_nodes_by_type(EvidenceType.HOSTING)
        ssl_nodes = graph.get_nodes_by_type(EvidenceType.SSL)

        for whois in whois_nodes:
            whois_registrar = ""
            if isinstance(whois.metadata, dict):
                whois_registrar = (whois.metadata.get("registrar", "") or "").lower()

            for hosting in hosting_nodes:
                hosting_asn = ""
                if isinstance(hosting.metadata, dict):
                    hosting_asn = str(hosting.metadata.get("asn", "") or "")

                if whois_registrar and hosting_asn:
                    graph.add_edge(
                        whois.id, hosting.id,
                        RelationshipType.SUPPORTS,
                        weight=0.7,
                        explanation=f"WHOIS registrar '{whois_registrar[:30]}' associated with hosting ASN {hosting_asn}",
                    )

            # Link WHOIS -> SSL if no hosting
            for ssl in ssl_nodes:
                ssl_org = ""
                if isinstance(ssl.metadata, dict):
                    ssl_org = (ssl.metadata.get("organization", "") or "").lower()
                if whois_registrar and ssl_org:
                    graph.add_edge(
                        whois.id, ssl.id,
                        RelationshipType.SUPPORTS,
                        weight=0.65,
                        explanation=f"WHOIS registrar '{whois_registrar[:30]}' related to SSL org '{ssl_org[:30]}'",
                    )

    def _link_technology_http(self, graph: EvidenceGraph) -> None:
        """Link technology detection with HTTP response headers."""
        tech_nodes = graph.get_nodes_by_type(EvidenceType.TECHNOLOGY)
        http_nodes = graph.get_nodes_by_type(EvidenceType.HTTP)

        for tech in tech_nodes:
            for http in http_nodes:
                graph.add_edge(
                    tech.id, http.id,
                    RelationshipType.DERIVED_FROM,
                    weight=0.8,
                    explanation="Technology detection derived from HTTP response",
                )
