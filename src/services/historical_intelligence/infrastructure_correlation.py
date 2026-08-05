"""
PhishGuard AI – Infrastructure Correlation
============================================
Part 6: Identify reused infrastructure across domains.

Identifies:
  - Same ASN
  - Same IP
  - Same Registrar
  - Same Certificate
  - Same Hosting
  - Same Organization
  - Same Contact Email
  - Same Analytics IDs
  - Same JavaScript Libraries

Generates infrastructure clusters.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from src.services.historical_intelligence.knowledge_graph import (
    KnowledgeGraphEngine,
    KnowledgeEntity,
    EntityType,
    RelationType,
)

logger = logging.getLogger(__name__)


@dataclass
class InfrastructureSignal:
    """A single infrastructure signal linking a domain to an infrastructure entity."""
    domain: str
    entity_type: str
    entity_name: str
    confidence: float = 1.0
    source: str = ""


@dataclass
class InfrastructureCluster:
    """A cluster of domains sharing common infrastructure."""
    id: str = ""
    label: str = ""
    domains: List[str] = field(default_factory=list)
    shared_entities: Dict[str, List[str]] = field(default_factory=dict)
    signal_count: int = 0
    domain_count: int = 0
    confidence: float = 1.0
    created_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "domains": self.domains,
            "shared_entities": self.shared_entities,
            "signal_count": self.signal_count,
            "domain_count": self.domain_count,
            "confidence": round(self.confidence, 3),
            "created_at": self.created_at,
        }


class InfrastructureCorrelationEngine:
    """
    Identifies reused infrastructure across domains.

    Builds infrastructure clusters to reveal relationships
    between seemingly unrelated domains.
    """

    def __init__(self, knowledge_graph: Optional[KnowledgeGraphEngine] = None) -> None:
        self.knowledge_graph = knowledge_graph or KnowledgeGraphEngine()

    def correlate_domain_intelligence(
        self,
        domain: str,
        collector_results: Dict[str, Any],
    ) -> List[InfrastructureSignal]:
        """
        Extract infrastructure signals from a domain's collector results.

        Args:
            domain: The domain being analyzed.
            collector_results: Raw collector outputs.

        Returns:
            List of InfrastructureSignal objects.
        """
        signals: List[InfrastructureSignal] = []

        # 1. IP addresses
        ip_info = collector_results.get("ip_information", {})
        for ip in ip_info.get("ipv4", []):
            signals.append(InfrastructureSignal(
                domain=domain, entity_type="ip_address",
                entity_name=str(ip), source="dns",
            ))
        for ip in ip_info.get("ipv6", []):
            signals.append(InfrastructureSignal(
                domain=domain, entity_type="ip_address",
                entity_name=str(ip), source="dns",
            ))

        # 2. ASN / Organization
        geo = collector_results.get("geographic_location", {})
        asn = geo.get("asn", "")
        if asn:
            signals.append(InfrastructureSignal(
                domain=domain, entity_type="asn",
                entity_name=str(asn), source="geoip",
            ))
        org = geo.get("organization", "")
        if org:
            signals.append(InfrastructureSignal(
                domain=domain, entity_type="organization",
                entity_name=str(org), source="geoip",
            ))

        # 3. Registrar
        whois = collector_results.get("whois", {})
        registrar = whois.get("registrar", "")
        if registrar:
            signals.append(InfrastructureSignal(
                domain=domain, entity_type="registrar",
                entity_name=str(registrar), source="whois",
            ))

        # 4. SSL Certificate
        ssl = collector_results.get("ssl_certificate", {})
        issuer = ssl.get("certificate_issuer", "")
        if issuer:
            signals.append(InfrastructureSignal(
                domain=domain, entity_type="certificate",
                entity_name=str(issuer), source="ssl",
            ))
        subject_org = ssl.get("subject_organization", "")
        if subject_org:
            signals.append(InfrastructureSignal(
                domain=domain, entity_type="ssl_issuer",
                entity_name=str(subject_org), source="ssl",
            ))

        # 5. Hosting provider
        hosting = collector_results.get("hosting_intelligence", {})
        if isinstance(hosting, dict):
            provider = hosting.get("hosting_provider", "")
            if provider:
                signals.append(InfrastructureSignal(
                    domain=domain, entity_type="hosting_provider",
                    entity_name=str(provider), source="hosting",
                ))
            cloud = hosting.get("cloud_provider", "")
            if cloud:
                signals.append(InfrastructureSignal(
                    domain=domain, entity_type="hosting_provider",
                    entity_name=str(cloud), source="hosting",
                ))

        # 6. Name servers
        dns = collector_results.get("dns_records", {})
        for ns in dns.get("ns", []):
            signals.append(InfrastructureSignal(
                domain=domain, entity_type="name_server",
                entity_name=str(ns), source="dns",
                confidence=0.8,
            ))

        # 7. Technologies
        tech = collector_results.get("technology_detection", {})
        if isinstance(tech, dict):
            for t in tech.get("technologies", []):
                signals.append(InfrastructureSignal(
                    domain=domain, entity_type="technology",
                    entity_name=str(t), source="technology",
                    confidence=0.6,
                ))
            for framework in tech.get("frameworks", []):
                signals.append(InfrastructureSignal(
                    domain=domain, entity_type="technology",
                    entity_name=str(framework), source="technology",
                    confidence=0.6,
                ))

        # 8. Contact email
        business = collector_results.get("business_analysis", {})
        if isinstance(business, dict):
            email = business.get("email", "")
            if email:
                signals.append(InfrastructureSignal(
                    domain=domain, entity_type="contact",
                    entity_name=str(email), source="business",
                    confidence=0.7,
                ))

        # 9. Web analytics IDs
        http_data = collector_results.get("http_response", {})
        if isinstance(http_data, dict):
            body = http_data.get("response_text", "")
            if body:
                import re
                ga_ids = re.findall(r'UA-\d{6,}-\d{1,}|G-[A-Z0-9]+', body)
                for ga_id in ga_ids:
                    signals.append(InfrastructureSignal(
                        domain=domain, entity_type="analytics_id",
                        entity_name=ga_id, source="html",
                        confidence=0.9,
                    ))

        return signals

    def build_clusters_from_signals(
        self,
        all_signals: Dict[str, List[InfrastructureSignal]],
    ) -> List[InfrastructureCluster]:
        """
        Build infrastructure clusters from signals across multiple domains.

        Args:
            all_signals: Dict mapping domain -> list of signals.

        Returns:
            List of InfrastructureCluster objects.
        """
        # Build reverse index: entity_name -> set of domains
        entity_domains: Dict[str, Set[str]] = {}
        entity_types: Dict[str, str] = {}
        domain_signals: Dict[str, List[InfrastructureSignal]] = {}

        for domain, signals in all_signals.items():
            domain_signals[domain] = signals
            for signal in signals:
                if signal.entity_name not in entity_domains:
                    entity_domains[signal.entity_name] = set()
                    entity_types[signal.entity_name] = signal.entity_type
                entity_domains[signal.entity_name].add(domain)

        # Find shared infrastructure (entities used by 2+ domains)
        shared_entities: Dict[str, Set[str]] = {}
        for entity_name, domains in entity_domains.items():
            if len(domains) >= 2:
                for domain in domains:
                    if domain not in shared_entities:
                        shared_entities[domain] = set()
                    shared_entities[domain].add(entity_name)

        # Build clusters from shared infrastructure
        # Group domains that share at least one entity
        from collections import deque

        all_domains = list(all_signals.keys())
        visited: Set[str] = set()
        clusters: List[InfrastructureCluster] = []

        for domain in all_domains:
            if domain in visited:
                continue

            cluster_domains: Set[str] = set()
            queue = deque([domain])
            cluster_entities: Dict[str, List[str]] = {}

            while queue:
                current = queue.popleft()
                if current in visited:
                    continue
                visited.add(current)
                cluster_domains.add(current)

                # Find all domains sharing entities with current
                for entity_name in shared_entities.get(current, set()):
                    etype = entity_types.get(entity_name, "unknown")
                    if etype not in cluster_entities:
                        cluster_entities[etype] = []
                    if entity_name not in cluster_entities[etype]:
                        cluster_entities[etype].append(entity_name)

                    # Queue other domains sharing this entity
                    for other_domain in entity_domains.get(entity_name, set()):
                        if other_domain not in visited:
                            queue.append(other_domain)

            if len(cluster_domains) >= 2:
                now = datetime.now(timezone.utc).isoformat()
                cluster = InfrastructureCluster(
                    id=str(uuid.uuid4()),
                    label=f"Infrastructure Cluster: {', '.join(list(cluster_domains)[:3])}",
                    domains=sorted(cluster_domains),
                    shared_entities=cluster_entities,
                    signal_count=sum(len(domain_signals.get(d, [])) for d in cluster_domains),
                    domain_count=len(cluster_domains),
                    confidence=min(1.0, len(cluster_entities) * 0.2),
                    created_at=now,
                )
                clusters.append(cluster)

        return sorted(clusters, key=lambda c: c.domain_count, reverse=True)

    def find_domains_sharing_infrastructure(
        self,
        domain: str,
        all_signals: Dict[str, List[InfrastructureSignal]],
    ) -> List[InfrastructureCluster]:
        """Find all domains that share infrastructure with the given domain."""
        if domain not in all_signals:
            return []

        domain_entities = {s.entity_name for s in all_signals[domain]}
        sharing_domains: Dict[str, Set[str]] = {}

        for other_domain, signals in all_signals.items():
            if other_domain == domain:
                continue
            other_entities = {s.entity_name for s in signals}
            shared = domain_entities & other_entities
            if shared:
                sharing_domains[other_domain] = shared

        if not sharing_domains:
            return []

        # Build cluster
        now = datetime.now(timezone.utc).isoformat()
        cluster_entities: Dict[str, List[str]] = {}
        for entities in sharing_domains.values():
            for e in entities:
                etype = "shared"
                if etype not in cluster_entities:
                    cluster_entities[etype] = []
                if e not in cluster_entities[etype]:
                    cluster_entities[etype].append(e)

        cluster = InfrastructureCluster(
            id=str(uuid.uuid4()),
            label=f"Infrastructure shared with {domain}",
            domains=[domain] + list(sharing_domains.keys()),
            shared_entities=cluster_entities,
            signal_count=sum(len(domain_entities) for _ in sharing_domains),
            domain_count=1 + len(sharing_domains),
            confidence=min(1.0, len(sharing_domains) * 0.15),
            created_at=now,
        )
        return [cluster]

    def calculate_infrastructure_overlap(
        self,
        domain_a: str,
        domain_b: str,
        all_signals: Dict[str, List[InfrastructureSignal]],
    ) -> Dict[str, Any]:
        """Calculate the infrastructure overlap between two domains."""
        signals_a = {s.entity_name: s for s in all_signals.get(domain_a, [])}
        signals_b = {s.entity_name: s for s in all_signals.get(domain_b, [])}

        shared = set(signals_a.keys()) & set(signals_b.keys())
        unique_a = set(signals_a.keys()) - set(signals_b.keys())
        unique_b = set(signals_b.keys()) - set(signals_a.keys())

        total = len(signals_a) + len(signals_b)
        overlap_ratio = (2 * len(shared)) / max(total, 1)

        return {
            "domain_a": domain_a,
            "domain_b": domain_b,
            "shared_entities": list(shared),
            "unique_to_a": list(unique_a),
            "unique_to_b": list(unique_b),
            "overlap_count": len(shared),
            "overlap_ratio": round(overlap_ratio, 3),
            "interpretation": self._overlap_interpretation(overlap_ratio),
        }

    @staticmethod
    def _overlap_interpretation(ratio: float) -> str:
        if ratio >= 0.8:
            return "Very high infrastructure overlap — likely the same entity"
        elif ratio >= 0.5:
            return "High infrastructure overlap — strong relationship"
        elif ratio >= 0.3:
            return "Moderate infrastructure overlap — possible relationship"
        elif ratio >= 0.1:
            return "Low infrastructure overlap — weak relationship"
        return "Negligible infrastructure overlap — no significant relationship"
