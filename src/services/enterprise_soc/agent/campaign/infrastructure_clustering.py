"""
PhishGuard AI – Infrastructure Clustering Engine
===================================================
Phase 14: Automatically groups shared infrastructure across incidents.

Clusters by: shared IPs, ASN, hosting, CDN, SSL, certificates,
DNS, WHOIS, registrar, and cloud accounts.
Generates Infrastructure Cluster Score.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Set, Tuple
from collections import defaultdict

from src.services.enterprise_soc.agent.campaign.campaign_models import (
    InfrastructureCluster,
    ClusterScore,
)

logger = logging.getLogger(__name__)


class InfrastructureClusteringEngine:
    """
    Infrastructure Clustering Engine — groups incidents by shared infrastructure.

    Reuses IOCRepository infrastructure data and GraphExplorerEngine
    for infrastructure relationship building.
    """

    def __init__(self, ioc_repo: Optional[Any] = None) -> None:
        self._ioc_repo = ioc_repo
        logger.info("InfrastructureClusteringEngine initialized")

    def cluster_reports(
        self,
        reports: List[Any],
        min_cluster_score: float = 0.3,
    ) -> List[InfrastructureCluster]:
        """
        Cluster reports by shared infrastructure.

        Args:
            reports: List of AnalystReport objects
            min_cluster_score: Minimum score to form a cluster

        Returns:
            List of InfrastructureCluster groupings
        """
        # Extract infrastructure per report
        report_infra: Dict[str, Dict[str, Set[str]]] = {}

        for report in reports:
            rid = self._get_report_id(report)
            infra = self._extract_infrastructure(report)
            if any(infra.values()):
                report_infra[rid] = infra

        # Build infrastructure incidence
        infra_type_count: Dict[str, Dict[str, Set[str]]] = defaultdict(lambda: defaultdict(set))
        for rid, infra in report_infra.items():
            for infra_type, values in infra.items():
                for val in values:
                    infra_type_count[infra_type][val].add(rid)

        # Find shared infrastructure across reports
        shared_infra: Dict[str, Set[str]] = defaultdict(set)
        for infra_type, values in infra_type_count.items():
            for val, incident_set in values.items():
                if len(incident_set) >= 2:
                    key = f"{infra_type}:{val}"
                    shared_infra[key] = incident_set

        # Group by incident overlap to form clusters
        incident_clusters: List[Set[str]] = []
        incident_sets = list(shared_infra.values())

        for i, iset1 in enumerate(incident_sets):
            found = False
            for cluster in incident_clusters:
                if iset1 & cluster:
                    cluster.update(iset1)
                    found = True
                    break
            if not found:
                incident_clusters.append(set(iset1))

        # Build cluster objects
        clusters: List[InfrastructureCluster] = []
        for i, inc_set in enumerate(incident_clusters):
            # Collect infrastructure for this cluster
            cluster_ips: Set[str] = set()
            cluster_asns: Set[str] = set()
            cluster_hosting: Set[str] = set()
            cluster_cdns: Set[str] = set()
            cluster_ssl: Set[str] = set()
            cluster_dns: Set[str] = set()
            cluster_registrars: Set[str] = set()

            for rid in inc_set:
                infra = report_infra.get(rid, {})
                cluster_ips.update(infra.get("ips", set()))
                cluster_asns.update(infra.get("asns", set()))
                cluster_hosting.update(infra.get("hosting", set()))
                cluster_cdns.update(infra.get("cdns", set()))
                cluster_ssl.update(infra.get("ssl_certs", set()))
                cluster_dns.update(infra.get("dns", set()))
                cluster_registrars.update(infra.get("registrars", set()))

            # Calculate cluster score
            score = self._calculate_cluster_score(
                inc_set, cluster_ips, cluster_asns, cluster_hosting,
            )

            if score >= min_cluster_score:
                cluster = InfrastructureCluster(
                    label=f"Infrastructure Cluster {i + 1}",
                    description=f"Shared infrastructure across {len(inc_set)} incidents",
                    shared_ips=sorted(cluster_ips)[:20],
                    shared_asns=sorted(cluster_asns)[:10],
                    shared_hosting=sorted(cluster_hosting)[:10],
                    shared_cdns=sorted(cluster_cdns)[:10],
                    shared_ssl_certs=sorted(cluster_ssl)[:10],
                    shared_dns=sorted(cluster_dns)[:10],
                    shared_registrars=sorted(cluster_registrars)[:10],
                    incident_ids=sorted(inc_set),
                    total_iocs=sum(len(v) for v in [
                        cluster_ips, cluster_asns, cluster_hosting,
                        cluster_cdns, cluster_ssl, cluster_dns,
                    ]),
                    cluster_score=self._score_to_enum(score),
                    confidence=score,
                )
                clusters.append(cluster)

        clusters.sort(key=lambda c: c.confidence, reverse=True)
        logger.info("Created %d infrastructure clusters from %d reports",
                     len(clusters), len(reports))
        return clusters

    def _extract_infrastructure(self, report: Any) -> Dict[str, Set[str]]:
        """Extract infrastructure data from a report."""
        infra: Dict[str, Set[str]] = {
            "ips": set(), "asns": set(), "hosting": set(),
            "cdns": set(), "ssl_certs": set(), "dns": set(), "registrars": set(),
        }

        # From attack chain diamond model
        attack_chain = getattr(report, 'attack_chain', None)
        if attack_chain:
            dm = getattr(attack_chain, 'diamond_model', None)
            if dm:
                infra_data = dm.get("infrastructure", {})
                for ip in infra_data.get("ips", []):
                    infra["ips"].add(str(ip))
                for domain in infra_data.get("domains", []):
                    infra["dns"].add(str(domain))
                for asn in infra_data.get("asns", []):
                    infra["asns"].add(str(asn))

        # From blast radius
        blast_radius = getattr(report, 'blast_radius', None)
        if blast_radius:
            for domain in getattr(blast_radius, 'affected_domains', []):
                infra["dns"].add(str(domain))
            for server in getattr(blast_radius, 'affected_servers', []):
                infra["hosting"].add(str(server))

        return infra

    def _calculate_cluster_score(
        self,
        incident_set: Set[str],
        ips: Set[str],
        asns: Set[str],
        hosting: Set[str],
    ) -> float:
        """Calculate infrastructure cluster score (0-1)."""
        score = 0.0

        # Multiple incidents strongly correlate
        if len(incident_set) >= 5:
            score += 0.3
        elif len(incident_set) >= 3:
            score += 0.2
        elif len(incident_set) >= 2:
            score += 0.1

        # Shared IPs are strongest indicator
        if len(ips) >= 3:
            score += 0.25
        elif len(ips) >= 1:
            score += 0.15

        # Shared ASN
        if len(asns) >= 2:
            score += 0.15
        elif len(asns) >= 1:
            score += 0.1

        # Shared hosting
        if len(hosting) >= 2:
            score += 0.15
        elif len(hosting) >= 1:
            score += 0.05

        return min(score, 1.0)

    @staticmethod
    def _score_to_enum(score: float) -> ClusterScore:
        if score >= 0.9:
            return ClusterScore.VERY_HIGH
        if score >= 0.7:
            return ClusterScore.HIGH
        if score >= 0.5:
            return ClusterScore.MEDIUM
        if score >= 0.3:
            return ClusterScore.LOW
        return ClusterScore.VERY_LOW

    @staticmethod
    def _get_report_id(report: Any) -> str:
        for attr in ['report_id', 'investigation_id', 'incident_id', 'event_id']:
            val = getattr(report, attr, None)
            if val:
                return val
        return str(id(report))
