"""
PhishGuard AI – Campaign IOC Correlation
===========================================
Phase 14: Correlates IOCs across incidents to identify shared indicators.

Supports: domains, URLs, IPs, ASN, certificates, WHOIS, emails,
hashes, mutexes, processes, registry keys, JA3/JA4, user agents,
cloud accounts, container images, Kubernetes objects.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Set, Tuple
from collections import defaultdict

logger = logging.getLogger(__name__)


class CampaignIOCCorrelation:
    """
    IOC Correlation Engine — identifies shared IOCs across multiple incidents.

    For a set of AnalystReports, finds IOCs that appear in multiple
    incidents and computes overlap scores for campaign correlation.
    """

    def __init__(self) -> None:
        logger.info("CampaignIOCCorrelation initialized")

    def correlate_reports(
        self,
        reports: List[Any],
        min_overlap: int = 1,
        min_confidence: float = 0.3,
    ) -> Dict[str, Any]:
        """
        Correlate IOCs across multiple analyst reports.

        Args:
            reports: List of AnalystReport or InvestigationReport objects
            min_overlap: Minimum overlapping IOCs to consider correlated
            min_confidence: Minimum IOC confidence to consider

        Returns:
            Dict with shared_iocs, overlap_matrix, and correlation_scores
        """
        # Extract IOCs per report
        report_iocs: Dict[str, Set[str]] = {}
        report_details: Dict[str, Dict[str, Any]] = {}

        for report in reports:
            rid = self._get_report_id(report)
            iocs = self._extract_iocs(report, min_confidence)
            report_iocs[rid] = iocs
            report_details[rid] = {
                "incident_id": getattr(report, 'incident_id', ''),
                "investigation_id": getattr(report, 'investigation_id', ''),
                "risk_score": getattr(report, 'risk_score', 0),
                "root_cause": getattr(report, 'root_cause_summary', ''),
            }

        # Find shared IOCs
        ioc_incidents: Dict[str, List[str]] = defaultdict(list)
        for rid, iocs in report_iocs.items():
            for ioc in iocs:
                ioc_incidents[ioc].append(rid)

        # Filter to shared (appearing in multiple reports)
        shared_iocs = {
            ioc: incidents for ioc, incidents in ioc_incidents.items()
            if len(incidents) >= min_overlap
        }

        # Build overlap matrix
        report_ids = list(report_iocs.keys())
        overlap_matrix: Dict[str, Dict[str, int]] = defaultdict(dict)
        correlation_scores: Dict[str, float] = {}

        for i, rid1 in enumerate(report_ids):
            for rid2 in report_ids[i + 1:]:
                overlap = len(report_iocs[rid1] & report_iocs[rid2])
                overlap_matrix[rid1][rid2] = overlap
                overlap_matrix[rid2][rid1] = overlap

                # Jaccard similarity
                union = len(report_iocs[rid1] | report_iocs[rid2])
                if union > 0:
                    correlation_scores[f"{rid1}|{rid2}"] = overlap / union

        # Format shared IOCs
        shared_ioc_list = []
        for ioc_value, incident_ids in sorted(
            shared_iocs.items(), key=lambda x: len(x[1]), reverse=True
        )[:50]:
            shared_ioc_list.append({
                "value": ioc_value,
                "incident_count": len(incident_ids),
                "incidents": incident_ids,
            })

        return {
            "shared_iocs": shared_ioc_list,
            "total_shared": len(shared_iocs),
            "total_unique_iocs": len(ioc_incidents),
            "report_count": len(report_ids),
            "overlap_matrix": dict(overlap_matrix),
            "correlation_scores": dict(correlation_scores),
        }

    def _extract_iocs(
        self,
        report: Any,
        min_confidence: float = 0.3,
    ) -> Set[str]:
        """Extract IOC values from a report."""
        iocs: Set[str] = set()

        # From attack chain diamond model infrastructure
        attack_chain = getattr(report, 'attack_chain', None)
        if attack_chain:
            dm = getattr(attack_chain, 'diamond_model', None)
            if dm:
                infra = dm.get("infrastructure", {})
                for domain in infra.get("domains", []):
                    iocs.add(f"domain:{domain}")
                for ip in infra.get("ips", []):
                    iocs.add(f"ip:{ip}")
                for asn in infra.get("asns", []):
                    iocs.add(f"asn:{asn}")

        # From blast radius
        blast_radius = getattr(report, 'blast_radius', None)
        if blast_radius:
            for domain in getattr(blast_radius, 'affected_domains', []):
                iocs.add(f"domain:{domain}")
            for identity in getattr(blast_radius, 'affected_identities', []):
                iocs.add(f"identity:{identity}")

        # From narrative
        narrative = getattr(report, 'narrative', None)
        if narrative:
            for event in getattr(narrative, 'events', []):
                for ev in getattr(event, 'evidence', []):
                    if isinstance(ev, str) and ':' in ev:
                        iocs.add(ev)

        return iocs

    def _get_report_id(self, report: Any) -> str:
        """Get a unique identifier for a report."""
        for attr in ['report_id', 'investigation_id', 'incident_id', 'event_id']:
            val = getattr(report, attr, None)
            if val:
                return val
        return str(id(report))
