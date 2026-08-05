"""
PhishGuard AI – Victim Correlation Engine
===========================================
Phase 14: Identifies repeated victims, departments, business units,
identity reuse, repeated endpoints, and cloud identities across incidents.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Set
from collections import Counter, defaultdict

logger = logging.getLogger(__name__)


class VictimCorrelationEngine:
    """
    Victim Correlation Engine — finds shared victims across incidents.

    Reuses BlastRadius data from AI Analyst reports to identify
    repeated users, domains, identities, and business units.
    """

    def __init__(self) -> None:
        logger.info("VictimCorrelationEngine initialized")

    def correlate(
        self,
        reports: List[Any],
        min_overlap: int = 1,
    ) -> Dict[str, Any]:
        """
        Correlate victims across multiple reports.

        Args:
            reports: List of AnalystReport objects
            min_overlap: Minimum times a victim appears to be reported

        Returns:
            Dict with shared victims, departments, endpoints, and overlap scores
        """
        # Aggregate victim data
        domain_counter: Counter = Counter()
        identity_counter: Counter = Counter()
        endpoint_counter: Counter = Counter()
        server_counter: Counter = Counter()
        business_unit_counter: Counter = Counter()
        cloud_resource_counter: Counter = Counter()

        report_victims: Dict[str, Dict[str, Any]] = {}

        for report in reports:
            rid = self._get_report_id(report)
            br = getattr(report, 'blast_radius', None)
            if not br:
                continue

            victims = {
                "domains": list(getattr(br, 'affected_domains', [])),
                "identities": list(getattr(br, 'affected_identities', [])),
                "endpoints": list(getattr(br, 'affected_endpoints', [])),
                "servers": list(getattr(br, 'affected_servers', [])),
                "business_units": list(getattr(br, 'business_units', [])),
                "cloud_resources": list(getattr(br, 'affected_cloud_resources', [])),
            }
            report_victims[rid] = victims

            for domain in victims["domains"]:
                domain_counter[domain] += 1
            for identity in victims["identities"]:
                identity_counter[identity] += 1
            for endpoint in victims["endpoints"]:
                endpoint_counter[endpoint] += 1
            for server in victims["servers"]:
                server_counter[server] += 1
            for bu in victims["business_units"]:
                business_unit_counter[bu] += 1
            for cr in victims["cloud_resources"]:
                cloud_resource_counter[cr] += 1

        # Find repeated victims
        repeated_domains = {k: v for k, v in domain_counter.items() if v >= min_overlap}
        repeated_identities = {k: v for k, v in identity_counter.items() if v >= min_overlap}
        repeated_endpoints = {k: v for k, v in endpoint_counter.items() if v >= min_overlap}
        repeated_servers = {k: v for k, v in server_counter.items() if v >= min_overlap}
        repeated_business_units = {k: v for k, v in business_unit_counter.items() if v >= min_overlap}

        # Build overlap matrix
        report_ids = list(report_victims.keys())
        victim_overlap_matrix: Dict[str, Dict[str, int]] = defaultdict(dict)

        for i, rid1 in enumerate(report_ids):
            for rid2 in report_ids[i + 1:]:
                v1 = report_victims.get(rid1, {})
                v2 = report_victims.get(rid2, {})
                overlap = len(
                    set(v1.get("domains", [])) & set(v2.get("domains", []))
                ) + len(
                    set(v1.get("identities", [])) & set(v2.get("identities", []))
                )
                victim_overlap_matrix[rid1][rid2] = overlap
                victim_overlap_matrix[rid2][rid1] = overlap

        return {
            "shared_domains": [
                {"value": k, "incident_count": v}
                for k, v in sorted(repeated_domains.items(), key=lambda x: -x[1])[:20]
            ],
            "shared_identities": [
                {"value": k, "incident_count": v}
                for k, v in sorted(repeated_identities.items(), key=lambda x: -x[1])[:20]
            ],
            "shared_endpoints": [
                {"value": k, "incident_count": v}
                for k, v in sorted(repeated_endpoints.items(), key=lambda x: -x[1])[:20]
            ],
            "shared_servers": [
                {"value": k, "incident_count": v}
                for k, v in sorted(repeated_servers.items(), key=lambda x: -x[1])[:20]
            ],
            "shared_business_units": [
                {"value": k, "incident_count": v}
                for k, v in sorted(repeated_business_units.items(), key=lambda x: -x[1])[:20]
            ],
            "total_reports": len(report_ids),
            "overlap_matrix": dict(victim_overlap_matrix),
        }

    @staticmethod
    def _get_report_id(report: Any) -> str:
        for attr in ['report_id', 'investigation_id', 'incident_id', 'event_id']:
            val = getattr(report, attr, None)
            if val:
                return val
        return str(id(report))
