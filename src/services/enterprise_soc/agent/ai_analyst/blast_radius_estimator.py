"""
PhishGuard AI – Blast Radius Estimator
========================================
Phase 13: Estimates the blast radius of an incident — identifying affected
users, endpoints, servers, domains, identities, cloud resources,
critical assets, and business units.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.ai_analyst.analyst_models import (
    BlastRadius,
)
from src.services.enterprise_soc.agent.investigation.investigation_models import (
    InvestigationReport,
    RootCauseType,
    EvidenceItem,
)

logger = logging.getLogger(__name__)

# ── Root cause blast radius templates ────────────────────────────

ROOT_CAUSE_BLAST: Dict[RootCauseType, Dict[str, Any]] = {
    RootCauseType.PHISHING_CAMPAIGN: {
        "user_impact": "high",
        "data_classes": ["User credentials", "Email communications", "Personal information"],
        "regulations": ["GDPR", "CCPA", "HIPAA"],
        "business_units": ["All departments with affected users"],
    },
    RootCauseType.MALWARE_INFRASTRUCTURE: {
        "user_impact": "medium",
        "data_classes": ["System logs", "Network traffic data", "File metadata"],
        "regulations": ["GDPR", "PCI-DSS", "SOX"],
        "business_units": ["IT", "Security", "Affected business units"],
    },
    RootCauseType.CREDENTIAL_THEFT: {
        "user_impact": "high",
        "data_classes": ["User credentials", "Internal resources", "Sensitive documents"],
        "regulations": ["GDPR", "CCPA", "HIPAA", "PCI-DSS"],
        "business_units": ["Affected account departments"],
    },
    RootCauseType.FAKE_WEBSITE: {
        "user_impact": "medium",
        "data_classes": ["User credentials", "Personal information", "Payment data"],
        "regulations": ["GDPR", "PCI-DSS", "CCPA"],
        "business_units": ["Marketing", "Security", "Legal"],
    },
    RootCauseType.BRAND_IMPERSONATION: {
        "user_impact": "high",
        "data_classes": ["Brand assets", "Customer data", "Internal communications"],
        "regulations": ["GDPR", "CCPA"],
        "business_units": ["Marketing", "Brand", "Legal", "PR"],
    },
    RootCauseType.MALICIOUS_HOSTING: {
        "user_impact": "low",
        "data_classes": ["Infrastructure metadata", "Network logs"],
        "regulations": ["GDPR"],
        "business_units": ["IT", "Security"],
    },
    RootCauseType.DATA_EXFILTRATION: {
        "user_impact": "critical",
        "data_classes": ["All accessed data", "Customer PII", "Financial records", "Intellectual property"],
        "regulations": ["GDPR", "CCPA", "PCI-DSS", "SOX", "HIPAA"],
        "business_units": ["All affected data owner departments"],
    },
    RootCauseType.RECONNAISSANCE: {
        "user_impact": "low",
        "data_classes": ["Network topology", "System information", "DNS records"],
        "regulations": [],
        "business_units": ["IT", "Security"],
    },
    RootCauseType.UNKNOWN: {
        "user_impact": "medium",
        "data_classes": ["Unknown — further investigation required"],
        "regulations": [],
        "business_units": ["Unknown — further investigation required"],
    },
}


class BlastRadiusEstimator:
    """
    Blast Radius Estimator — estimates the scope and scale of an incident.

    Analyzes evidence to determine affected users, endpoints, servers,
    domains, identities, cloud resources, critical assets, and business units.
    """

    def __init__(self) -> None:
        logger.info("BlastRadiusEstimator initialized")

    def estimate(
        self,
        report: InvestigationReport,
    ) -> BlastRadius:
        """
        Estimate the blast radius from an investigation report.

        Args:
            report: Completed InvestigationReport with evidence

        Returns:
            BlastRadius with all affected entities and exposure score
        """
        evidence = report.evidence or []
        root_cause = report.root_cause
        rc_type = root_cause.root_cause if root_cause else RootCauseType.UNKNOWN

        # 1. Identify affected domains
        affected_domains = self._extract_domains(evidence)

        # 2. Identify affected identities
        affected_identities = self._extract_identities(evidence)

        # 3. Identify affected endpoints/servers
        affected_endpoints = self._extract_endpoints(evidence)
        affected_servers = self._extract_servers(evidence)

        # 4. Identify affected cloud resources
        affected_cloud = self._extract_cloud_resources(evidence)

        # 5. Determine data classes compromised
        template = ROOT_CAUSE_BLAST.get(rc_type, ROOT_CAUSE_BLAST[RootCauseType.UNKNOWN])
        data_classes = list(template.get("data_classes", []))
        regulations = list(template.get("regulations", []))

        # 6. Determine business units
        business_units = list(template.get("business_units", []))

        # 7. Identify critical assets at risk
        critical_assets = self._assess_critical_assets(rc_type, evidence)

        # 8. Calculate exposure score
        exposure_score = self._calculate_exposure(
            rc_type=rc_type,
            evidence_count=len(evidence),
            risk_score=report.risk_score,
            affected_domains=affected_domains,
            affected_identities=affected_identities,
        )

        # 9. Calculate total affected
        total_affected = (
            len(affected_domains)
            + len(affected_endpoints)
            + len(affected_servers)
            + len(affected_identities)
        )

        # 10. Build reasoning
        reasoning_parts = []
        if affected_domains:
            reasoning_parts.append(f"Identified {len(affected_domains)} affected domains")
        if affected_identities:
            reasoning_parts.append(f"Identified {len(affected_identities)} potentially affected identities")
        if affected_endpoints:
            reasoning_parts.append(f"Identified {len(affected_endpoints)} potentially affected endpoints")
        if data_classes:
            reasoning_parts.append(f"At risk data classes: {', '.join(data_classes[:3])}")
        reasoning = "; ".join(reasoning_parts) if reasoning_parts else "Limited information for blast radius estimation"

        return BlastRadius(
            investigation_id=report.investigation_id,
            affected_domains=affected_domains,
            affected_identities=affected_identities,
            affected_endpoints=affected_endpoints,
            affected_servers=affected_servers,
            affected_cloud_resources=affected_cloud,
            critical_assets=critical_assets,
            business_units=business_units,
            exposure_score=exposure_score,
            total_affected=total_affected,
            data_classes_compromised=data_classes,
            regulatory_exposure=regulations,
            reasoning=reasoning,
            confidence=report.confidence * 0.85,
        )

    # ══════════════════════════════════════════════════════════════
    #  EXTRACTION METHODS
    # ══════════════════════════════════════════════════════════════

    def _extract_domains(self, evidence: List[EvidenceItem]) -> List[str]:
        """Extract unique affected domains from evidence."""
        domains = set()
        for ev in evidence:
            if ev.data.get("ioc_type") == "domain":
                val = ev.data.get("value", "")
                if val:
                    domains.add(val)
            if ev.data.get("domain"):
                domains.add(ev.data["domain"])
        return sorted(domains)

    def _extract_identities(self, evidence: List[EvidenceItem]) -> List[str]:
        """Extract potentially affected identities from evidence."""
        identities = set()
        for ev in evidence:
            if ev.data.get("ioc_type") == "email":
                val = ev.data.get("value", "")
                if val:
                    identities.add(val)
            # Check alert data for affected users
            affected = ev.data.get("affected_identities", [])
            if isinstance(affected, list):
                for a in affected:
                    identities.add(str(a))
        return sorted(identities)

    def _extract_endpoints(self, evidence: List[EvidenceItem]) -> List[str]:
        """Extract potentially affected endpoints from evidence."""
        endpoints = set()
        for ev in evidence:
            hostname = ev.data.get("hostname") or ev.data.get("device_name") or ev.data.get("host")
            if hostname:
                endpoints.add(str(hostname))
        return sorted(endpoints)

    def _extract_servers(self, evidence: List[EvidenceItem]) -> List[str]:
        """Extract potentially affected servers from evidence."""
        servers = set()
        for ev in evidence:
            if ev.data.get("entity_type") == "server":
                servers.add(ev.data.get("entity_value", ""))
            if ev.evidence_type == "infrastructure_graph":
                for node in ev.data.get("nodes", []):
                    if node.get("type") == "server":
                        servers.add(node.get("label", ""))
        return sorted(s for s in servers if s)

    def _extract_cloud_resources(self, evidence: List[EvidenceItem]) -> List[str]:
        """Extract potentially affected cloud resources."""
        resources = set()
        for ev in evidence:
            if ev.evidence_type == "infrastructure_graph":
                for node in ev.data.get("nodes", []):
                    ntype = node.get("type", "")
                    if ntype in ("cloud", "saas", "iaas"):
                        resources.add(node.get("label", ""))
        return sorted(resources)

    def _assess_critical_assets(
        self, rc_type: RootCauseType, evidence: List[EvidenceItem],
    ) -> List[Dict[str, Any]]:
        """Identify critical assets at risk based on root cause."""
        assets = []

        # Always include core assets at risk
        core_assets = {
            RootCauseType.PHISHING_CAMPAIGN: [
                {"name": "Email System", "type": "communication", "criticality": "high"},
                {"name": "Identity Provider", "type": "authentication", "criticality": "critical"},
            ],
            RootCauseType.DATA_EXFILTRATION: [
                {"name": "Data Storage Systems", "type": "storage", "criticality": "critical"},
                {"name": "File Servers", "type": "infrastructure", "criticality": "high"},
            ],
            RootCauseType.CREDENTIAL_THEFT: [
                {"name": "Identity Provider", "type": "authentication", "criticality": "critical"},
                {"name": "Privileged Access Management", "type": "security", "criticality": "critical"},
            ],
        }

        for asset in core_assets.get(rc_type, []):
            assets.append(asset)

        return assets

    def _calculate_exposure(
        self,
        rc_type: RootCauseType,
        evidence_count: int,
        risk_score: float,
        affected_domains: List[str],
        affected_identities: List[str],
    ) -> float:
        """Calculate numerical exposure score (0-100)."""
        score = 0.0

        # Base exposure from root cause
        exposure_base = {
            RootCauseType.PHISHING_CAMPAIGN: 60,
            RootCauseType.MALWARE_INFRASTRUCTURE: 50,
            RootCauseType.CREDENTIAL_THEFT: 70,
            RootCauseType.FAKE_WEBSITE: 40,
            RootCauseType.BRAND_IMPERSONATION: 50,
            RootCauseType.MALICIOUS_HOSTING: 30,
            RootCauseType.DATA_EXFILTRATION: 85,
            RootCauseType.RECONNAISSANCE: 20,
            RootCauseType.UNKNOWN: 35,
        }
        score += exposure_base.get(rc_type, 35)

        # Adjust by risk score
        score += risk_score * 0.2

        # Adjust by evidence volume
        score += min(evidence_count * 2, 15)

        # Adjust by affected entity count
        score += min(len(affected_domains) * 5, 10)
        score += min(len(affected_identities) * 3, 10)

        return min(max(score, 0), 100)
