"""
PhishGuard AI – Campaign Detection
====================================
Part 7: Detect coordinated campaigns across multiple domains.

Detects patterns like:
  50 domains -> Same hosting -> Same registrar -> Same certificate
  -> Same HTML fingerprint -> Recently created -> High blacklist overlap
  -> Campaign Cluster

Generates:
  - Campaign ID
  - Campaign Confidence
  - Shared Infrastructure
  - Shared Evidence
  - Affected Domains
"""

from __future__ import annotations

import json
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Set, Tuple
from collections import defaultdict

from src.services.historical_intelligence.infrastructure_correlation import (
    InfrastructureSignal,
    InfrastructureCluster,
    InfrastructureCorrelationEngine,
)

logger = logging.getLogger(__name__)


@dataclass
class CampaignEvidence:
    """Evidence supporting a campaign detection."""
    evidence_type: str = ""
    value: Any = None
    weight: float = 0.5
    description: str = ""


@dataclass
class CampaignCluster:
    """A detected campaign cluster."""
    id: str = ""
    label: str = ""
    confidence: float = 0.0
    domains: List[str] = field(default_factory=list)
    shared_infrastructure: Dict[str, List[str]] = field(default_factory=dict)
    evidence: List[CampaignEvidence] = field(default_factory=list)
    indicators: List[str] = field(default_factory=list)
    domain_count: int = 0
    created_at: str = ""
    average_domain_age_days: float = 0.0
    blacklist_overlap: float = 0.0
    html_fingerprint: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "confidence": round(self.confidence, 3),
            "domains": self.domains,
            "shared_infrastructure": self.shared_infrastructure,
            "evidence": [{"type": e.evidence_type, "description": e.description} for e in self.evidence],
            "indicators": self.indicators,
            "domain_count": self.domain_count,
            "created_at": self.created_at,
            "average_domain_age_days": round(self.average_domain_age_days, 1),
            "blacklist_overlap": round(self.blacklist_overlap, 3),
        }


class CampaignDetectionEngine:
    """
    Detects coordinated campaigns across multiple domains.

    Uses infrastructure correlation, domain age analysis,
    blacklist overlap, and HTML fingerprinting to identify
    clusters of domains that are likely part of the same
    phishing or scam campaign.
    """

    def __init__(
        self,
        infrastructure_engine: Optional[InfrastructureCorrelationEngine] = None,
    ) -> None:
        self.infrastructure_engine = infrastructure_engine or InfrastructureCorrelationEngine()
        self._campaigns: Dict[str, CampaignCluster] = {}

    def detect_campaigns(
        self,
        all_signals: Dict[str, List[InfrastructureSignal]],
        domain_collectors: Dict[str, Dict[str, Any]],
    ) -> List[CampaignCluster]:
        """
        Detect coordinated campaigns from domain signals and collector data.

        Args:
            all_signals: Dict mapping domain -> infrastructure signals.
            domain_collectors: Dict mapping domain -> collector results.

        Returns:
            List of detected CampaignCluster objects.
        """
        # Step 1: Get infrastructure clusters
        infra_clusters = self.infrastructure_engine.build_clusters_from_signals(all_signals)

        campaigns: List[CampaignCluster] = []

        for cluster in infra_clusters:
            evidence: List[CampaignEvidence] = []
            indicators: List[str] = []

            # Step 2: Check domain age (recently created domains are suspicious)
            ages = []
            for domain in cluster.domains:
                collector = domain_collectors.get(domain, {})
                whois = collector.get("whois", {})
                age = whois.get("domain_age_days", 365)
                if isinstance(age, (int, float)):
                    ages.append(float(age))

            avg_age = sum(ages) / max(len(ages), 1) if ages else 365

            if avg_age < 90:
                evidence.append(CampaignEvidence(
                    evidence_type="recent_domains",
                    value=avg_age,
                    weight=0.8,
                    description=f"Average domain age is {avg_age:.0f} days — all domains are very recent",
                ))
                indicators.append("recently_created_domains")
            elif avg_age < 365:
                evidence.append(CampaignEvidence(
                    evidence_type="recent_domains",
                    value=avg_age,
                    weight=0.4,
                    description=f"Average domain age is {avg_age:.0f} days — some domains are recent",
                ))

            # Step 3: Check blacklist overlap
            blacklist_counts = []
            for domain in cluster.domains:
                collector = domain_collectors.get(domain, {})
                ti = collector.get("threat_intel", {})
                vt_mal = ti.get("virustotal_malicious", 0)
                gsb = ti.get("gsb_unsafe", False)
                if vt_mal and int(vt_mal) > 0:
                    blacklist_counts.append(1)
                elif gsb:
                    blacklist_counts.append(1)
                else:
                    blacklist_counts.append(0)

            blacklist_rate = sum(blacklist_counts) / max(len(blacklist_counts), 1)
            if blacklist_rate >= 0.5:
                evidence.append(CampaignEvidence(
                    evidence_type="blacklist_overlap",
                    value=blacklist_rate,
                    weight=0.9,
                    description=f"{int(blacklist_rate * 100)}% of domains are blacklisted — high overlap",
                ))
                indicators.append("high_blacklist_overlap")

            # Step 4: Check for shared certificate
            certs = defaultdict(list)
            for domain in cluster.domains:
                collector = domain_collectors.get(domain, {})
                ssl = collector.get("ssl_certificate", {})
                issuer = ssl.get("certificate_issuer", "")
                if issuer:
                    certs[issuer].append(domain)

            for issuer, domains_with_cert in certs.items():
                if len(domains_with_cert) >= 3:
                    evidence.append(CampaignEvidence(
                        evidence_type="shared_certificate",
                        value=issuer,
                        weight=0.7,
                        description=f"{len(domains_with_cert)} domains share certificate issuer: {issuer}",
                    ))
                    indicators.append("shared_certificate")

            # Step 5: Check for shared registrar (strong signal)
            registrars = cluster.shared_infrastructure.get("registrar", [])
            if len(registrars) == 1 and len(cluster.domains) >= 3:
                evidence.append(CampaignEvidence(
                    evidence_type="shared_registrar",
                    value=registrars[0],
                    weight=0.6,
                    description=f"All domains registered through: {registrars[0]}",
                ))
                indicators.append("shared_registrar")

            # Step 6: Check for shared hosting
            hosting = cluster.shared_infrastructure.get("hosting_provider", [])
            if len(hosting) <= 2 and len(cluster.domains) >= 3:
                evidence.append(CampaignEvidence(
                    evidence_type="shared_hosting",
                    value=hosting,
                    weight=0.5,
                    description=f"Domains share hosting providers: {', '.join(hosting)}",
                ))
                indicators.append("shared_hosting")

            # Step 7: Check for similar HTML (via HTTP response)
            html_fingerprints: Dict[str, List[str]] = defaultdict(list)
            for domain in cluster.domains:
                collector = domain_collectors.get(domain, {})
                http = collector.get("http_response", {})
                body = http.get("response_text", "")
                if body:
                    # Simple fingerprint: first 500 chars + status code
                    fp = f"{http.get('status_code', '')}:{body[:500]}"
                    html_fingerprints[fp].append(domain)

            for fp, domains_with_fp in html_fingerprints.items():
                if len(domains_with_fp) >= 3:
                    evidence.append(CampaignEvidence(
                        evidence_type="similar_html",
                        value=f"fingerprint matches {len(domains_with_fp)} domains",
                        weight=0.85,
                        description=f"{len(domains_with_fp)} domains share similar HTML structure",
                    ))
                    indicators.append("similar_html_fingerprint")

            # Compute overall campaign confidence
            confidence = self._compute_campaign_confidence(evidence, len(cluster.domains))

            # Only report if confidence is meaningful
            if confidence >= 0.3 and len(cluster.domains) >= 2:
                now = datetime.now(timezone.utc).isoformat()
                campaign = CampaignCluster(
                    id=str(uuid.uuid4()),
                    label=f"Campaign: {', '.join(cluster.domains[:3])}",
                    confidence=confidence,
                    domains=cluster.domains,
                    shared_infrastructure=cluster.shared_entities,
                    evidence=evidence,
                    indicators=list(set(indicators)),
                    domain_count=len(cluster.domains),
                    created_at=now,
                    average_domain_age_days=avg_age,
                    blacklist_overlap=blacklist_rate,
                    html_fingerprint=list(html_fingerprints.keys())[0] if html_fingerprints else None,
                )
                campaigns.append(campaign)
                self._campaigns[campaign.id] = campaign

        return sorted(campaigns, key=lambda c: c.confidence, reverse=True)

    def get_campaign(self, campaign_id: str) -> Optional[CampaignCluster]:
        return self._campaigns.get(campaign_id)

    def get_all_campaigns(self) -> List[CampaignCluster]:
        return list(self._campaigns.values())

    def get_campaigns_for_domain(self, domain: str) -> List[CampaignCluster]:
        """Get all campaigns that include a specific domain."""
        return [c for c in self._campaigns.values() if domain in c.domains]

    def merge_campaigns(
        self, campaigns: List[CampaignCluster]
    ) -> List[CampaignCluster]:
        """
        Merge overlapping campaigns into larger clusters.

        Two campaigns are merged if they share at least one domain.
        """
        if not campaigns:
            return []

        # Build adjacency based on domain overlap
        merged = []
        visited = set()

        for i, campaign in enumerate(campaigns):
            if i in visited:
                continue
            merged_set = set(campaign.domains)
            merged_evidence = list(campaign.evidence)
            merged_indicators = set(campaign.indicators)
            merged_infra: Dict[str, List[str]] = {
                k: list(v) for k, v in campaign.shared_infrastructure.items()
            }
            visited.add(i)

            for j, other in enumerate(campaigns):
                if j in visited:
                    continue
                if merged_set & set(other.domains):
                    merged_set.update(other.domains)
                    merged_evidence.extend(other.evidence)
                    merged_indicators.update(other.indicators)
                    for k, v in other.shared_infrastructure.items():
                        if k not in merged_infra:
                            merged_infra[k] = []
                        for item in v:
                            if item not in merged_infra[k]:
                                merged_infra[k].append(item)
                    visited.add(j)

            merged_domains = list(merged_set)
            confidence = self._compute_campaign_confidence(
                merged_evidence, len(merged_domains)
            )

            merged_campaign = CampaignCluster(
                id=str(uuid.uuid4()),
                label=f"Merged Campaign ({len(merged_domains)} domains)",
                confidence=confidence,
                domains=merged_domains,
                shared_infrastructure=merged_infra,
                evidence=merged_evidence,
                indicators=list(merged_indicators),
                domain_count=len(merged_domains),
                created_at=datetime.now(timezone.utc).isoformat(),
            )
            merged.append(merged_campaign)
            self._campaigns[merged_campaign.id] = merged_campaign

        return sorted(merged, key=lambda c: c.confidence, reverse=True)

    def clear(self) -> None:
        self._campaigns.clear()

    @staticmethod
    def _compute_campaign_confidence(
        evidence: List[CampaignEvidence],
        domain_count: int,
    ) -> float:
        """
        Compute overall campaign confidence from evidence weights.

        Combines evidence weights and domain count into a single score.
        """
        if not evidence:
            return 0.0

        # Weighted evidence score
        evidence_score = sum(e.weight for e in evidence) / max(len(evidence), 1)

        # Domain count bonus (more domains = more confidence in campaign)
        domain_bonus = min(0.3, domain_count * 0.03)

        confidence = min(1.0, evidence_score * 0.7 + domain_bonus)
        return round(confidence, 3)
