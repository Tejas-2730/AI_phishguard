"""
PhishGuard AI – IOC Correlation Engine
========================================
Part 2: Every new scan auto-correlates against all stored IOCs,
Historical Intelligence, Global Intelligence Graph, Campaigns,
Threat Actors, Infrastructure, and Clusters.

Outputs: Matched IOCs, Correlation Score, Shared Infrastructure,
Shared Evidence, Relationship Confidence.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple
from collections import defaultdict

from src.services.enterprise_soc.ioc_repository import (
    IOCRepository,
    IOCEntry,
    IOCType,
    IOCSeverity,
)

logger = logging.getLogger(__name__)


@dataclass
class IOCCorrelationMatch:
    """A single IOC match from a scan."""
    matched_ioc: IOCEntry
    match_type: str = "exact"
    confidence: float = 1.0
    source: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)
    relationship_type: str = "associated_with"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ioc_id": self.matched_ioc.id,
            "ioc_type": self.matched_ioc.ioc_type.value,
            "ioc_value": self.matched_ioc.value,
            "match_type": self.match_type,
            "confidence": round(self.confidence, 3),
            "source": self.source,
            "relationship_type": self.relationship_type,
            "severity": self.matched_ioc.severity.value,
        }


@dataclass
class IOCCorrelationResult:
    """Result of correlating a scan against the IOC repository."""
    domain: str = ""
    matched_iocs: List[IOCCorrelationMatch] = field(default_factory=list)
    match_count: int = 0
    max_severity: IOCSeverity = IOCSeverity.LOW
    correlation_score: float = 0.0
    shared_infrastructure: List[str] = field(default_factory=list)
    related_campaigns: List[str] = field(default_factory=list)
    related_threat_actors: List[str] = field(default_factory=list)
    new_insights: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain,
            "match_count": self.match_count,
            "matches": [m.to_dict() for m in self.matched_iocs[:20]],
            "max_severity": self.max_severity.value,
            "correlation_score": round(self.correlation_score, 3),
            "shared_infrastructure": self.shared_infrastructure,
            "related_campaigns": self.related_campaigns,
            "related_threat_actors": self.related_threat_actors,
            "new_insights": self.new_insights,
        }


class IOCCorrelationEngine:
    """
    Auto-correlate every new scan against all stored IOCs and related entities.

    Integrates with:
      - IOC Repository (Part 1)
      - Phase 8 Historical Intelligence
      - Phase 9 Global Intelligence Graph, Campaigns, Threat Actors
    """

    def __init__(self, ioc_repository: IOCRepository) -> None:
        self.ioc_repo = ioc_repository
        self._cache: Dict[str, IOCCorrelationResult] = {}

    def correlate_scan(
        self,
        domain: str,
        collector_results: Dict[str, Any],
        ioc_type_filter: Optional[List[IOCType]] = None,
        min_confidence: float = 0.3,
    ) -> IOCCorrelationResult:
        """
        Correlate a scan against all stored IOCs.

        Extracts potential IOCs from collector results and matches
        against the repository. Returns matched IOCs, shared
        infrastructure, related campaigns, and threat actors.
        """
        matches: List[IOCCorrelationMatch] = []
        shared_infra: Set[str] = set()
        related_campaigns: Set[str] = set()
        related_actors: Set[str] = set()

        # Extract and match all IOC types from collector results
        extraction_methods = [
            self._match_domains,
            self._match_ips,
            self._match_urls,
            self._match_emails,
            self._match_asns,
            self._match_registrars,
            self._match_certificates,
            self._match_hosting,
            self._match_technologies,
        ]

        for method in extraction_methods:
            try:
                method_matches = method(domain, collector_results, min_confidence)
                for match in method_matches:
                    if ioc_type_filter and match.matched_ioc.ioc_type not in ioc_type_filter:
                        continue
                    matches.append(match)

                    # Collect related entities
                    shared_infra.update(match.matched_ioc.related_infrastructure)
                    related_campaigns.update(match.matched_ioc.related_campaigns)
                    related_actors.update(match.matched_ioc.related_threat_actors)

            except Exception as e:
                logger.debug("Correlation method error: %s", e)

        # Deduplicate by IOC ID
        seen: Set[str] = set()
        unique_matches: List[IOCCorrelationMatch] = []
        for m in matches:
            if m.matched_ioc.id not in seen:
                seen.add(m.matched_ioc.id)
                unique_matches.append(m)

        # Compute correlation score
        correlation_score = self._compute_correlation_score(unique_matches)

        # Determine max severity
        max_severity = IOCSeverity.LOW
        severity_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        for m in unique_matches:
            if severity_order.get(m.matched_ioc.severity.value, 0) > severity_order.get(max_severity.value, 0):
                max_severity = m.matched_ioc.severity

        # Generate insights
        insights = self._generate_insights(unique_matches, domain)

        result = IOCCorrelationResult(
            domain=domain,
            matched_iocs=unique_matches,
            match_count=len(unique_matches),
            max_severity=max_severity,
            correlation_score=correlation_score,
            shared_infrastructure=list(shared_infra),
            related_campaigns=list(related_campaigns),
            related_threat_actors=list(related_actors),
            new_insights=insights,
        )

        self._cache[domain] = result
        return result

    def get_correlation(self, domain: str) -> Optional[IOCCorrelationResult]:
        return self._cache.get(domain)

    def clear_cache(self) -> None:
        self._cache.clear()

    # ── Internal Match Methods ─────────────────────────────────────

    def _match_domains(
        self, domain: str, collector: Dict[str, Any], min_conf: float,
    ) -> List[IOCCorrelationMatch]:
        matches = []
        # Match main domain
        ioc = self.ioc_repo.find_ioc(IOCType.DOMAIN, domain)
        if ioc and ioc.confidence >= min_conf:
            matches.append(IOCCorrelationMatch(
                matched_ioc=ioc, match_type="exact",
                confidence=ioc.confidence, source="scan",
            ))

        # Match subdomains / related domains from DNS
        dns = collector.get("dns_records", {})
        for related in dns.get("cname", []) + dns.get("ns", []):
            related_ioc = self.ioc_repo.find_ioc(IOCType.DOMAIN, str(related))
            if related_ioc and related_ioc.confidence >= min_conf:
                matches.append(IOCCorrelationMatch(
                    matched_ioc=related_ioc, match_type="related",
                    confidence=related_ioc.confidence * 0.8, source="dns",
                ))
        return matches

    def _match_ips(
        self, domain: str, collector: Dict[str, Any], min_conf: float,
    ) -> List[IOCCorrelationMatch]:
        matches = []
        ip_info = collector.get("ip_information", {})
        for ip_list_key in ("ipv4", "ipv6"):
            for ip in ip_info.get(ip_list_key, []):
                ip_str = str(ip)
                ioc_type = IOCType.IPV6 if ":" in ip_str else IOCType.IPV4
                ioc = self.ioc_repo.find_ioc(ioc_type, ip_str)
                if ioc and ioc.confidence >= min_conf:
                    matches.append(IOCCorrelationMatch(
                        matched_ioc=ioc, match_type="exact",
                        confidence=ioc.confidence, source="dns",
                    ))
        return matches

    def _match_urls(
        self, domain: str, collector: Dict[str, Any], min_conf: float,
    ) -> List[IOCCorrelationMatch]:
        matches = []
        http = collector.get("http_response", {})
        final_url = http.get("final_url", "")
        if final_url:
            ioc = self.ioc_repo.find_ioc(IOCType.URL, final_url)
            if ioc and ioc.confidence >= min_conf:
                matches.append(IOCCorrelationMatch(
                    matched_ioc=ioc, match_type="exact",
                    confidence=ioc.confidence, source="http",
                ))
        return matches

    def _match_emails(
        self, domain: str, collector: Dict[str, Any], min_conf: float,
    ) -> List[IOCCorrelationMatch]:
        matches = []
        business = collector.get("business_analysis", {})
        emails = []
        if isinstance(business, dict):
            if business.get("email"):
                emails.append(str(business["email"]))
            if business.get("contact_email"):
                emails.append(str(business["contact_email"]))

        whois = collector.get("whois", {})
        if whois.get("emails"):
            emails.extend(str(e) for e in whois.get("emails", []))

        for email in set(emails):
            ioc = self.ioc_repo.find_ioc(IOCType.EMAIL, email)
            if ioc and ioc.confidence >= min_conf:
                matches.append(IOCCorrelationMatch(
                    matched_ioc=ioc, match_type="exact",
                    confidence=ioc.confidence, source="business",
                ))
        return matches

    def _match_asns(
        self, domain: str, collector: Dict[str, Any], min_conf: float,
    ) -> List[IOCCorrelationMatch]:
        matches = []
        geo = collector.get("geographic_location", {})
        asn = geo.get("asn", "")
        if asn:
            ioc = self.ioc_repo.find_ioc(IOCType.ASN, str(asn))
            if ioc and ioc.confidence >= min_conf:
                matches.append(IOCCorrelationMatch(
                    matched_ioc=ioc, match_type="exact",
                    confidence=ioc.confidence, source="geoip",
                ))
        return matches

    def _match_registrars(
        self, domain: str, collector: Dict[str, Any], min_conf: float,
    ) -> List[IOCCorrelationMatch]:
        matches = []
        whois = collector.get("whois", {})
        registrar = whois.get("registrar", "")
        if registrar:
            ioc = self.ioc_repo.find_ioc(IOCType.REGISTRAR, str(registrar))
            if ioc and ioc.confidence >= min_conf:
                matches.append(IOCCorrelationMatch(
                    matched_ioc=ioc, match_type="exact",
                    confidence=ioc.confidence, source="whois",
                ))
        return matches

    def _match_certificates(
        self, domain: str, collector: Dict[str, Any], min_conf: float,
    ) -> List[IOCCorrelationMatch]:
        matches = []
        ssl = collector.get("ssl_certificate", {})
        issuer = ssl.get("certificate_issuer", "")
        if issuer:
            ioc = self.ioc_repo.find_ioc(IOCType.CERTIFICATE, str(issuer))
            if ioc and ioc.confidence >= min_conf:
                matches.append(IOCCorrelationMatch(
                    matched_ioc=ioc, match_type="exact",
                    confidence=ioc.confidence, source="ssl",
                ))
        return matches

    def _match_hosting(
        self, domain: str, collector: Dict[str, Any], min_conf: float,
    ) -> List[IOCCorrelationMatch]:
        matches = []
        hosting = collector.get("hosting_intelligence", {})
        if isinstance(hosting, dict):
            provider = hosting.get("hosting_provider", "")
            if provider:
                ioc = self.ioc_repo.find_ioc(IOCType.HOSTING_PROVIDER, str(provider))
                if ioc and ioc.confidence >= min_conf:
                    matches.append(IOCCorrelationMatch(
                        matched_ioc=ioc, match_type="exact",
                        confidence=ioc.confidence, source="hosting",
                    ))
        return matches

    def _match_technologies(
        self, domain: str, collector: Dict[str, Any], min_conf: float,
    ) -> List[IOCCorrelationMatch]:
        matches = []
        tech = collector.get("technology_detection", {})
        if isinstance(tech, dict):
            for t in tech.get("technologies", []):
                ioc = self.ioc_repo.find_ioc(IOCType.DOMAIN, str(t))
                # Technology IOCs are less specific
                if ioc and ioc.confidence >= 0.7:
                    matches.append(IOCCorrelationMatch(
                        matched_ioc=ioc, match_type="fuzzy",
                        confidence=ioc.confidence * 0.6, source="technology",
                    ))
        return matches

    # ── Scoring & Insights ─────────────────────────────────────────

    def _compute_correlation_score(self, matches: List[IOCCorrelationMatch]) -> float:
        """Compute overall correlation score (0-1)."""
        if not matches:
            return 0.0

        # Base score from match count and confidence
        base = min(len(matches) / 10, 1.0) * 0.4

        # Severity contribution
        severity_weights = {"low": 0.0, "medium": 0.2, "high": 0.4, "critical": 0.6}
        max_sev_weight = 0.0
        for m in matches:
            w = severity_weights.get(m.matched_ioc.severity.value, 0.0)
            max_sev_weight = max(max_sev_weight, w)

        # Confidence contribution
        avg_confidence = sum(m.confidence for m in matches) / len(matches)

        score = base + (max_sev_weight * 0.3) + (avg_confidence * 0.3)
        return min(score, 1.0)

    def _generate_insights(
        self, matches: List[IOCCorrelationMatch], domain: str,
    ) -> List[str]:
        """Generate intelligence insights from matched IOCs."""
        insights = []

        if not matches:
            insights.append(f"No known IOCs matched for {domain}")
            return insights

        # Check for critical matches
        critical = [m for m in matches if m.matched_ioc.severity == IOCSeverity.CRITICAL]
        if critical:
            insights.append(
                f"Domain {domain} matched {len(critical)} critical IOCs: "
                f"{', '.join(m.matched_ioc.value[:30] for m in critical[:3])}"
            )

        # Check for campaign links
        campaigns = set()
        for m in matches:
            campaigns.update(m.matched_ioc.related_campaigns)
        if campaigns:
            insights.append(f"Matched IOCs are linked to {len(campaigns)} known campaigns")

        # Check for threat actor links
        actors = set()
        for m in matches:
            actors.update(m.matched_ioc.related_threat_actors)
        if actors:
            insights.append(f"Infrastructure overlaps with {len(actors)} known threat actors")

        # Check severity distribution
        high_sev = [m for m in matches if m.matched_ioc.severity in (IOCSeverity.HIGH, IOCSeverity.CRITICAL)]
        if len(high_sev) >= 3:
            insights.append(f"Multiple high-severity IOC matches ({len(high_sev)} total)")

        return insights
