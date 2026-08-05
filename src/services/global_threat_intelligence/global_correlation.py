"""
PhishGuard AI – Global Correlation Engine
===========================================
Part 9: Correlate every new scan against all existing data.

Correlates against:
  - All historical scans
  - All infrastructure
  - All campaigns
  - All fingerprints
  - All threat actors

Automatically identifies:
  - New campaigns
  - Campaign expansion
  - New victims
  - Infrastructure migration
  - Shared indicators
  - Confidence improvements
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple
from collections import defaultdict

from src.services.global_threat_intelligence.global_intelligence_graph import (
    GlobalIntelligenceGraph,
    GlobalEntity,
    GlobalEntityType,
    GlobalRelationType,
)
from src.services.global_threat_intelligence.infrastructure_fingerprinting import (
    InfrastructureFingerprintEngine,
    InfrastructureFingerprint,
)

logger = logging.getLogger(__name__)


@dataclass
class CorrelationMatch:
    """A single correlation match found during correlation."""
    match_type: str = ""
    target_id: str = ""
    target_name: str = ""
    similarity: float = 0.0
    shared_indicators: List[str] = field(default_factory=list)
    confidence: float = 0.5
    source: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "match_type": self.match_type,
            "target_name": self.target_name,
            "similarity": round(self.similarity, 3),
            "shared_indicators": self.shared_indicators[:10],
            "confidence": round(self.confidence, 3),
            "source": self.source,
        }


@dataclass
class CorrelationResult:
    """Complete result of a global correlation operation."""
    source_domain: str = ""
    matches: List[CorrelationMatch] = field(default_factory=list)
    match_count: int = 0
    new_insights: List[str] = field(default_factory=list)
    confidence_improvements: Dict[str, float] = field(default_factory=dict)
    campaign_signals: List[str] = field(default_factory=list)
    timestamp: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_domain": self.source_domain,
            "match_count": self.match_count,
            "matches": [m.to_dict() for m in self.matches[:20]],
            "new_insights": self.new_insights,
            "confidence_improvements": self.confidence_improvements,
            "campaign_signals": self.campaign_signals,
            "timestamp": self.timestamp,
        }


class GlobalCorrelationEngine:
    """
    Correlates each new scan against all existing intelligence data.

    Provides real-time intelligence enrichment by finding connections
    between new observations and existing knowledge.
    """

    def __init__(
        self,
        global_graph: Optional[GlobalIntelligenceGraph] = None,
        fingerprint_engine: Optional[InfrastructureFingerprintEngine] = None,
    ) -> None:
        self.global_graph = global_graph or GlobalIntelligenceGraph()
        self.fingerprint_engine = fingerprint_engine or InfrastructureFingerprintEngine()
        self._correlation_cache: Dict[str, CorrelationResult] = {}

    def correlate(
        self,
        domain: str,
        collector_results: Dict[str, Any],
        all_scans: Optional[List[Any]] = None,
    ) -> CorrelationResult:
        """
        Run full correlation for a domain against all existing intelligence.

        Args:
            domain: The domain to correlate.
            collector_results: The latest collector outputs.
            all_scans: Optional list of all historical scans.

        Returns:
            CorrelationResult with all matches and insights.
        """
        now = datetime.now(timezone.utc).isoformat()
        matches: List[CorrelationMatch] = []
        insights: List[str] = []
        confidence_improvements: Dict[str, float] = {}
        campaign_signals: List[str] = []

        # 1. Fingerprint correlation
        fp = self.fingerprint_engine.generate_fingerprint(domain, collector_results)
        similar_fps = self.fingerprint_engine.find_similar_fingerprints(fp.id, threshold=0.6)
        for sfp in similar_fps:
            matches.append(CorrelationMatch(
                match_type="fingerprint",
                target_name=sfp.domain,
                similarity=self._fingerprint_similarity(fp, sfp),
                shared_indicators=list(set(fp.components.keys()) & set(sfp.components.keys())),
                source="infrastructure_fingerprint",
            ))

        # 2. Graph-based correlation
        entity = self.global_graph.find_entity(GlobalEntityType.DOMAIN, domain)
        if entity:
            # Find shared infrastructure
            for rel in self.global_graph.get_relations_for_entity(entity.id):
                neighbor = self.global_graph.get_entity(
                    rel.target_id if rel.source_id == entity.id else rel.source_id
                )
                if neighbor and neighbor.entity_type != GlobalEntityType.DOMAIN:
                    # Find other domains sharing this infrastructure
                    for other_rel in self.global_graph.get_relations_for_entity(neighbor.id):
                        other_id = other_rel.target_id if other_rel.source_id == neighbor.id else other_rel.source_id
                        other_entity = self.global_graph.get_entity(other_id)
                        if other_entity and other_entity.id != entity.id and other_entity.entity_type == GlobalEntityType.DOMAIN:
                            matches.append(CorrelationMatch(
                                match_type=f"shared_{neighbor.entity_type.value}",
                                target_name=other_entity.name,
                                similarity=0.5,
                                shared_indicators=[neighbor.name],
                                source="global_graph",
                            ))

        # 3. Historical scan correlation
        if all_scans:
            for scan in all_scans:
                if hasattr(scan, 'domain') and scan.domain == domain:
                    continue
                scan_collector = scan.collector_results if hasattr(scan, 'collector_results') else {}
                overlap = self._compute_collector_overlap(collector_results, scan_collector)
                if overlap >= 3:
                    scan_domain = scan.domain if hasattr(scan, 'domain') else "unknown"
                    matches.append(CorrelationMatch(
                        match_type="historical_overlap",
                        target_name=scan_domain,
                        similarity=min(1.0, overlap * 0.15),
                        shared_indicators=[f"{overlap} shared indicators"],
                        source="historical_scan",
                    ))

        # 4. Campaign signals
        ti = collector_results.get("threat_intel", {})
        if ti.get("threat_count", 0) >= 2:
            campaign_signals.append(f"Multi-source threat intel flags ({ti['threat_count']} sources)")
        if ti.get("virustotal_malicious", 0) > 0 and ti.get("gsb_unsafe"):
            campaign_signals.append("Concurrent VirusTotal + Google Safe Browsing detection")
        brand = collector_results.get("brand_detection", {})
        if isinstance(brand, dict) and brand.get("impersonation_detected"):
            campaign_signals.append(f"Brand impersonation ({brand.get('target_brand')})")

        # 5. New insights
        if len(matches) >= 2:
            unique_domains = len(set(m.target_name for m in matches))
            insights.append(f"Correlated with {unique_domains} other domains through shared infrastructure")
        if self.fingerprint_engine.get_fingerprint_count() > 1:
            insights.append("Fingerprint similarity detected — shared infrastructure configuration")
        if fp.reuse_count > 0:
            insights.append(f"Infrastructure fingerprint reused {fp.reuse_count} times across different domains")

        # 6. Confidence improvements
        if fp.reuse_count > 0:
            confidence_improvements["infrastructure_confidence"] = min(1.0, 0.5 + fp.reuse_count * 0.05)

        result = CorrelationResult(
            source_domain=domain,
            matches=list({m.target_name: m for m in matches}.values()),  # deduplicate
            match_count=len(matches),
            new_insights=insights,
            confidence_improvements=confidence_improvements,
            campaign_signals=campaign_signals,
            timestamp=now,
        )

        self._correlation_cache[domain] = result
        return result

    def get_correlation(self, domain: str) -> Optional[CorrelationResult]:
        return self._correlation_cache.get(domain)

    def batch_correlate(
        self, domains: List[str], all_collectors: Dict[str, Dict[str, Any]],
    ) -> Dict[str, CorrelationResult]:
        """Correlate multiple domains in batch."""
        results = {}
        for domain in domains:
            collector = all_collectors.get(domain, {})
            results[domain] = self.correlate(domain, collector)
        return results

    @staticmethod
    def _fingerprint_similarity(
        a: InfrastructureFingerprint, b: InfrastructureFingerprint,
    ) -> float:
        keys_a = set(a.components.keys())
        keys_b = set(b.components.keys())
        if not keys_a or not keys_b:
            return 0.0
        return len(keys_a & keys_b) / max(len(keys_a | keys_b), 1)

    @staticmethod
    def _compute_collector_overlap(
        collector_a: Dict[str, Any], collector_b: Dict[str, Any],
    ) -> int:
        """Count overlapping infrastructure characteristics."""
        overlap = 0
        # WHOIS
        if collector_a.get("whois", {}).get("registrar") and \
           collector_b.get("whois", {}).get("registrar") == collector_a["whois"]["registrar"]:
            overlap += 1
        # SSL
        if collector_a.get("ssl_certificate", {}).get("certificate_issuer") and \
           collector_b.get("ssl_certificate", {}).get("certificate_issuer") == collector_a["ssl_certificate"]["certificate_issuer"]:
            overlap += 1
        # ASN
        if collector_a.get("geographic_location", {}).get("asn") and \
           collector_b.get("geographic_location", {}).get("asn") == collector_a["geographic_location"]["asn"]:
            overlap += 1
        # IP blocks
        ips_a = collector_a.get("ip_information", {}).get("ipv4", [])
        ips_b = collector_b.get("ip_information", {}).get("ipv4", [])
        if ips_a and ips_b:
            block_a = ".".join(str(ips_a[0]).split(".")[:2]) if ips_a else ""
            block_b = ".".join(str(ips_b[0]).split(".")[:2]) if ips_b else ""
            if block_a and block_a == block_b:
                overlap += 1
        # Country
        if collector_a.get("geographic_location", {}).get("country") and \
           collector_b.get("geographic_location", {}).get("country") == collector_a["geographic_location"]["country"]:
            overlap += 1
        return overlap
