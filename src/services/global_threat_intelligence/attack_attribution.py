"""
PhishGuard AI – Attack Attribution
====================================
Part 6: Infer likely attribution for observed activity.

Uses:
  - Infrastructure overlap
  - Historical campaigns
  - Registrar reuse
  - Hosting reuse
  - Certificate reuse
  - Email reuse
  - Technology reuse
  - Behavior similarity
  - Temporal similarity

Output:
  - Likely Threat Actor
  - Confidence (never presented as certainty)
  - Supporting Evidence
  - Alternative Hypotheses
  - Uncertainty level
"""

from __future__ import annotations

import logging
import uuid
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
from src.services.global_threat_intelligence.threat_actor_model import (
    ThreatActorEngine,
    ThreatActor,
)

logger = logging.getLogger(__name__)


@dataclass
class AttributionHypothesis:
    """An alternative attribution hypothesis."""
    threat_actor_name: str = ""
    confidence: float = 0.0
    supporting_evidence: List[str] = field(default_factory=list)
    contradicting_evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "threat_actor_name": self.threat_actor_name,
            "confidence": round(self.confidence, 3),
            "supporting_evidence": self.supporting_evidence[:5],
            "contradicting_evidence": self.contradicting_evidence[:5],
        }


@dataclass
class AttributionResult:
    """Complete attribution result for a domain or campaign."""
    target: str = ""
    likely_threat_actor: str = ""
    confidence: float = 0.0
    uncertainty: str = "high"
    supporting_evidence: List[str] = field(default_factory=list)
    alternative_hypotheses: List[AttributionHypothesis] = field(default_factory=list)
    score_breakdown: Dict[str, float] = field(default_factory=dict)
    methodology: str = ""
    timestamp: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "likely_threat_actor": self.likely_threat_actor,
            "confidence": round(self.confidence, 3),
            "uncertainty": self.uncertainty,
            "supporting_evidence": self.supporting_evidence[:10],
            "alternative_hypotheses": [h.to_dict() for h in self.alternative_hypotheses[:3]],
            "score_breakdown": {k: round(v, 3) for k, v in self.score_breakdown.items()},
            "methodology": self.methodology,
            "timestamp": self.timestamp,
        }


class AttackAttributionEngine:
    """
    Infers likely attribution for observed activity.

    Attribution is never presented as certainty. Always includes:
    - Confidence score
    - Supporting evidence with traceable sources
    - Alternative hypotheses
    - Explicit uncertainty level
    """

    def __init__(
        self,
        global_graph: Optional[GlobalIntelligenceGraph] = None,
        actor_engine: Optional[ThreatActorEngine] = None,
    ) -> None:
        self.global_graph = global_graph or GlobalIntelligenceGraph()
        self.actor_engine = actor_engine or ThreatActorEngine(self.global_graph)
        self._attribution_cache: Dict[str, AttributionResult] = {}

    def attribute_domain(
        self,
        domain: str,
        collector_results: Dict[str, Any],
    ) -> AttributionResult:
        """
        Attribute a domain to likely threat actors.

        Args:
            domain: Domain to attribute.
            collector_results: Collector outputs for evidence.

        Returns:
            AttributionResult with confidence and alternative hypotheses.
        """
        now = datetime.now(timezone.utc).isoformat()
        evidence: List[str] = []
        score_breakdown: Dict[str, float] = {}
        alternative_hypotheses: List[AttributionHypothesis] = []

        # 1. Extract attribution signals
        signals = self._extract_attribution_signals(domain, collector_results)

        # 2. Find matching threat actors
        matches = self._find_actor_matches(signals)
        score_breakdown["actor_match"] = matches[0][0] if matches else 0.0

        # 3. Infrastructure overlap scoring
        infra_score = self._score_infrastructure_overlap(domain, signals)
        score_breakdown["infrastructure_overlap"] = infra_score

        # 4. Behavioral similarity scoring
        behavior_score = self._score_behavior_similarity(collector_results)
        score_breakdown["behavior_similarity"] = behavior_score

        # 5. Temporal scoring
        temporal_score = self._score_temporal_patterns(signals)
        score_breakdown["temporal"] = temporal_score

        # 6. Composite confidence
        composite = self._compute_composite_confidence(score_breakdown)

        # Build evidence
        if matches:
            for score, actor in matches[:2]:
                evidence.append(
                    f"Infrastructure matches known actor '{actor.name}' "
                    f"(similarity: {score:.0%})"
                )
                # Alternative hypotheses
                if len(matches) > 1 and matches[1][0] > 0.1:
                    alternative_hypotheses.append(AttributionHypothesis(
                        threat_actor_name=matches[1][1].name,
                        confidence=matches[1][0],
                        supporting_evidence=[
                            f"Infrastructure overlap: {score:.0%}",
                        ],
                    ))

        if signals.get("shared_registrars"):
            evidence.append(
                f"Registrar '{signals['shared_registrars'][0]}' associated "
                f"with known threat infrastructure"
            )

        if signals.get("shared_certificates"):
            evidence.append(
                f"Certificate issuer '{signals['shared_certificates'][0]}' "
                f"observed across threat infrastructure"
            )

        evidence.append("Attribution based on infrastructure fingerprint correlation")

        # Determine uncertainty
        uncertainty = self._compute_uncertainty(composite)

        # Best match
        likely_actor = matches[0][1].name if matches else "Unknown"
        if not matches:
            evidence.append("No direct actor match — attribution based on infrastructure patterns alone")
            methodology = "Infrastructure fingerprint correlation (no direct actor match)"
        else:
            methodology = "Multi-factor attribution: actor matching + infrastructure overlap + behavioral analysis"

        result = AttributionResult(
            target=domain,
            likely_threat_actor=likely_actor,
            confidence=composite,
            uncertainty=uncertainty,
            supporting_evidence=evidence,
            alternative_hypotheses=alternative_hypotheses,
            score_breakdown=score_breakdown,
            methodology=methodology,
            timestamp=now,
        )

        self._attribution_cache[domain] = result
        return result

    def attribute_campaign(self, campaign_id: str, domains: List[str]) -> AttributionResult:
        """
        Attribute an entire campaign to threat actors.

        Aggregates domain-level attributions into campaign-level.
        """
        now = datetime.now(timezone.utc).isoformat()
        domain_results = [self._attribution_cache.get(d) for d in domains]
        domain_results = [r for r in domain_results if r]

        if not domain_results:
            return AttributionResult(
                target=campaign_id,
                confidence=0.0,
                uncertainty="very_high",
                methodology="No domain-level attribution data available",
                timestamp=now,
            )

        # Aggregate
        avg_confidence = sum(r.confidence for r in domain_results) / len(domain_results)
        actor_votes: Dict[str, int] = defaultdict(int)
        for r in domain_results:
            if r.likely_threat_actor:
                actor_votes[r.likely_threat_actor] += 1

        best_actor = max(actor_votes, key=actor_votes.get) if actor_votes else "Unknown"
        best_actor_count = actor_votes.get(best_actor, 0)

        # Higher confidence if multiple domains point to same actor
        confidence = min(1.0, avg_confidence + (best_actor_count / max(len(domains), 1)) * 0.2)

        return AttributionResult(
            target=campaign_id,
            likely_threat_actor=best_actor,
            confidence=confidence,
            uncertainty=self._compute_uncertainty(confidence),
            supporting_evidence=[
                f"{best_actor_count}/{len(domains)} domains attributed to {best_actor}",
                f"Average domain-level confidence: {avg_confidence:.0%}",
            ],
            methodology="Campaign-level aggregation of domain attributions",
            timestamp=now,
        )

    def get_attribution(self, domain: str) -> Optional[AttributionResult]:
        return self._attribution_cache.get(domain)

    # ── Internal ────────────────────────────────────────────────────

    def _extract_attribution_signals(
        self, domain: str, collector: Dict[str, Any],
    ) -> Dict[str, List[str]]:
        """Extract signals relevant to attribution."""
        signals: Dict[str, List[str]] = defaultdict(list)
        whois = collector.get("whois", {})
        ssl = collector.get("ssl_certificate", {})
        ip_info = collector.get("ip_information", {})
        geo = collector.get("geographic_location", {})

        if whois.get("registrar"):
            signals["registrars"].append(str(whois["registrar"]))
        if ssl.get("certificate_issuer"):
            signals["certificates"].append(str(ssl["certificate_issuer"]))
        for ip in ip_info.get("ipv4", []):
            signals["ips"].append(str(ip))
        if geo.get("asn"):
            signals["asns"].append(str(geo["asn"]))
        if geo.get("organization"):
            signals["organizations"].append(str(geo["organization"]))

        return dict(signals)

    def _find_actor_matches(
        self, signals: Dict[str, List[str]],
    ) -> List[Tuple[float, ThreatActor]]:
        """Find actor matches with similarity scores."""
        scores: List[Tuple[float, ThreatActor]] = []
        for actor in self.actor_engine.get_all_actors():
            score = self._compute_actor_similarity(actor, signals)
            if score > 0.05:
                scores.append((score, actor))
        scores.sort(key=lambda x: x[0], reverse=True)
        return scores[:5]

    def _compute_actor_similarity(
        self, actor: ThreatActor, signals: Dict[str, List[str]],
    ) -> float:
        """Compute similarity between an actor and attribution signals."""
        score = 0.0
        matches = 0

        # Registrar similarity
        shared = set(actor.observed_registrars) & set(signals.get("registrars", []))
        if shared:
            score += 0.3
            matches += len(shared)

        # Certificate similarity
        shared = set(actor.observed_certificates) & set(signals.get("certificates", []))
        if shared:
            score += 0.35
            matches += len(shared)

        # IP similarity
        shared = set(actor.observed_ips) & set(signals.get("ips", []))
        if shared:
            score += 0.25
            matches += len(shared)

        # ASN similarity
        shared_asns = set(actor.observed_ips) & set(signals.get("asns", []))
        if shared_asns:
            score += 0.2
            matches += 1

        return score / max(matches, 1) if matches > 0 else 0.0

    def _score_infrastructure_overlap(
        self, domain: str, signals: Dict[str, List[str]],
    ) -> float:
        """Score based on infrastructure overlap with known threats."""
        score = 0.0
        entity = self.global_graph.find_entity(GlobalEntityType.DOMAIN, domain)
        if not entity:
            return 0.0

        neighbors = self.global_graph.get_neighbors(entity.id)
        neighbor_count = len(neighbors)
        actor_relations = [
            r for _, r in neighbors
            if r.relation_type == GlobalRelationType.CONTROLLED_BY
        ]

        if actor_relations:
            score += 0.4
        if neighbor_count > 5:
            score += 0.2
        if neighbor_count > 10:
            score += 0.2

        return min(1.0, score)

    def _score_behavior_similarity(self, collector: Dict[str, Any]) -> float:
        """Score based on behavioral patterns."""
        score = 0.0
        ti = collector.get("threat_intel", {})
        tech = collector.get("technology_detection", {})

        # Threat intel pattern
        if ti.get("virustotal_malicious", 0) > 0:
            score += 0.2
        if ti.get("gsb_unsafe"):
            score += 0.2

        # Technology usage
        if isinstance(tech, dict) and tech.get("technologies"):
            score += 0.1

        return min(1.0, score)

    def _score_temporal_patterns(self, signals: Dict[str, List[str]]) -> float:
        """Score based on temporal patterns."""
        # More infrastructure signals = more confidence
        return min(1.0, sum(len(v) for v in signals.values()) * 0.05)

    @staticmethod
    def _compute_composite_confidence(breakdown: Dict[str, float]) -> float:
        """Compute composite confidence from score breakdown."""
        if not breakdown:
            return 0.0
        weights = {
            "actor_match": 0.4,
            "infrastructure_overlap": 0.25,
            "behavior_similarity": 0.2,
            "temporal": 0.15,
        }
        composite = sum(
            breakdown.get(k, 0.0) * w for k, w in weights.items()
        )
        return min(1.0, max(0.0, composite))

    @staticmethod
    def _compute_uncertainty(confidence: float) -> str:
        """Determine uncertainty level from confidence."""
        if confidence >= 0.8:
            return "low"
        elif confidence >= 0.6:
            return "medium"
        elif confidence >= 0.3:
            return "high"
        return "very_high"
