"""
PhishGuard AI – Threat Actor Model
====================================
Part 2: Emergent Threat Actor subsystem.

Actors are NOT manually created. They emerge through correlation
of infrastructure, campaigns, fingerprints, and behavior.

Each actor contains:
  - Actor ID, Aliases, Confidence
  - Motivation, Objectives
  - Known Campaigns, Infrastructure, Techniques, Victims
  - Observed Domains, IPs, Certificates, Registrars
  - Timeline, Risk Rating, Confidence History
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set
from collections import defaultdict

from src.services.global_threat_intelligence.global_intelligence_graph import (
    GlobalIntelligenceGraph,
    GlobalEntity,
    GlobalRelation,
    GlobalEntityType,
    GlobalRelationType,
)

logger = logging.getLogger(__name__)


@dataclass
class ActorAttribute:
    """An attribute or characteristic of a threat actor."""
    key: str = ""
    value: Any = None
    confidence: float = 0.5
    source: str = ""
    timestamp: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "key": self.key,
            "value": self.value,
            "confidence": round(self.confidence, 3),
            "source": self.source,
            "timestamp": self.timestamp,
        }


@dataclass
class ActorRelationship:
    """A relationship between this actor and another entity."""
    target_type: str = ""
    target_name: str = ""
    relationship: str = ""
    confidence: float = 0.5
    first_seen: str = ""
    last_seen: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target_type": self.target_type,
            "target_name": self.target_name,
            "relationship": self.relationship,
            "confidence": round(self.confidence, 3),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        }


@dataclass
class ThreatActor:
    """A threat actor that emerged through correlation."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = ""
    aliases: List[str] = field(default_factory=list)
    confidence: float = 0.5
    motivation: str = ""
    objectives: List[str] = field(default_factory=list)

    # Known associations
    known_campaigns: List[str] = field(default_factory=list)
    known_infrastructure: List[str] = field(default_factory=list)
    known_techniques: List[str] = field(default_factory=list)
    known_victims: List[str] = field(default_factory=list)

    # Observed indicators
    observed_domains: List[str] = field(default_factory=list)
    observed_ips: List[str] = field(default_factory=list)
    observed_certificates: List[str] = field(default_factory=list)
    observed_registrars: List[str] = field(default_factory=list)

    # Timeline
    first_observed: str = ""
    last_observed: str = ""
    timeline: List[Dict[str, Any]] = field(default_factory=list)

    # Scoring
    risk_rating: str = "medium"
    confidence_history: List[Dict[str, Any]] = field(default_factory=list)

    # Analyst context
    analyst_notes: List[str] = field(default_factory=list)
    attributes: Dict[str, ActorAttribute] = field(default_factory=dict)
    relationships: List[ActorRelationship] = field(default_factory=list)
    evidence_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "aliases": self.aliases,
            "confidence": round(self.confidence, 3),
            "motivation": self.motivation,
            "objectives": self.objectives,
            "known_campaigns": self.known_campaigns[:20],
            "known_infrastructure": self.known_infrastructure[:20],
            "known_techniques": self.known_techniques[:20],
            "known_victims": self.known_victims[:20],
            "observed_domains": self.observed_domains[:50],
            "observed_ips": self.observed_ips[:50],
            "observed_certificates": self.observed_certificates[:20],
            "observed_registrars": self.observed_registrars[:20],
            "first_observed": self.first_observed,
            "last_observed": self.last_observed,
            "timeline": self.timeline[-50:],
            "risk_rating": self.risk_rating,
            "confidence_history": self.confidence_history[-50:],
            "evidence_count": self.evidence_count,
            "attributes": {k: v.to_dict() for k, v in self.attributes.items()},
            "relationships": [r.to_dict() for r in self.relationships[:50]],
        }


class ThreatActorEngine:
    """
    Emergent Threat Actor profiling engine.

    Threat actors are never created manually. They emerge through
    correlation of shared infrastructure, campaign participation,
    and behavioral patterns across multiple domains.
    """

    def __init__(self, global_graph: Optional[GlobalIntelligenceGraph] = None) -> None:
        self.global_graph = global_graph or GlobalIntelligenceGraph()
        self._actors: Dict[str, ThreatActor] = {}
        self._domain_actor_map: Dict[str, Set[str]] = defaultdict(set)

    def ingest_scan(
        self,
        domain: str,
        collector_results: Dict[str, Any],
    ) -> Optional[ThreatActor]:
        """
        Process a scan and update actor profiles.

        Returns an existing or new ThreatActor if correlations are found.
        """
        # Extract signals that could indicate actor association
        signals = self._extract_actor_signals(domain, collector_results)

        # Find if any existing actor matches these signals
        matched_actors = self._find_matching_actors(signals)

        if matched_actors:
            # Merge into the best-matching actor
            primary = matched_actors[0]
            self._update_actor(primary, domain, signals, collector_results)
            return primary

        # If signals suggest a new actor, create one
        if self._should_create_actor(signals):
            actor = self._create_actor(domain, signals, collector_results)
            self._actors[actor.id] = actor
            self._domain_actor_map[domain].add(actor.id)
            # Register in global graph
            self._register_actor_in_graph(actor)
            return actor

        return None

    def get_actor(self, actor_id: str) -> Optional[ThreatActor]:
        return self._actors.get(actor_id)

    def get_actors_for_domain(self, domain: str) -> List[ThreatActor]:
        actor_ids = self._domain_actor_map.get(domain, set())
        return [self._actors[a] for a in actor_ids if a in self._actors]

    def get_all_actors(self) -> List[ThreatActor]:
        return list(self._actors.values())

    def search_actors(self, query: str) -> List[ThreatActor]:
        q = query.lower()
        results = []
        for actor in self._actors.values():
            if q in actor.name.lower():
                results.append(actor)
                continue
            for alias in actor.aliases:
                if q in alias.lower():
                    results.append(actor)
                    break
        return results[:20]

    def merge_actors(self, actor_a_id: str, actor_b_id: str) -> Optional[ThreatActor]:
        """Merge two actors into one (when correlation reveals they're the same)."""
        if actor_a_id not in self._actors or actor_b_id not in self._actors:
            return None

        primary = self._actors[actor_a_id]
        secondary = self._actors[actor_b_id]

        # Merge all data
        primary.aliases.extend(a for a in secondary.aliases if a not in primary.aliases)
        primary.aliases = list(set(primary.aliases))
        primary.confidence = max(primary.confidence, secondary.confidence)
        primary.known_campaigns = list(set(primary.known_campaigns + secondary.known_campaigns))
        primary.known_infrastructure = list(set(primary.known_infrastructure + secondary.known_infrastructure))
        primary.known_techniques = list(set(primary.known_techniques + secondary.known_techniques))
        primary.known_victims = list(set(primary.known_victims + secondary.known_victims))
        primary.observed_domains = list(set(primary.observed_domains + secondary.observed_domains))
        primary.observed_ips = list(set(primary.observed_ips + secondary.observed_ips))
        primary.observed_certificates = list(set(primary.observed_certificates + secondary.observed_certificates))
        primary.observed_registrars = list(set(primary.observed_registrars + secondary.observed_registrars))
        primary.timeline.extend(secondary.timeline)
        primary.timeline = sorted(primary.timeline, key=lambda x: x.get("timestamp", ""))
        primary.evidence_count += secondary.evidence_count
        primary.risk_rating = self._compute_risk_rating(primary)

        # Update domain mapping
        for domain in secondary.observed_domains:
            self._domain_actor_map[domain].discard(actor_b_id)
            self._domain_actor_map[domain].add(actor_a_id)

        del self._actors[actor_b_id]
        return primary

    def get_actor_summary(self, actor_id: str) -> Dict[str, Any]:
        """Get a summary of the actor for API responses."""
        actor = self._actors.get(actor_id)
        if not actor:
            return {}
        return {
            "id": actor.id,
            "name": actor.name,
            "aliases": actor.aliases[:5],
            "confidence": actor.confidence,
            "motivation": actor.motivation,
            "risk_rating": actor.risk_rating,
            "campaign_count": len(actor.known_campaigns),
            "infrastructure_count": len(actor.known_infrastructure),
            "domain_count": len(actor.observed_domains),
            "ip_count": len(actor.observed_ips),
            "first_observed": actor.first_observed,
            "last_observed": actor.last_observed,
            "evidence_count": actor.evidence_count,
        }

    # ── Internal ────────────────────────────────────────────────────

    def _extract_actor_signals(
        self, domain: str, collector: Dict[str, Any],
    ) -> Dict[str, List[str]]:
        """Extract signals that could identify a threat actor."""
        signals: Dict[str, List[str]] = defaultdict(list)

        # WHOIS signals
        whois = collector.get("whois", {})
        if whois.get("registrar"):
            signals["registrars"].append(str(whois["registrar"]))
        if whois.get("registrant_country"):
            signals["countries"].append(str(whois["registrant_country"]))

        # Email from business analysis
        business = collector.get("business_analysis", {})
        if isinstance(business, dict) and business.get("email"):
            signals["emails"].append(str(business["email"]))

        # IP signals
        ip_info = collector.get("ip_information", {})
        for ip in ip_info.get("ipv4", []):
            signals["ips"].append(str(ip))
        for ip in ip_info.get("ipv6", []):
            signals["ips"].append(str(ip))

        # ASN
        geo = collector.get("geographic_location", {})
        if geo.get("asn"):
            signals["asns"].append(str(geo["asn"]))

        # SSL certificate
        ssl = collector.get("ssl_certificate", {})
        if ssl.get("certificate_issuer"):
            signals["certificates"].append(str(ssl["certificate_issuer"]))

        # Technologies (specific toolkits)
        tech = collector.get("technology_detection", {})
        if isinstance(tech, dict):
            for t in tech.get("technologies", []):
                signals["technologies"].append(str(t))

        # Threat intel overlap
        ti = collector.get("threat_intel", {})
        if ti.get("virustotal_malicious", 0):
            signals["blacklists"].append("virustotal")
        if ti.get("gsb_unsafe"):
            signals["blacklists"].append("google_safe_browsing")

        return dict(signals)

    def _find_matching_actors(self, signals: Dict[str, List[str]]) -> List[ThreatActor]:
        """Find actors matching the given signals."""
        scores: List[Tuple[float, ThreatActor]] = []

        for actor in self._actors.values():
            score = 0.0
            matches = 0

            # Check registrar overlap
            shared_registrars = set(actor.observed_registrars) & set(signals.get("registrars", []))
            if shared_registrars:
                score += min(0.4, len(shared_registrars) * 0.2)
                matches += len(shared_registrars)

            # Check IP overlap
            shared_ips = set(actor.observed_ips) & set(signals.get("ips", []))
            if shared_ips:
                score += min(0.5, len(shared_ips) * 0.25)
                matches += len(shared_ips)

            # Check ASN overlap
            shared_asns = set(actor.observed_ips) & set(signals.get("asns", []))
            if shared_asns:
                score += 0.3
                matches += 1

            # Check certificate overlap
            shared_certs = set(actor.observed_certificates) & set(signals.get("certificates", []))
            if shared_certs:
                score += min(0.6, len(shared_certs) * 0.3)
                matches += len(shared_certs)

            # Check technology overlap
            shared_techs = set(actor.known_techniques) & set(signals.get("technologies", []))
            if shared_techs:
                score += min(0.3, len(shared_techs) * 0.1)
                matches += len(shared_techs)

            if matches > 0:
                scores.append((score / max(matches, 1), actor))

        scores.sort(key=lambda x: x[0], reverse=True)
        return [a for s, a in scores if s >= 0.15]

    def _should_create_actor(self, signals: Dict[str, List[str]]) -> bool:
        """Determine if signals are strong enough to create a new actor."""
        risk_count = len(signals.get("blacklists", []))
        infra_count = sum(len(v) for v in signals.values())
        return risk_count >= 1 and infra_count >= 3

    def _create_actor(
        self, domain: str, signals: Dict[str, List[str]], collector: Dict[str, Any],
    ) -> ThreatActor:
        """Create a new emergent threat actor."""
        now = datetime.now(timezone.utc).isoformat()

        # Generate a name from the most unique signal
        name = self._generate_actor_name(signals)

        # Determine motivation
        motivation = self._infer_motivation(collector)

        actor = ThreatActor(
            name=name,
            confidence=0.3,
            motivation=motivation,
            first_observed=now,
            last_observed=now,
            observed_domains=[domain],
            observed_ips=signals.get("ips", []),
            observed_certificates=signals.get("certificates", []),
            observed_registrars=signals.get("registrars", []),
            timeline=[{
                "timestamp": now,
                "event": "actor_emerged",
                "domain": domain,
                "signals": {k: v[:3] for k, v in signals.items()},
            }],
            risk_rating=self._compute_initial_risk_rating(signals),
            evidence_count=sum(len(v) for v in signals.values()),
        )
        return actor

    def _update_actor(
        self, actor: ThreatActor, domain: str,
        signals: Dict[str, List[str]], collector: Dict[str, Any],
    ) -> None:
        """Update an existing actor with new signals."""
        now = datetime.now(timezone.utc).isoformat()
        actor.last_observed = now
        actor.confidence = min(1.0, actor.confidence + 0.05)
        actor.evidence_count += sum(len(v) for v in signals.values())

        if domain not in actor.observed_domains:
            actor.observed_domains.append(domain)

        for ip in signals.get("ips", []):
            if ip not in actor.observed_ips:
                actor.observed_ips.append(ip)

        for cert in signals.get("certificates", []):
            if cert not in actor.observed_certificates:
                actor.observed_certificates.append(cert)

        for reg in signals.get("registrars", []):
            if reg not in actor.observed_registrars:
                actor.observed_registrars.append(reg)

        actor.timeline.append({
            "timestamp": now,
            "event": "infrastructure_observed",
            "domain": domain,
        })

        actor.confidence_history.append({
            "timestamp": now,
            "confidence": actor.confidence,
        })

        self._domain_actor_map[domain].add(actor.id)

    def _register_actor_in_graph(self, actor: ThreatActor) -> None:
        """Register the threat actor in the global intelligence graph."""
        entity = self.global_graph.add_entity(
            GlobalEntityType.THREAT_ACTOR,
            actor.name,
            label=f"Threat Actor: {actor.name}",
            properties={
                "aliases": actor.aliases,
                "motivation": actor.motivation,
                "risk_rating": actor.risk_rating,
            },
            confidence=actor.confidence,
            source="threat_actor_engine",
            risk_score=self._risk_to_score(actor.risk_rating),
        )
        # Register domains
        for domain in actor.observed_domains:
            domain_entity = self.global_graph.find_entity(GlobalEntityType.DOMAIN, domain)
            if domain_entity:
                self.global_graph.add_relation(
                    entity.id, domain_entity.id,
                    GlobalRelationType.CONTROLLED_BY,
                    confidence=actor.confidence,
                    source="threat_actor_engine",
                )

    @staticmethod
    def _generate_actor_name(signals: Dict[str, List[str]]) -> str:
        """Generate a descriptive name for the actor based on signals."""
        parts = []
        if signals.get("registrars"):
            parts.append(signals["registrars"][0].split()[0])
        if signals.get("asns"):
            parts.append(f"AS{signals['asns'][0]}")
        if signals.get("countries"):
            parts.append(signals["countries"][0])
        if not parts:
            parts.append("Unknown")
        return f"Actor-{'-'.join(parts)}"

    @staticmethod
    def _infer_motivation(collector: Dict[str, Any]) -> str:
        """Infer potential motivation from collector data."""
        brand = collector.get("brand_detection", {})
        if isinstance(brand, dict) and brand.get("impersonation_detected"):
            return f"Financial - Impersonates {brand.get('target_brand', 'unknown')}"
        threat_intel = collector.get("threat_intel", {})
        if threat_intel.get("virustotal_malicious", 0) > 5:
            return "Widespread phishing campaign"
        return "Unknown"

    @staticmethod
    def _compute_initial_risk_rating(signals: Dict[str, List[str]]) -> str:
        blacklist_count = len(signals.get("blacklists", []))
        if blacklist_count >= 2:
            return "critical"
        elif blacklist_count >= 1:
            return "high"
        return "medium"

    @staticmethod
    def _compute_risk_rating(actor: ThreatActor) -> str:
        """Compute risk rating based on actor's profile."""
        score = 0
        score += min(25, len(actor.observed_domains) * 2)
        score += min(20, len(actor.known_victims) * 5)
        score += min(15, len(actor.known_campaigns) * 3)
        if actor.motivation and "Financial" in actor.motivation:
            score += 15
        if actor.motivation and "Widespread" in actor.motivation:
            score += 10
        if score >= 70:
            return "critical"
        elif score >= 50:
            return "high"
        elif score >= 30:
            return "medium"
        return "low"

    @staticmethod
    def _risk_to_score(rating: str) -> float:
        mapping = {"critical": 90, "high": 70, "medium": 40, "low": 15}
        return mapping.get(rating, 40)
