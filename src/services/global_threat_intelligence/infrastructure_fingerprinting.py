"""
PhishGuard AI – Infrastructure Fingerprinting
===============================================
Part 3: Generate reusable fingerprints for infrastructure identification.

Fingerprint components:
  WHOIS, ASN, Hosting, Certificates, TLS, HTTP Headers,
  Favicon Hash, Page Structure, JavaScript, Tracking IDs,
  Analytics IDs, Cookies, DNS, MX Records, Technologies,
  Screenshot hash, Content Similarity

Each fingerprint includes:
  Fingerprint ID, Confidence, Stability, Uniqueness,
  Historical Frequency, Reuse Count
"""

from __future__ import annotations

import hashlib
import json
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set
from collections import defaultdict

logger = logging.getLogger(__name__)


@dataclass
class FingerprintComponent:
    """A single component of an infrastructure fingerprint."""
    component_type: str = ""
    value: str = ""
    weight: float = 1.0
    stability: float = 0.5
    first_seen: str = ""
    last_seen: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "component_type": self.component_type,
            "value_hash": self._hash_value(self.value),
            "weight": round(self.weight, 3),
            "stability": round(self.stability, 3),
        }

    @staticmethod
    def _hash_value(value: str) -> str:
        return hashlib.sha256(value.encode()).hexdigest()[:16]


@dataclass
class InfrastructureFingerprint:
    """A complete infrastructure fingerprint for clustering."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    domain: str = ""
    fingerprint_hash: str = ""
    components: Dict[str, FingerprintComponent] = field(default_factory=dict)
    confidence: float = 0.5
    stability: float = 0.5
    uniqueness: float = 0.5
    frequency: int = 1
    reuse_count: int = 0
    first_seen: str = ""
    last_seen: str = ""
    tags: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "domain": self.domain,
            "fingerprint_hash": self.fingerprint_hash,
            "components": {k: v.to_dict() for k, v in self.components.items()},
            "confidence": round(self.confidence, 3),
            "stability": round(self.stability, 3),
            "uniqueness": round(self.uniqueness, 3),
            "frequency": self.frequency,
            "reuse_count": self.reuse_count,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "tags": self.tags,
        }


class InfrastructureFingerprintEngine:
    """
    Generates reusable infrastructure fingerprints from collector data.

    Fingerprints uniquely identify infrastructure configurations and
    enable clustering of domains that share the same infrastructure.
    """

    def __init__(self) -> None:
        self._fingerprints: Dict[str, InfrastructureFingerprint] = {}
        self._hash_index: Dict[str, List[str]] = defaultdict(list)  # hash -> fp_ids
        self._domain_index: Dict[str, str] = {}  # domain -> fp_id

    def generate_fingerprint(
        self,
        domain: str,
        collector_results: Dict[str, Any],
    ) -> InfrastructureFingerprint:
        """Generate a fingerprint from collector results."""
        components: Dict[str, FingerprintComponent] = {}
        now = datetime.now(timezone.utc).isoformat()

        self._extract_whois_components(components, collector_results)
        self._extract_network_components(components, collector_results)
        self._extract_ssl_components(components, collector_results)
        self._extract_http_components(components, collector_results)
        self._extract_tech_components(components, collector_results)
        self._extract_dns_components(components, collector_results)

        fingerprint_hash = self._compute_fingerprint_hash(components)

        # Check if this fingerprint already exists
        existing = self._find_by_hash(fingerprint_hash)
        if existing:
            existing.frequency += 1
            existing.last_seen = now
            existing.reuse_count = len(self._hash_index.get(fingerprint_hash, []))
            existing.confidence = min(1.0, existing.confidence + 0.05)
            self._domain_index[domain] = existing.id
            return existing

        # Uniqueness: how many domains share components with this fingerprint
        uniqueness = self._compute_uniqueness(components)

        fp = InfrastructureFingerprint(
            domain=domain,
            fingerprint_hash=fingerprint_hash,
            components=components,
            confidence=0.5 + uniqueness * 0.3,
            stability=self._compute_stability(components),
            uniqueness=uniqueness,
            first_seen=now,
            last_seen=now,
        )

        self._fingerprints[fp.id] = fp
        self._hash_index[fingerprint_hash].append(fp.id)
        self._domain_index[domain] = fp.id
        return fp

    def get_fingerprint(self, fp_id: str) -> Optional[InfrastructureFingerprint]:
        return self._fingerprints.get(fp_id)

    def get_fingerprint_for_domain(self, domain: str) -> Optional[InfrastructureFingerprint]:
        fp_id = self._domain_index.get(domain)
        if fp_id and fp_id in self._fingerprints:
            return self._fingerprints[fp_id]
        return None

    def find_similar_fingerprints(
        self, fp_id: str, threshold: float = 0.6,
    ) -> List[InfrastructureFingerprint]:
        """Find fingerprints similar to a given one."""
        fp = self._fingerprints.get(fp_id)
        if not fp:
            return []

        similar = []
        for other in self._fingerprints.values():
            if other.id == fp_id:
                continue
            similarity = self._compute_similarity(fp, other)
            if similarity >= threshold:
                similar.append((similarity, other))

        similar.sort(key=lambda x: x[0], reverse=True)
        return [fp for _, fp in similar[:10]]

    def get_all_fingerprints(self) -> List[InfrastructureFingerprint]:
        return list(self._fingerprints.values())

    def get_fingerprint_count(self) -> int:
        return len(self._fingerprints)

    # ── Component Extraction ───────────────────────────────────────

    def _extract_whois_components(
        self, components: Dict[str, FingerprintComponent], collector: Dict[str, Any],
    ) -> None:
        whois = collector.get("whois", {})
        registrar = whois.get("registrar", "")
        if registrar:
            components["registrar"] = FingerprintComponent(
                component_type="registrar", value=str(registrar),
                weight=0.7, stability=0.9,
            )
        if whois.get("registrant_country"):
            components["registrant_country"] = FingerprintComponent(
                component_type="country", value=str(whois["registrant_country"]),
                weight=0.3, stability=0.8,
            )

    def _extract_network_components(
        self, components: Dict[str, FingerprintComponent], collector: Dict[str, Any],
    ) -> None:
        ip_info = collector.get("ip_information", {})
        ips = ip_info.get("ipv4", [])
        if ips:
            components["ip_block"] = FingerprintComponent(
                component_type="ip_block",
                value=".".join(str(ips[0]).split(".")[:2]),
                weight=0.6, stability=0.7,
            )
        geo = collector.get("geographic_location", {})
        if geo.get("asn"):
            components["asn"] = FingerprintComponent(
                component_type="asn", value=str(geo["asn"]),
                weight=0.8, stability=0.9,
            )
        if geo.get("organization"):
            components["organization"] = FingerprintComponent(
                component_type="organization", value=str(geo["organization"]),
                weight=0.7, stability=0.8,
            )

    def _extract_ssl_components(
        self, components: Dict[str, FingerprintComponent], collector: Dict[str, Any],
    ) -> None:
        ssl = collector.get("ssl_certificate", {})
        if ssl.get("certificate_issuer"):
            components["certificate_issuer"] = FingerprintComponent(
                component_type="certificate_issuer",
                value=str(ssl["certificate_issuer"]),
                weight=0.9, stability=0.8,
            )
        if ssl.get("tls_version"):
            components["tls_version"] = FingerprintComponent(
                component_type="tls_version",
                value=str(ssl["tls_version"]),
                weight=0.4, stability=0.9,
            )

    def _extract_http_components(
        self, components: Dict[str, FingerprintComponent], collector: Dict[str, Any],
    ) -> None:
        http = collector.get("http_response", {})
        if http.get("server"):
            components["server_header"] = FingerprintComponent(
                component_type="server_header",
                value=str(http["server"]).lower(),
                weight=0.7, stability=0.6,
            )
        if http.get("x_powered_by"):
            components["x_powered_by"] = FingerprintComponent(
                component_type="x_powered_by",
                value=str(http["x_powered_by"]).lower(),
                weight=0.5, stability=0.5,
            )

        # Content for favicon hash
        body = http.get("response_text", "")
        if body:
            # Favicon hash (simplified)
            import re
            favicon_matches = re.findall(
                r'<link[^>]*href=["\']([^"\']*favicon[^"\']*)["\']', body[:5000], re.I
            )
            if favicon_matches:
                fav_hash = hashlib.md5(favicon_matches[0].encode()).hexdigest()[:16]
                components["favicon_hash"] = FingerprintComponent(
                    component_type="favicon_hash", value=fav_hash,
                    weight=0.85, stability=0.7,
                )

            # Tracking IDs
            for pattern, key in [
                (r'UA-\d{6,}-\d{1,}', "google_analytics"),
                (r'G-[A-Z0-9]+', "google_tag"),
                (r'gtag\(', "gtag"),
                (r'fbq\(', "facebook_pixel"),
            ]:
                matches = re.findall(pattern, body[:10000])
                if matches:
                    components[key] = FingerprintComponent(
                        component_type=key, value=matches[0][:32],
                        weight=0.8, stability=0.6,
                    )

    def _extract_tech_components(
        self, components: Dict[str, FingerprintComponent], collector: Dict[str, Any],
    ) -> None:
        tech = collector.get("technology_detection", {})
        if isinstance(tech, dict):
            for t in tech.get("technologies", []):
                key = f"tech_{str(t).lower().replace(' ', '_')[:32]}"
                components[key] = FingerprintComponent(
                    component_type="technology", value=str(t),
                    weight=0.5, stability=0.5,
                )

    def _extract_dns_components(
        self, components: Dict[str, FingerprintComponent], collector: Dict[str, Any],
    ) -> None:
        dns = collector.get("dns_records", {})
        for ns in dns.get("ns", [])[:3]:
            key = f"ns_{str(ns).lower()[:32]}"
            components[key] = FingerprintComponent(
                component_type="name_server", value=str(ns),
                weight=0.6, stability=0.8,
            )
        for mx in dns.get("mx", [])[:2]:
            key = f"mx_{str(mx).lower()[:32]}"
            components[key] = FingerprintComponent(
                component_type="mx_record", value=str(mx),
                weight=0.5, stability=0.7,
            )

    # ── Internal ────────────────────────────────────────────────────

    def _compute_fingerprint_hash(self, components: Dict[str, FingerprintComponent]) -> str:
        """Compute a deterministic hash from sorted fingerprint components."""
        sorted_vals = sorted(
            [f"{k}:{v.value}" for k, v in components.items() if v.weight >= 0.5]
        )
        combined = "|".join(sorted_vals)
        return hashlib.sha256(combined.encode()).hexdigest()[:32]

    def _find_by_hash(self, hash_value: str) -> Optional[InfrastructureFingerprint]:
        fp_ids = self._hash_index.get(hash_value, [])
        for fid in fp_ids:
            if fid in self._fingerprints:
                return self._fingerprints[fid]
        return None

    def _compute_uniqueness(self, components: Dict[str, FingerprintComponent]) -> float:
        """Compute uniqueness: 1.0 = very unique, 0.0 = very common."""
        if not components:
            return 0.5
        # Count how many existing fingerprints share significant components
        shared_count = 0
        for fp in self._fingerprints.values():
            overlap = set(components.keys()) & set(fp.components.keys())
            if len(overlap) >= 3:
                shared_count += 1
        if len(self._fingerprints) == 0:
            return 0.8
        return max(0.1, 1.0 - (shared_count / max(len(self._fingerprints), 1)))

    def _compute_stability(self, components: Dict[str, FingerprintComponent]) -> float:
        """Compute stability: 1.0 = very stable over time, 0.0 = volatile."""
        if not components:
            return 0.5
        stabilities = [c.stability for c in components.values()]
        return sum(stabilities) / max(len(stabilities), 1)

    def _compute_similarity(
        self, fp_a: InfrastructureFingerprint, fp_b: InfrastructureFingerprint,
    ) -> float:
        """Compute similarity between two fingerprints (Jaccard-like)."""
        keys_a = set(fp_a.components.keys())
        keys_b = set(fp_b.components.keys())
        if not keys_a or not keys_b:
            return 0.0
        intersection = keys_a & keys_b
        union = keys_a | keys_b
        return len(intersection) / max(len(union), 1)
