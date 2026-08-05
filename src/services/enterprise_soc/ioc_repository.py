"""
PhishGuard AI – IOC Intelligence Platform
==========================================
Part 1: Create a persistent IOC repository.

Supports: Domains, URLs, IPs, IPv6, CIDRs, Hashes (MD5/SHA1/SHA256),
Certificates, Emails, Phone Numbers, Wallet Addresses, Usernames, ASNs,
Registrars, Hosting Providers, Tracking IDs, Analytics IDs, Favicon Hashes,
Cookies, Headers, DNS Records, MX Records.

Each IOC stores: ID, Type, Confidence, Severity, Source, First/Last Seen,
Times Observed, Related Campaigns/Actors/Infrastructure, Evidence, Freshness.
"""

from __future__ import annotations

import hashlib
import json
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional, Set
from collections import defaultdict

logger = logging.getLogger(__name__)


class IOCType(str, Enum):
    """All supported IOC types."""
    DOMAIN = "domain"
    URL = "url"
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    CIDR = "cidr"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    CERTIFICATE = "certificate"
    EMAIL = "email"
    PHONE = "phone"
    WALLET = "wallet"
    USERNAME = "username"
    ASN = "asn"
    REGISTRAR = "registrar"
    HOSTING_PROVIDER = "hosting_provider"
    TRACKING_ID = "tracking_id"
    ANALYTICS_ID = "analytics_id"
    FAVICON_HASH = "favicon_hash"
    COOKIE = "cookie"
    HEADER = "header"
    DNS_RECORD = "dns_record"
    MX_RECORD = "mx_record"


class IOCSeverity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class IOCObservation:
    """A single observation of an IOC."""
    observed_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    source: str = ""
    confidence: float = 0.5
    evidence: Dict[str, Any] = field(default_factory=dict)
    context: str = ""


@dataclass
class IOCEntry:
    """A single IOC entry in the repository."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    ioc_type: IOCType = IOCType.DOMAIN
    value: str = ""
    normalized_value: str = ""
    ioc_hash: str = ""

    confidence: float = 0.5
    severity: IOCSeverity = IOCSeverity.MEDIUM
    source: str = ""

    first_seen: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    last_seen: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    times_observed: int = 1

    related_campaigns: List[str] = field(default_factory=list)
    related_threat_actors: List[str] = field(default_factory=list)
    related_infrastructure: List[str] = field(default_factory=list)

    evidence: List[IOCObservation] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    description: str = ""
    freshness_hours: float = 0.0
    confidence_history: List[float] = field(default_factory=list)
    properties: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "ioc_type": self.ioc_type.value,
            "value": self.value,
            "normalized_value": self.normalized_value,
            "ioc_hash": self.ioc_hash,
            "confidence": round(self.confidence, 3),
            "severity": self.severity.value,
            "source": self.source,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "times_observed": self.times_observed,
            "related_campaigns": self.related_campaigns,
            "related_threat_actors": self.related_threat_actors,
            "related_infrastructure": self.related_infrastructure,
            "evidence_count": len(self.evidence),
            "tags": self.tags,
            "description": self.description,
            "freshness_hours": round(self.freshness_hours, 1),
            "confidence_history": [round(c, 3) for c in self.confidence_history[-10:]],
            "properties": self.properties,
        }

    def to_visualization(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "label": self.value[:60],
            "type": self.ioc_type.value,
            "severity": self.severity.value,
            "confidence": round(self.confidence, 2),
            "times_observed": self.times_observed,
            "freshness": round(self.freshness_hours, 1),
        }


class IOCRepository:
    """
    Persistent IOC repository — the central store for all indicators.

    Supports deduplication by normalized value + type, observation tracking,
    severity assignment, and relationship linking to campaigns/actors.
    """

    def __init__(self) -> None:
        self._iocs: Dict[str, IOCEntry] = {}
        self._hash_index: Dict[str, str] = {}  # ioc_hash -> id
        self._type_index: Dict[str, Set[str]] = defaultdict(set)  # ioc_type -> {ids}
        self._value_index: Dict[str, str] = {}  # normalized_value -> id
        self._source_index: Dict[str, Set[str]] = defaultdict(set)
        self._tag_index: Dict[str, Set[str]] = defaultdict(set)

    # ── IOC Creation / Ingestion ────────────────────────────────────

    def add_ioc(
        self,
        ioc_type: IOCType,
        value: str,
        confidence: float = 0.5,
        severity: Optional[IOCSeverity] = None,
        source: str = "",
        tags: Optional[List[str]] = None,
        evidence: Optional[Dict[str, Any]] = None,
        description: str = "",
        properties: Optional[Dict[str, Any]] = None,
    ) -> IOCEntry:
        """
        Add or update an IOC. Deduplicates on (type, normalized_value).

        Returns the existing entry if found, otherwise creates a new one.
        """
        # Convert string to enum if needed
        if isinstance(ioc_type, str):
            ioc_type = IOCType(ioc_type)

        normalized = self._normalize_ioc(ioc_type, value)
        ioc_hash = self._hash_ioc(ioc_type, normalized)

        existing = self._find_by_hash(ioc_hash)
        if existing:
            return self._update_existing_ioc(
                existing, confidence, severity, source, evidence, tags,
            )

        now = datetime.now(timezone.utc).isoformat()
        entry = IOCEntry(
            ioc_type=ioc_type,
            value=value,
            normalized_value=normalized,
            ioc_hash=ioc_hash,
            confidence=confidence,
            severity=severity or self._infer_severity(ioc_type, confidence),
            source=source,
            first_seen=now,
            last_seen=now,
            tags=tags or [],
            description=description,
            properties=properties or {},
        )

        if evidence:
            entry.evidence.append(IOCObservation(
                source=source,
                confidence=confidence,
                evidence=evidence,
            ))

        self._index_ioc(entry)
        logger.debug("IOC added: type=%s value=%s", ioc_type.value, value)
        return entry

    def bulk_add_iocs(
        self,
        iocs: List[Dict[str, Any]],
        source: str = "bulk",
    ) -> List[IOCEntry]:
        """Bulk add IOCs from a list of dicts."""
        results = []
        for ioc_data in iocs:
            try:
                entry = self.add_ioc(
                    ioc_type=IOCType(ioc_data.get("type", "domain")),
                    value=ioc_data["value"],
                    confidence=ioc_data.get("confidence", 0.5),
                    severity=IOCSeverity(ioc_data["severity"]) if "severity" in ioc_data else None,
                    source=ioc_data.get("source", source),
                    tags=ioc_data.get("tags"),
                    evidence=ioc_data.get("evidence"),
                    description=ioc_data.get("description", ""),
                )
                results.append(entry)
            except Exception as e:
                logger.warning("Failed to add IOC %s: %s", ioc_data.get("value"), e)
        return results

    def observe_ioc(
        self,
        ioc_id: str,
        source: str = "",
        confidence: Optional[float] = None,
        evidence: Optional[Dict[str, Any]] = None,
    ) -> Optional[IOCEntry]:
        """Record a new observation of an existing IOC."""
        entry = self._iocs.get(ioc_id)
        if not entry:
            return None

        now = datetime.now(timezone.utc)
        entry.last_seen = now.isoformat()
        entry.times_observed += 1
        entry.freshness_hours = 0.0

        if confidence is not None:
            entry.confidence = max(entry.confidence, confidence)
            entry.confidence_history.append(confidence)

        entry.evidence.append(IOCObservation(
            source=source,
            confidence=confidence or entry.confidence,
            evidence=evidence or {},
        ))

        return entry

    # ── Query Methods ──────────────────────────────────────────────

    def get_ioc(self, ioc_id: str) -> Optional[IOCEntry]:
        return self._iocs.get(ioc_id)

    def find_ioc(self, ioc_type: IOCType, value: str) -> Optional[IOCEntry]:
        normalized = self._normalize_ioc(ioc_type, value)
        ioc_hash = self._hash_ioc(ioc_type, normalized)
        return self._find_by_hash(ioc_hash)

    def search_iocs(
        self,
        query: str = "",
        ioc_type: Optional[IOCType] = None,
        severity: Optional[IOCSeverity] = None,
        source: Optional[str] = None,
        tags: Optional[List[str]] = None,
        min_confidence: float = 0.0,
        max_age_hours: Optional[float] = None,
        page: int = 1,
        page_size: int = 50,
    ) -> List[IOCEntry]:
        """Search IOCs with multiple filters."""
        results = list(self._iocs.values())

        if query:
            q = query.lower()
            results = [i for i in results if q in i.value.lower() or q in i.description.lower()]

        if ioc_type:
            results = [i for i in results if i.ioc_type == ioc_type]

        if severity:
            results = [i for i in results if i.severity == severity]

        if source:
            results = [i for i in results if source in i.source]

        if tags:
            results = [i for i in results if any(t in i.tags for t in tags)]

        results = [i for i in results if i.confidence >= min_confidence]

        if max_age_hours is not None:
            cutoff = datetime.now(timezone.utc) - timedelta(hours=max_age_hours)
            results = [
                i for i in results
                if datetime.fromisoformat(i.last_seen) >= cutoff
            ]

        results.sort(key=lambda x: x.last_seen, reverse=True)
        start = (page - 1) * page_size
        return results[start:start + page_size]

    def get_iocs_by_type(self, ioc_type: IOCType) -> List[IOCEntry]:
        ids = self._type_index.get(ioc_type.value, set())
        return [self._iocs[iid] for iid in ids if iid in self._iocs]

    def get_iocs_by_source(self, source: str) -> List[IOCEntry]:
        ids = self._source_index.get(source, set())
        return [self._iocs[iid] for iid in ids if iid in self._iocs]

    def get_all_iocs(self) -> List[IOCEntry]:
        return list(self._iocs.values())

    def get_ioc_count(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for entry in self._iocs.values():
            t = entry.ioc_type.value
            counts[t] = counts.get(t, 0) + 1
        return counts

    def get_severity_counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {"low": 0, "medium": 0, "high": 0, "critical": 0}
        for entry in self._iocs.values():
            sev = entry.severity.value
            if sev in counts:
                counts[sev] += 1
        return counts

    def get_recent_iocs(self, hours: int = 24) -> List[IOCEntry]:
        cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
        return [
            i for i in self._iocs.values()
            if datetime.fromisoformat(i.last_seen) >= cutoff
        ]

    def link_to_campaign(self, ioc_id: str, campaign_id: str) -> bool:
        """Link an IOC to a campaign."""
        entry = self._iocs.get(ioc_id)
        if not entry:
            return False
        if campaign_id not in entry.related_campaigns:
            entry.related_campaigns.append(campaign_id)
        return True

    def link_to_threat_actor(self, ioc_id: str, actor_id: str) -> bool:
        """Link an IOC to a threat actor."""
        entry = self._iocs.get(ioc_id)
        if not entry:
            return False
        if actor_id not in entry.related_threat_actors:
            entry.related_threat_actors.append(actor_id)
        return True

    def update_severity(self, ioc_id: str, severity: IOCSeverity) -> bool:
        entry = self._iocs.get(ioc_id)
        if not entry:
            return False
        entry.severity = severity
        return True

    def delete_ioc(self, ioc_id: str) -> bool:
        entry = self._iocs.pop(ioc_id, None)
        if not entry:
            return False
        self._hash_index.pop(entry.ioc_hash, None)
        self._value_index.pop(entry.normalized_value, None)

        type_set = self._type_index.get(entry.ioc_type.value, set())
        type_set.discard(ioc_id)

        source_set = self._source_index.get(entry.source, set())
        source_set.discard(ioc_id)

        for tag in entry.tags:
            tag_set = self._tag_index.get(tag, set())
            tag_set.discard(ioc_id)

        return True

    def clear(self) -> None:
        self._iocs.clear()
        self._hash_index.clear()
        self._type_index.clear()
        self._value_index.clear()
        self._source_index.clear()
        self._tag_index.clear()

    # ── Serialization ──────────────────────────────────────────────

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_count": len(self._iocs),
            "type_counts": self.get_ioc_count(),
            "severity_counts": self.get_severity_counts(),
            "recent_24h": len(self.get_recent_iocs(24)),
        }

    # ── Internal ───────────────────────────────────────────────────

    def _normalize_ioc(self, ioc_type: IOCType, value: str) -> str:
        """Normalize an IOC value for deduplication."""
        if isinstance(ioc_type, str):
            ioc_type = IOCType(ioc_type)
        v = value.strip().lower()
        if ioc_type == IOCType.URL:
            v = v.rstrip("/")
        elif ioc_type == IOCType.EMAIL:
            v = v.lower()
        elif ioc_type == IOCType.IPV4:
            v = v.strip()
        elif ioc_type == IOCType.DOMAIN:
            v = v.lower().lstrip("www.")
        return v

    def _hash_ioc(self, ioc_type: IOCType, normalized: str) -> str:
        """Create a deterministic hash for deduplication."""
        if isinstance(ioc_type, str):
            ioc_type = IOCType(ioc_type)
        raw = f"{ioc_type.value}:{normalized}"
        return hashlib.sha256(raw.encode()).hexdigest()[:32]

    def _infer_severity(self, ioc_type: IOCType, confidence: float) -> IOCSeverity:
        """Infer initial severity based on type and confidence."""
        if confidence >= 0.9:
            return IOCSeverity.CRITICAL
        if confidence >= 0.7:
            return IOCSeverity.HIGH
        if confidence >= 0.4:
            return IOCSeverity.MEDIUM
        return IOCSeverity.LOW

    def _find_by_hash(self, ioc_hash: str) -> Optional[IOCEntry]:
        eid = self._hash_index.get(ioc_hash)
        return self._iocs.get(eid) if eid else None

    def _index_ioc(self, entry: IOCEntry) -> None:
        self._iocs[entry.id] = entry
        self._hash_index[entry.ioc_hash] = entry.id
        self._value_index[entry.normalized_value] = entry.id
        self._type_index[entry.ioc_type.value].add(entry.id)
        self._source_index[entry.source].add(entry.id)
        for tag in entry.tags:
            self._tag_index[tag].add(entry.id)

    def _update_existing_ioc(
        self,
        entry: IOCEntry,
        confidence: float,
        severity: Optional[IOCSeverity],
        source: str,
        evidence: Optional[Dict[str, Any]],
        tags: Optional[List[str]],
    ) -> IOCEntry:
        now = datetime.now(timezone.utc).isoformat()
        entry.last_seen = now
        entry.times_observed += 1
        entry.freshness_hours = 0.0
        entry.confidence = max(entry.confidence, confidence)
        entry.confidence_history.append(confidence)

        if severity:
            severity_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
            if severity_order.get(severity.value, 0) > severity_order.get(entry.severity.value, 0):
                entry.severity = severity

        if source and source not in entry.source:
            entry.source = f"{entry.source},{source}"

        if evidence:
            entry.evidence.append(IOCObservation(
                source=source,
                confidence=confidence,
                evidence=evidence,
            ))

        if tags:
            for t in tags:
                if t not in entry.tags:
                    entry.tags.append(t)
                    self._tag_index[t].add(entry.id)

        return entry
