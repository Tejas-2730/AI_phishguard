"""
PhishGuard AI – IOC Database Repository
=========================================
Phase 11: DB-backed IOC persistence replacing in-memory IOCRepository.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import func, select, or_, and_
from sqlalchemy.orm import Session

from src.database.models_soc import SOCIOC, SOCAlertIOCLink
from src.services.enterprise_soc.repositories.base import BaseRepository

logger = logging.getLogger(__name__)


class IOCDatabaseRepository(BaseRepository[SOCIOC]):
    """DB-backed IOC repository with advanced search and indexing."""

    def __init__(self, db: Optional[Session] = None) -> None:
        super().__init__(SOCIOC, db)

    def add_ioc(
        self,
        ioc_type: str,
        value: str,
        normalized_value: str = "",
        ioc_hash: str = "",
        confidence: float = 0.5,
        severity: str = "medium",
        source: str = "",
        tags: Optional[List[str]] = None,
        description: str = "",
        properties: Optional[Dict[str, Any]] = None,
        evidence: Optional[List[Dict[str, Any]]] = None,
    ) -> SOCIOC:
        """Add or update an IOC. Deduplicates by ioc_hash."""
        normalized = normalized_value or self._normalize(ioc_type, value)
        ioc_hash = ioc_hash or self._hash(ioc_type, normalized)

        # Check for existing
        existing = self._find_by_hash(ioc_hash)
        if existing:
            return self._update_existing(existing, confidence, severity, source, evidence, tags)

        now = datetime.now(timezone.utc)
        entry = SOCIOC(
            ioc_type=ioc_type,
            value=value,
            normalized_value=normalized,
            ioc_hash=ioc_hash,
            confidence=confidence,
            severity=severity or self._infer_severity(ioc_type, confidence),
            source=source,
            first_seen=now,
            last_seen=now,
            tags=self.json_encode(tags or []),
            description=description,
            properties=self.json_encode(properties or {}),
            evidence=self.json_encode(evidence or []),
            confidence_history=self.json_encode([confidence]),
        )
        self.db.add(entry)
        self.db.commit()
        self.db.refresh(entry)
        return entry

    def find_ioc(self, ioc_type: str, value: str) -> Optional[SOCIOC]:
        """Find an IOC by type and value."""
        normalized = self._normalize(ioc_type, value)
        ioc_hash = self._hash(ioc_type, normalized)
        return self._find_by_hash(ioc_hash)

    def search(
        self,
        query: str = "",
        ioc_type: Optional[str] = None,
        severity: Optional[str] = None,
        source: Optional[str] = None,
        tags: Optional[List[str]] = None,
        min_confidence: float = 0.0,
        max_age_hours: Optional[float] = None,
        page: int = 1,
        page_size: int = 50,
    ) -> Tuple[List[SOCIOC], int]:
        """Search IOCs with multiple filters. Returns (results, total)."""
        stmt = select(SOCIOC)

        if query:
            q = f"%{query}%"
            stmt = stmt.where(
                or_(SOCIOC.value.ilike(q), SOCIOC.description.ilike(q))
            )

        if ioc_type:
            stmt = stmt.where(SOCIOC.ioc_type == ioc_type)
        if severity:
            stmt = stmt.where(SOCIOC.severity == severity)
        if source:
            stmt = stmt.where(SOCIOC.source.ilike(f"%{source}%"))
        if min_confidence > 0:
            stmt = stmt.where(SOCIOC.confidence >= min_confidence)
        if max_age_hours is not None:
            cutoff = datetime.now(timezone.utc) - timedelta(hours=max_age_hours)
            stmt = stmt.where(SOCIOC.last_seen >= cutoff)

        # Count
        count_stmt = select(func.count()).select_from(stmt.subquery())
        total = self.db.execute(count_stmt).scalar() or 0

        # Order + paginate
        stmt = stmt.order_by(SOCIOC.last_seen.desc())
        stmt = stmt.offset((page - 1) * page_size).limit(page_size)
        results = list(self.db.execute(stmt).scalars().all())

        return results, total

    def get_by_type(self, ioc_type: str) -> List[SOCIOC]:
        """Get all IOCs of a specific type."""
        stmt = select(SOCIOC).where(SOCIOC.ioc_type == ioc_type)
        return list(self.db.execute(stmt).scalars().all())

    def get_by_source(self, source: str) -> List[SOCIOC]:
        """Get all IOCs from a specific source."""
        stmt = select(SOCIOC).where(SOCIOC.source == source)
        return list(self.db.execute(stmt).scalars().all())

    def get_recent(self, hours: int = 24) -> List[SOCIOC]:
        """Get IOCs seen in the last N hours."""
        cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
        stmt = select(SOCIOC).where(SOCIOC.last_seen >= cutoff)
        return list(self.db.execute(stmt).scalars().all())

    def get_type_counts(self) -> Dict[str, int]:
        """Get counts by IOC type."""
        stmt = select(SOCIOC.ioc_type, func.count(SOCIOC.id)).group_by(SOCIOC.ioc_type)
        results = self.db.execute(stmt).all()
        return {row[0]: row[1] for row in results}

    def get_severity_counts(self) -> Dict[str, int]:
        """Get counts by severity."""
        stmt = select(SOCIOC.severity, func.count(SOCIOC.id)).group_by(SOCIOC.severity)
        results = self.db.execute(stmt).all()
        return {row[0]: row[1] for row in results}

    def link_to_campaign(self, ioc_id: str, campaign_id: str) -> bool:
        """Link an IOC to a campaign."""
        ioc = self.get(ioc_id)
        if not ioc:
            return False
        campaigns = self.json_decode(ioc.related_campaigns, [])
        if campaign_id not in campaigns:
            campaigns.append(campaign_id)
            ioc.related_campaigns = self.json_encode(campaigns)
            self.db.commit()
        return True

    def link_to_threat_actor(self, ioc_id: str, actor_id: str) -> bool:
        """Link an IOC to a threat actor."""
        ioc = self.get(ioc_id)
        if not ioc:
            return False
        actors = self.json_decode(ioc.related_threat_actors, [])
        if actor_id not in actors:
            actors.append(actor_id)
            ioc.related_threat_actors = self.json_encode(actors)
            self.db.commit()
        return True

    def get_stats(self) -> Dict[str, Any]:
        """Get IOC repository statistics."""
        total = self.count()
        types = self.get_type_counts()
        severities = self.get_severity_counts()
        recent = len(self.get_recent(24))
        return {
            "total_count": total,
            "type_counts": types,
            "severity_counts": severities,
            "recent_24h": recent,
        }

    # ── Internal ───────────────────────────────────────────────────

    def _find_by_hash(self, ioc_hash: str) -> Optional[SOCIOC]:
        stmt = select(SOCIOC).where(SOCIOC.ioc_hash == ioc_hash)
        return self.db.execute(stmt).scalar_one_or_none()

    def _update_existing(
        self, entry: SOCIOC, confidence: float,
        severity: str, source: str,
        evidence: Optional[List[Dict[str, Any]]],
        tags: Optional[List[str]],
    ) -> SOCIOC:
        now = datetime.now(timezone.utc)
        entry.last_seen = now
        entry.times_observed += 1
        entry.confidence = max(entry.confidence, confidence)

        conf_history = self.json_decode(entry.confidence_history, [])
        conf_history.append(confidence)
        entry.confidence_history = self.json_encode(conf_history[-20:])

        severity_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        if severity_order.get(severity, 0) > severity_order.get(entry.severity, 0):
            entry.severity = severity

        if evidence:
            existing_evidence = self.json_decode(entry.evidence, [])
            existing_evidence.extend(evidence)
            entry.evidence = self.json_encode(existing_evidence[-50:])

        if tags:
            existing_tags = self.json_decode(entry.tags, [])
            for t in tags:
                if t not in existing_tags:
                    existing_tags.append(t)
            entry.tags = self.json_encode(existing_tags)

        self.db.commit()
        self.db.refresh(entry)
        return entry

    @staticmethod
    def _normalize(ioc_type: str, value: str) -> str:
        v = value.strip().lower()
        if ioc_type == "url":
            v = v.rstrip("/")
        elif ioc_type == "domain":
            v = v.lstrip("www.")
        return v

    @staticmethod
    def _hash(ioc_type: str, normalized: str) -> str:
        import hashlib
        raw = f"{ioc_type}:{normalized}"
        return hashlib.sha256(raw.encode()).hexdigest()[:32]

    @staticmethod
    def _infer_severity(ioc_type: str, confidence: float) -> str:
        if confidence >= 0.9:
            return "critical"
        if confidence >= 0.7:
            return "high"
        if confidence >= 0.4:
            return "medium"
        return "low"
