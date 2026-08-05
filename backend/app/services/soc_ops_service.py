"""
PhishGuard – SOC Operations Service (Phase 2)
===============================================
Business logic for the enterprise SOC suite. This module covers:

  - Shared helpers (hostname, UTC coercion, severity ranking)
  - Tamper-evident audit log (hash chain)
  - Unified security timeline
  - IOC management (add / search / delete / stats / correlate)

Sibling modules:
  - soc_case_service.py   – case CRUD, notes, tasks, evidence, history
  - soc_playbook_service.py – playbooks + workflows
  - soc_intel_service.py  – hunt, analytics, investigation, assistant, security
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.analysis import URLAnalysis
from app.models.soc_ops import (
    SOCAuditEntry, SOCIOC, SOCTimelineEvent,
)
from app.schemas.soc_ops_schemas import (
    AuditEntryResponse, AuditListResponse, CorrelationResult,
    IOCAddRequest, IOCListResponse, IOCResponse, IOCStatsResponse,
    TimelineEventCreate, TimelineEventResponse, TimelineListResponse,
)
from app.core.logging import get_logger

logger = get_logger(__name__)

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def hostname_of(url: str) -> str:
    """Extract a lower-cased hostname from a raw URL string."""
    try:
        return (urlparse(url if "://" in url else f"https://{url}").hostname or "").lower()
    except Exception:
        return ""


def as_utc(dt: datetime | None) -> datetime | None:
    """Coerce a (possibly naive / SQLite) datetime to timezone-aware UTC."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def age_hours(ts: datetime | None) -> float:
    """Age of a timestamp in hours (0.0 when missing/unparseable)."""
    aware = as_utc(ts)
    if aware is None:
        return 0.0
    return max(0.0, (datetime.now(timezone.utc) - aware).total_seconds() / 3600)


def normalize_ioc_value(ioc_type: str, value: str) -> str:
    """Normalise an IOC value by type (lowercase domains/urls/emails)."""
    v = value.strip()
    if ioc_type in ("domain", "url", "email"):
        return v.lower().rstrip(".")
    return v


def ioc_hash_of(ioc_type: str, value: str) -> str:
    """Deterministic SHA-256 hash for deduplication."""
    return hashlib.sha256(f"{ioc_type}|{value}".encode("utf-8")).hexdigest()


def parse_optional_domain_collection(domains: list[str] | None) -> list[str]:
    return list(dict.fromkeys(d for d in (domains or []) if d))


# ---------------------------------------------------------------------------
# Audit log (tamper-evident hash chain)
# ---------------------------------------------------------------------------

def _audit_integrity_hash(previous_hash: str, payload: str) -> str:
    return hashlib.sha256(f"{previous_hash}|{payload}".encode("utf-8")).hexdigest()


class AuditService:
    """Append-only, tamper-evident audit log backed by soc_audit_entries."""

    async def record(
        self,
        db: AsyncSession,
        actor: str,
        action: str,
        target_type: str = "",
        target_id: str = "",
        details: str = "",
        ip_address: str = "",
    ) -> SOCAuditEntry:
        last = (await db.execute(
            select(SOCAuditEntry).order_by(SOCAuditEntry.timestamp.desc()).limit(1)
        )).scalar_one_or_none()
        previous_hash = last.integrity_hash if last else "GENESIS"
        payload = json.dumps(
            {
                "ts": datetime.now(timezone.utc).isoformat(),
                "actor": actor, "action": action,
                "target_type": target_type, "target_id": target_id,
                "details": details,
            },
            default=str, sort_keys=True,
        )
        entry = SOCAuditEntry(
            actor=actor, action=action,
            target_type=target_type, target_id=target_id,
            details=details[:4000], ip_address=ip_address[:64],
            integrity_hash=_audit_integrity_hash(previous_hash, payload),
            previous_hash=previous_hash,
        )
        db.add(entry)
        await db.flush()
        return entry

    async def list_entries(
        self, db: AsyncSession, limit: int = 50, page: int = 1,
        action: str | None = None, actor: str | None = None,
    ) -> AuditListResponse:
        stmt = select(SOCAuditEntry)
        if action:
            stmt = stmt.where(SOCAuditEntry.action == action)
        if actor:
            stmt = stmt.where(SOCAuditEntry.actor.ilike(f"%{actor}%"))
        total = int((await db.execute(select(func.count()).select_from(stmt.subquery()))).scalar_one() or 0)
        rows = (await db.execute(
            stmt.order_by(SOCAuditEntry.timestamp.desc())
            .offset((page - 1) * limit).limit(limit)
        )).scalars().all()
        items = [
            AuditEntryResponse(
                id=e.id, timestamp=e.timestamp, actor=e.actor, action=e.action,
                target_type=e.target_type, target_id=e.target_id,
                details=e.details, integrity_hash=e.integrity_hash,
            )
            for e in rows
        ]
        return AuditListResponse(items=items, total=total, page=page, page_size=limit)

    async def security_report(self, db: AsyncSession) -> dict[str, Any]:
        """Verify the hash chain and return tamper alerts + action counts."""
        rows = (await db.execute(
            select(SOCAuditEntry).order_by(SOCAuditEntry.timestamp.asc())
        )).scalars().all()
        tamper: list[str] = []
        prev_hash = "GENESIS"
        for e in rows:
            payload = json.dumps(
                {
                    "ts": as_utc(e.timestamp).isoformat() if as_utc(e.timestamp) else "",
                    "actor": e.actor, "action": e.action,
                    "target_type": e.target_type, "target_id": e.target_id,
                    "details": e.details,
                },
                default=str, sort_keys=True,
            )
            expected = _audit_integrity_hash(prev_hash, payload)
            if e.integrity_hash != expected or e.previous_hash != prev_hash:
                tamper.append(f"chain break at {e.id} ({e.action})")
            prev_hash = e.integrity_hash
        action_counts: dict[str, int] = {}
        for e in rows:
            action_counts[e.action] = action_counts.get(e.action, 0) + 1
        return {
            "audit_log_integrity": not tamper,
            "audit_log_count": len(rows),
            "tamper_alerts": tamper,
            "total_tamper_alerts": len(tamper),
            "action_counts": action_counts,
        }


# ---------------------------------------------------------------------------
# Timeline
# ---------------------------------------------------------------------------

class TimelineService:
    """Unified security event timeline."""

    async def add_event(
        self,
        db: AsyncSession,
        body: TimelineEventCreate | None = None,
        **fields: Any,
    ) -> SOCTimelineEvent:
        data = body.model_dump() if body is not None else {}
        data.update({k: v for k, v in fields.items() if v is not None})
        event = SOCTimelineEvent(
            event_type=data.get("event_type", "scan"),
            title=data.get("title", "Security event"),
            description=data.get("description", ""),
            severity=data.get("severity", "info"),
            source=data.get("source", "phishguard"),
            domain=data.get("domain", ""),
            entity_type=data.get("entity_type", ""),
            entity_name=data.get("entity_name", ""),
            metadata_=data.get("metadata_"),
        )
        db.add(event)
        await db.flush()
        return event

    async def list_events(
        self,
        db: AsyncSession,
        event_type: str | None = None,
        hours_back: int | None = None,
        min_severity: str | None = None,
        page: int = 1,
        page_size: int = 20,
        domain: str | None = None,
    ) -> TimelineListResponse:
        stmt = select(SOCTimelineEvent)
        if event_type:
            stmt = stmt.where(SOCTimelineEvent.event_type == event_type)
        if hours_back:
            since = datetime.now(timezone.utc) - timedelta(hours=hours_back)
            stmt = stmt.where(SOCTimelineEvent.timestamp >= since)
        if min_severity and min_severity in _SEVERITY_RANK:
            stmt = stmt.where(
                SOCTimelineEvent.severity.in_(
                    [s for s, r in _SEVERITY_RANK.items() if r <= _SEVERITY_RANK[min_severity]]
                )
            )
        if domain:
            stmt = stmt.where(SOCTimelineEvent.domain == domain.lower())
        total = int((await db.execute(select(func.count()).select_from(stmt.subquery()))).scalar_one() or 0)
        rows = (await db.execute(
            stmt.order_by(SOCTimelineEvent.timestamp.desc())
            .offset((page - 1) * page_size).limit(page_size)
        )).scalars().all()
        items = [
            TimelineEventResponse(
                id=e.id, timestamp=e.timestamp, event_type=e.event_type,
                title=e.title, description=e.description, severity=e.severity,
                source=e.source, domain=e.domain,
                entity_type=e.entity_type, entity_name=e.entity_name,
            )
            for e in rows
        ]
        return TimelineListResponse(items=items, total=total, page=page, page_size=page_size)


# ---------------------------------------------------------------------------
# IOC management
# ---------------------------------------------------------------------------

class IOCService:
    """Indicator of Compromise database."""

    async def add_ioc(self, db: AsyncSession, body: IOCAddRequest, source: str = "") -> IOCResponse:
        normalized = normalize_ioc_value(body.ioc_type, body.value)
        h = ioc_hash_of(body.ioc_type, normalized)
        existing = (await db.execute(
            select(SOCIOC).where(SOCIOC.ioc_hash == h)
        )).scalar_one_or_none()
        now = datetime.now(timezone.utc)
        if existing:
            existing.last_seen = now
            existing.times_observed = (existing.times_observed or 0) + 1
            existing.confidence = max(existing.confidence or 0.0, body.confidence)
            if body.tags:
                tags = set(existing.tags or []) | set(body.tags)
                existing.tags = sorted(tags)
            ioc = existing
        else:
            ioc = SOCIOC(
                ioc_type=body.ioc_type,
                value=body.value.strip(),
                normalized_value=normalized,
                ioc_hash=h,
                confidence=body.confidence,
                severity=body.severity,
                source=source or body.source,
                tags=body.tags or [],
                description=body.description,
                properties={},
                evidence=[],
                related_campaigns=[],
                related_threat_actors=[],
            )
            db.add(ioc)
        await db.flush()
        return self._to_response(ioc)

    async def search_iocs(
        self,
        db: AsyncSession,
        query: str | None = None,
        ioc_type: str | None = None,
        severity: str | None = None,
        min_confidence: float | None = None,
        page: int = 1,
        page_size: int = 20,
    ) -> IOCListResponse:
        stmt = select(SOCIOC)
        if query:
            like = f"%{query.lower()}%"
            stmt = stmt.where(or_(
                SOCIOC.normalized_value.ilike(like),
                SOCIOC.value.ilike(like),
                SOCIOC.description.ilike(like),
            ))
        if ioc_type:
            stmt = stmt.where(SOCIOC.ioc_type == ioc_type)
        if severity:
            stmt = stmt.where(SOCIOC.severity == severity)
        if min_confidence is not None:
            stmt = stmt.where(SOCIOC.confidence >= min_confidence)
        total = int((await db.execute(select(func.count()).select_from(stmt.subquery()))).scalar_one() or 0)
        rows = (await db.execute(
            stmt.order_by(SOCIOC.last_seen.desc())
            .offset((page - 1) * page_size).limit(page_size)
        )).scalars().all()
        return IOCListResponse(
            items=[self._to_response(i) for i in rows],
            total=total, page=page, page_size=page_size,
            total_pages=max(1, (total + page_size - 1) // page_size),
        )

    async def get_ioc(self, db: AsyncSession, ioc_id: uuid.UUID) -> IOCResponse | None:
        ioc = (await db.execute(select(SOCIOC).where(SOCIOC.id == ioc_id))).scalar_one_or_none()
        return self._to_response(ioc) if ioc else None

    async def delete_ioc(self, db: AsyncSession, ioc_id: uuid.UUID) -> bool:
        ioc = (await db.execute(select(SOCIOC).where(SOCIOC.id == ioc_id))).scalar_one_or_none()
        if not ioc:
            return False
        await db.delete(ioc)
        await db.flush()
        return True

    async def stats(self, db: AsyncSession) -> IOCStatsResponse:
        total = int((await db.execute(select(func.count()).select_from(SOCIOC))).scalar_one() or 0)
        type_counts = {t: int(c) for t, c in (await db.execute(
            select(SOCIOC.ioc_type, func.count()).group_by(SOCIOC.ioc_type)
        )).all()}
        severity_counts = {s: int(c) for s, c in (await db.execute(
            select(SOCIOC.severity, func.count()).group_by(SOCIOC.severity)
        )).all()}
        since = datetime.now(timezone.utc) - timedelta(hours=24)
        recent_24h = int((await db.execute(
            select(func.count()).select_from(SOCIOC).where(SOCIOC.last_seen >= since)
        )).scalar_one() or 0)
        return IOCStatsResponse(
            total_count=total, type_counts=type_counts,
            severity_counts=severity_counts, recent_24h=recent_24h,
        )

    async def correlate(self, db: AsyncSession, domain: str, collector_results: dict[str, Any]) -> CorrelationResult:
        """Correlate a domain against the IOC database and known infrastructure."""
        host = hostname_of(domain) or domain.lower()
        like_host = f"%{host}%"
        matches = (await db.execute(
            select(SOCIOC).where(or_(
                SOCIOC.normalized_value == host,
                SOCIOC.normalized_value.ilike(like_host),
                SOCIOC.value.ilike(like_host),
                (SOCIOC.ioc_type == "domain") & (SOCIOC.normalized_value.like(f"%.{host}")),
            ))
        )).scalars().all()

        # Shared infrastructure: other domains resolving to the same IP (from
        # intel cache or AbuseIPDB results linked to analyses of this domain).
        shared: list[str] = []
        ip_hits: set[str] = set()
        cached = collector_results or {}
        ipv4 = ((cached.get("ip_information") or {}).get("ipv4")) or []
        for ip in ipv4[:3]:
            ip_hits.add(str(ip))
        related_domains = (await db.execute(
            select(URLAnalysis.url)
            .where(URLAnalysis.status == "completed")
            .limit(200)
        )).scalars().all()
        # Domains sharing an IP: best-effort via intel_cache files is done in
        # the analytics service; here we report overlap with the IOC db only.
        for url in related_domains:
            h = hostname_of(url)
            if h and h != host:
                shared.append(h)
        shared = list(dict.fromkeys(shared))[:10]

        max_sev = "info"
        sev_rank = 0
        for m in matches:
            r = _SEVERITY_RANK.get(m.severity or "info", 0)
            if r > sev_rank:
                sev_rank, max_sev = r, m.severity or "info"

        score = min(100.0, len(matches) * 20.0 + (40.0 if ip_hits else 0.0))
        related_campaigns: list[str] = []
        related_actors: list[str] = []
        for m in matches:
            related_campaigns.extend(m.related_campaigns or [])
            related_actors.extend(m.related_threat_actors or [])
        related_campaigns = list(dict.fromkeys(related_campaigns))[:10]
        related_actors = list(dict.fromkeys(related_actors))[:10]

        insights: list[str] = []
        if matches:
            insights.append(f"{len(matches)} known IOCs match {host}")
        if ip_hits:
            insights.append(f"resolves to IPs: {', '.join(sorted(ip_hits))}")
        if not matches and not ip_hits:
            insights.append("no known IOC correlation found")

        return CorrelationResult(
            domain=host, match_count=len(matches), max_severity=max_sev,
            correlation_score=round(score, 1),
            shared_infrastructure=shared,
            related_campaigns=related_campaigns,
            related_threat_actors=related_actors,
            new_insights=insights,
        )

    @staticmethod
    def _to_response(ioc: SOCIOC) -> IOCResponse:
        return IOCResponse(
            id=ioc.id, ioc_type=ioc.ioc_type, value=ioc.value,
            normalized_value=ioc.normalized_value,
            confidence=ioc.confidence, severity=ioc.severity, source=ioc.source,
            first_seen=ioc.first_seen, last_seen=ioc.last_seen,
            times_observed=ioc.times_observed or 1,
            related_campaigns=list(ioc.related_campaigns or []),
            related_threat_actors=list(ioc.related_threat_actors or []),
            evidence_count=len(ioc.evidence or []),
            tags=list(ioc.tags or []), description=ioc.description or "",
            freshness_hours=round(age_hours(ioc.last_seen), 2),
        )
