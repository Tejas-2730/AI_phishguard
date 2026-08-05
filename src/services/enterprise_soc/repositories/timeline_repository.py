"""
PhishGuard AI – Timeline Database Repository
===============================================
Phase 11 Final: DB-backed timeline event persistence.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from src.database.database import SessionLocal
from src.database.models_soc import SOCAuditLog
from src.services.enterprise_soc.repositories.base import BaseRepository

logger = logging.getLogger(__name__)

# In-memory cache for timeline events (for backward compat + performance)
_timeline_cache: List[Dict[str, Any]] = []


class TimelineDatabaseRepository(BaseRepository[SOCAuditLog]):
    """
    DB-backed timeline event repository.

    Stores timeline events in both the SOCAuditLog table (for persistence)
    and an in-memory cache (for fast queries). On startup, loads recent
    events from the DB into the cache.
    """

    def __init__(self, db: Optional[Session] = None) -> None:
        super().__init__(SOCAuditLog, db)
        self._cache = _timeline_cache
        # Load recent events from DB on startup
        self._load_from_db()

    def _load_from_db(self, max_events: int = 1000) -> None:
        """Load recent timeline events from the DB into the cache."""
        try:
            cutoff = datetime.now(timezone.utc) - timedelta(days=7)
            stmt = (
                select(SOCAuditLog)
                .where(SOCAuditLog.timestamp >= cutoff)
                .order_by(SOCAuditLog.timestamp.desc())
                .limit(max_events)
            )
            db_entries = self.db.execute(stmt).scalars().all()
            for entry in db_entries:
                try:
                    details = json.loads(entry.details) if entry.details else {}
                except (json.JSONDecodeError, TypeError):
                    details = {}
                event = {
                    "id": f"db_{entry.id}",
                    "timestamp": entry.timestamp.isoformat() if hasattr(entry.timestamp, 'isoformat') else str(entry.timestamp),
                    "event_type": entry.action,
                    "title": details.get("title", entry.action),
                    "description": details.get("description", ""),
                    "severity": details.get("severity", "info"),
                    "source": entry.actor,
                    "domain": entry.target_id if entry.target_type == "domain" else "",
                    "entity_type": entry.target_type,
                    "entity_name": entry.target_id,
                    "metadata": details.get("metadata", {}),
                }
                self._cache.append(event)
            logger.debug("Loaded %d timeline events from DB", len(db_entries))
        except Exception as e:
            logger.debug("No timeline events to load from DB: %s", e)

    def add_event(
        self,
        event_type: str,
        title: str,
        description: str = "",
        severity: str = "info",
        source: str = "",
        domain: str = "",
        entity_type: str = "",
        entity_name: str = "",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Add a timeline event, persisted to DB and cached in-memory."""
        now = datetime.now(timezone.utc)
        event = {
            "id": f"{event_type}_{domain}_{now.timestamp()}",
            "timestamp": now.isoformat(),
            "event_type": event_type,
            "title": title,
            "description": description,
            "severity": severity,
            "source": source,
            "domain": domain,
            "entity_type": entity_type,
            "entity_name": entity_name,
            "metadata": metadata or {},
        }

        # Persist to DB using SOCAuditLog
        try:
            self.create(
                actor=source or "system",
                action=event_type,
                target_type=entity_type or domain or "unknown",
                target_id=domain or entity_name or "unknown",
                details=json.dumps({
                    "title": title,
                    "description": description,
                    "severity": severity,
                    "metadata": metadata or {},
                }),
            )
        except Exception as e:
            logger.warning("Failed to persist timeline event: %s", e)

        # Cache in-memory
        self._cache.append(event)
        if len(self._cache) > 10000:
            self._cache[:] = self._cache[-5000:]

        return event

    def query_events(
        self,
        domain: str = "",
        hours_back: Optional[int] = None,
        event_types: Optional[List[str]] = None,
        min_severity: str = "info",
        page: int = 1,
        page_size: int = 50,
    ) -> List[Dict[str, Any]]:
        """Query timeline events from cache with filters."""
        events = list(self._cache)

        if domain:
            events = [e for e in events if e.get("domain") == domain]
        if hours_back:
            cutoff = datetime.now(timezone.utc) - timedelta(hours=hours_back)
            events = [e for e in events
                      if datetime.fromisoformat(e["timestamp"]) >= cutoff]
        if event_types:
            events = [e for e in events if e.get("event_type") in event_types]
        sev_order = {"info": 0, "warning": 1, "major": 2, "critical": 3}
        min_level = sev_order.get(min_severity, 0)
        events = [e for e in events if sev_order.get(e.get("severity", "info"), 0) >= min_level]
        events.sort(key=lambda x: x.get("timestamp", ""), reverse=True)
        start = (page - 1) * page_size
        return events[start:start + page_size]

    def get_domain_events(
        self, domain: str, hours_back: int = 168,
    ) -> List[Dict[str, Any]]:
        """Get timeline events for a specific domain."""
        return self.query_events(domain=domain, hours_back=hours_back)

    def get_stats(self) -> Dict[str, Any]:
        """Get timeline statistics."""
        now = datetime.now(timezone.utc)
        return {
            "total_events": len(self._cache),
            "events_24h": sum(
                1 for e in self._cache
                if (now - datetime.fromisoformat(e["timestamp"])).total_seconds() < 86400
            ),
            "events_7d": sum(
                1 for e in self._cache
                if (now - datetime.fromisoformat(e["timestamp"])).total_seconds() < 604800
            ),
        }
