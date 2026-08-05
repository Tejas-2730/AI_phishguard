"""
PhishGuard AI – Historical Search
===================================
Part 12: Search historical data.

Supports queries like:
  - Show every scan
  - Show scans in last 30 days
  - Show trust history
  - Show infrastructure changes
  - Show certificate history
  - Show registrar history
  - Show campaigns
  - Show reputation evolution
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional

from src.services.historical_intelligence.historical_db import (
    ScanRecord,
    HistoricalScanStore,
)

logger = logging.getLogger(__name__)


@dataclass
class SearchFilter:
    """Filter criteria for historical search."""
    domain: Optional[str] = None
    url: Optional[str] = None
    verdict: Optional[str] = None
    min_trust: Optional[float] = None
    max_trust: Optional[float] = None
    min_risk: Optional[float] = None
    max_risk: Optional[float] = None
    start_date: Optional[datetime] = None
    end_date: Optional[datetime] = None
    limit: int = 50
    offset: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain,
            "url": self.url,
            "verdict": self.verdict,
            "min_trust": self.min_trust,
            "max_trust": self.max_trust,
            "min_risk": self.min_risk,
            "max_risk": self.max_risk,
            "start_date": self.start_date.isoformat() if self.start_date else None,
            "end_date": self.end_date.isoformat() if self.end_date else None,
            "limit": self.limit,
            "offset": self.offset,
        }


@dataclass
class SearchQuery:
    """A parsed search query."""
    raw_query: str = ""
    filters: SearchFilter = field(default_factory=SearchFilter)
    query_type: str = "general"
    interpretation: str = ""


@dataclass
class SearchResult:
    """A single search result."""
    scan: ScanRecord
    relevance_score: float = 1.0
    matched_filters: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        d = self.scan.to_dict()
        d["relevance_score"] = round(self.relevance_score, 3)
        d["matched_filters"] = self.matched_filters
        return d


class HistoricalSearchEngine:
    """
    Search and query historical scan data.

    Supports natural-language-like queries and structured filters.
    """

    def __init__(self, scan_store: Optional[HistoricalScanStore] = None) -> None:
        self.scan_store = scan_store
        # Query type keywords
        self._query_patterns = {
            "trust_history": ["trust history", "trust trend", "trust change"],
            "infrastructure": ["infrastructure", "hosting", "ip change", "registrar"],
            "certificate": ["certificate", "ssl", "tls"],
            "campaigns": ["campaign", "campaigns"],
            "reputation": ["reputation", "evolution"],
            "recent": ["recent", "last", "today", "this week", "this month"],
            "risk": ["risk", "dangerous", "unsafe"],
            "changes": ["changes", "changed", "what changed"],
        }

    def search(
        self,
        query: str,
        filters: Optional[SearchFilter] = None,
    ) -> List[SearchResult]:
        """
        Search historical scans.

        Args:
            query: Natural language or structured query.
            filters: Optional structured filters to apply.

        Returns:
            List of matching ScanRecord objects with relevance scores.
        """
        parsed = self._parse_query(query)
        if filters:
            # Merge parsed filters with explicit filters
            merged = parsed.filters
            for field_name in ("domain", "url", "verdict", "start_date", "end_date", "limit"):
                explicit_val = getattr(filters, field_name, None)
                if explicit_val is not None:
                    setattr(merged, field_name, explicit_val)
            if filters.min_trust is not None:
                merged.min_trust = filters.min_trust
            if filters.max_trust is not None:
                merged.max_trust = filters.max_trust
            if filters.min_risk is not None:
                merged.min_risk = filters.min_risk
            if filters.max_risk is not None:
                merged.max_risk = filters.max_risk
            parsed.filters = merged

        return self._execute_search(parsed)

    def search_domain(
        self,
        domain: str,
        limit: int = 50,
    ) -> List[SearchResult]:
        """Search all scans for a specific domain."""
        if not self.scan_store:
            return []
        scans = self.scan_store.get_scans_for_domain(domain, limit=limit)
        return [
            SearchResult(scan=scan, relevance_score=1.0, matched_filters=["domain"])
            for scan in scans
        ]

    def search_time_range(
        self,
        start: datetime,
        end: datetime,
        limit: int = 100,
    ) -> List[SearchResult]:
        """Search scans within a time range."""
        if not self.scan_store:
            return []
        scans = self.scan_store.get_scans_in_time_range(start, end, limit=limit)
        return [
            SearchResult(
                scan=scan,
                relevance_score=1.0,
                matched_filters=["time_range"],
            )
            for scan in scans
        ]

    def search_by_verdict(
        self,
        verdict: str,
        limit: int = 100,
    ) -> List[SearchResult]:
        """Search scans by verdict."""
        if not self.scan_store:
            return []

        scans = self.scan_store.get_scans_in_time_range(
            datetime.now(timezone.utc) - timedelta(days=365 * 10),
            datetime.now(timezone.utc),
            limit=limit * 2,
        )
        results = []
        for scan in scans:
            if scan.final_verdict.lower() == verdict.lower():
                results.append(SearchResult(
                    scan=scan,
                    relevance_score=1.0,
                    matched_filters=["verdict"],
                ))
        return results[:limit]

    def search_by_trust_range(
        self,
        min_trust: float,
        max_trust: float,
        limit: int = 100,
    ) -> List[SearchResult]:
        """Search scans within a trust score range."""
        if not self.scan_store:
            return []
        all_domains = self.scan_store.get_all_domains()
        results = []

        for domain in all_domains:
            latest = self.scan_store.get_latest_scan_for_domain(domain)
            if latest and min_trust <= latest.trust_score <= max_trust:
                results.append(SearchResult(
                    scan=latest,
                    relevance_score=(latest.trust_score - min_trust) / max(max_trust - min_trust, 1),
                    matched_filters=["trust_range"],
                ))
            if len(results) >= limit:
                break

        return results[:limit]

    def get_infrastructure_changes(
        self,
        domain: str,
    ) -> Dict[str, Any]:
        """Get infrastructure change summary for a domain."""
        if not self.scan_store:
            return {"domain": domain, "changes": []}

        scans = self.scan_store.get_scans_for_domain(domain, limit=50)
        if len(scans) < 2:
            return {"domain": domain, "changes": [], "note": "Insufficient scan history"}

        from src.services.historical_intelligence.change_detection import ChangeDetectionEngine
        detector = ChangeDetectionEngine()
        changes = []
        scans_sorted = sorted(scans, key=lambda s: s.scan_timestamp)

        for i in range(1, len(scans_sorted)):
            detected = detector.detect_changes(scans_sorted[i - 1], scans_sorted[i])
            infra_changes = [
                c for c in detected
                if c.change_type in (
                    "hosting_changed", "ip_address_changed", "certificate_changed",
                    "registrar_changed", "dns_changed",
                )
            ]
            changes.extend([c.to_dict() for c in infra_changes])

        return {
            "domain": domain,
            "total_scans": len(scans),
            "infrastructure_changes": changes,
            "change_count": len(changes),
        }

    def get_certificate_history(
        self,
        domain: str,
    ) -> List[Dict[str, Any]]:
        """Get certificate history for a domain."""
        if not self.scan_store:
            return []

        scans = self.scan_store.get_scans_for_domain(domain, limit=50)
        scans = sorted(scans, key=lambda s: s.scan_timestamp)

        history = []
        for scan in scans:
            ssl = scan.collector_results.get("ssl_certificate", {})
            history.append({
                "timestamp": scan.scan_timestamp.isoformat(),
                "issuer": ssl.get("certificate_issuer", "N/A"),
                "subject_organization": ssl.get("subject_organization"),
                "valid_from": ssl.get("valid_from"),
                "valid_until": ssl.get("valid_until"),
                "days_remaining": ssl.get("days_remaining"),
                "certificate_valid": ssl.get("certificate_valid", False),
            })

        return history

    def get_registrar_history(
        self,
        domain: str,
    ) -> List[Dict[str, Any]]:
        """Get registrar history for a domain."""
        if not self.scan_store:
            return []

        scans = self.scan_store.get_scans_for_domain(domain, limit=50)
        scans = sorted(scans, key=lambda s: s.scan_timestamp)

        history = []
        for scan in scans:
            whois = scan.collector_results.get("whois", {})
            history.append({
                "timestamp": scan.scan_timestamp.isoformat(),
                "registrar": whois.get("registrar", "N/A"),
                "domain_age_days": whois.get("domain_age_days"),
                "creation_date": whois.get("creation_date"),
                "expiration_date": whois.get("expiration_date"),
            })

        return history

    # ── Internal ────────────────────────────────────────────────────

    def _parse_query(self, query: str) -> SearchQuery:
        """Parse a natural language query into structured filters."""
        query_lower = query.lower().strip()
        filters = SearchFilter()
        query_type = "general"

        # Domain detection
        if query_lower.startswith("show ") or query_lower.startswith("list "):
            # Try to extract domain
            words = query_lower.split()
            for word in words:
                if "." in word and not word.startswith(("http", "www")):
                    clean = word.strip(".,!?\"'")
                    if len(clean.split(".")) >= 2:
                        filters.domain = clean
                        break

        # Time range detection
        if "last 30 days" in query_lower or "past 30 days" in query_lower:
            filters.start_date = datetime.now(timezone.utc) - timedelta(days=30)
            query_type = "recent"
        elif "last 7 days" in query_lower or "past 7 days" in query_lower:
            filters.start_date = datetime.now(timezone.utc) - timedelta(days=7)
            query_type = "recent"
        elif "last 24 hours" in query_lower or "today" in query_lower:
            filters.start_date = datetime.now(timezone.utc) - timedelta(days=1)
            query_type = "recent"
        elif "this month" in query_lower:
            filters.start_date = datetime.now(timezone.utc).replace(day=1)
            query_type = "recent"
        elif "this week" in query_lower:
            filters.start_date = datetime.now(timezone.utc) - timedelta(days=7)
            query_type = "recent"

        # Specific query types
        for qtype, patterns in self._query_patterns.items():
            if any(p in query_lower for p in patterns):
                query_type = qtype
                break

        return SearchQuery(
            raw_query=query,
            filters=filters,
            query_type=query_type,
            interpretation=self._generate_interpretation(query_type, filters),
        )

    def _execute_search(self, query: SearchQuery) -> List[SearchResult]:
        """Execute a parsed query against the store."""
        if not self.scan_store:
            return []

        filters = query.filters

        if filters.domain:
            return self.search_domain(filters.domain, limit=filters.limit)

        if filters.start_date and filters.end_date:
            return self.search_time_range(
                filters.start_date, filters.end_date, limit=filters.limit,
            )

        if filters.start_date:
            return self.search_time_range(
                filters.start_date,
                datetime.now(timezone.utc),
                limit=filters.limit,
            )

        if filters.verdict:
            return self.search_by_verdict(filters.verdict, limit=filters.limit)

        if filters.min_trust is not None or filters.max_trust is not None:
            min_t = filters.min_trust or 0
            max_t = filters.max_trust or 100
            return self.search_by_trust_range(min_t, max_t, limit=filters.limit)

        # Default: return recent scans
        return self.search_time_range(
            datetime.now(timezone.utc) - timedelta(days=30),
            datetime.now(timezone.utc),
            limit=filters.limit,
        )

    @staticmethod
    def _generate_interpretation(
        query_type: str,
        filters: SearchFilter,
    ) -> str:
        """Generate a human-readable interpretation of the search query."""
        if query_type == "trust_history":
            return "Showing trust score history"
        elif query_type == "infrastructure":
            return "Showing infrastructure changes"
        elif query_type == "certificate":
            return "Showing certificate history"
        elif query_type == "campaigns":
            return "Showing detected campaigns"
        elif query_type == "reputation":
            return "Showing reputation evolution"
        elif query_type == "recent":
            return "Showing recent scans"
        elif query_type == "risk":
            return "Showing high-risk scans"
        elif query_type == "changes":
            return "Showing significant changes"
        return f"Showing scans matching: {filters.to_dict()}"
