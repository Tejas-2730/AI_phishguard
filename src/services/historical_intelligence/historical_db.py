"""
PhishGuard AI – Historical Database
=====================================
Part 1: Persistent storage for every scan.

Stores:
  - Domain, URL, Timestamp
  - Trust Score, Confidence
  - Collector Results
  - Evidence Graph (serialized)
  - Reasoning Graph (serialized)
  - Contradictions, Risk Factors
  - Positive/Negative Signals
  - Metadata, Version

Every scan is immutable. Never overwrites previous scans.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from src.database.database import SessionLocal
from src.database.models import HistoricalScan

logger = logging.getLogger(__name__)


# ── Data Classes ────────────────────────────────────────────────────

@dataclass
class ScanRecord:
    """A single scan record for programmatic access."""
    id: str
    domain: str
    url: str
    scan_timestamp: datetime
    trust_score: float
    confidence: float
    final_verdict: str
    risk_score: float
    collector_results: Dict[str, Any] = field(default_factory=dict)
    evidence_graph: Dict[str, Any] = field(default_factory=dict)
    reasoning_graph: Dict[str, Any] = field(default_factory=dict)
    contradictions: List[Dict[str, Any]] = field(default_factory=list)
    risk_factors: List[Dict[str, Any]] = field(default_factory=list)
    positive_signals: List[Dict[str, Any]] = field(default_factory=list)
    negative_signals: List[Dict[str, Any]] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    schema_version: int = 1
    expected_trust: Optional[float] = None
    expected_risk: Optional[float] = None
    expected_confidence: Optional[float] = None
    processing_time_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["scan_timestamp"] = self.scan_timestamp.isoformat() if self.scan_timestamp else None
        return d


@dataclass
class ScanDiff:
    """Differences between two consecutive scans of the same domain."""
    domain: str
    previous_scan_id: str
    current_scan_id: str
    previous_timestamp: datetime
    current_timestamp: datetime
    trust_score_delta: float
    confidence_delta: float
    risk_score_delta: float
    verdict_changed: bool
    previous_verdict: str
    current_verdict: str
    collector_deltas: Dict[str, float] = field(default_factory=dict)
    new_evidence_count: int = 0
    resolved_evidence_count: int = 0
    changed_factors: List[str] = field(default_factory=list)


# ── Repository ──────────────────────────────────────────────────────

class HistoricalScanStore:
    """
    Persistent store for immutable scan records.

    Every scan is written once and never modified.
    Supports efficient queries by domain, time range, and score.
    """

    def __init__(self, db: Optional[Session] = None) -> None:
        self.db = db or SessionLocal()

    def save_scan(
        self,
        domain: str,
        url: str,
        trust_score: float,
        confidence: float,
        final_verdict: str,
        risk_score: float,
        collector_results: Optional[Dict[str, Any]] = None,
        evidence_graph: Optional[Dict[str, Any]] = None,
        reasoning_graph: Optional[Dict[str, Any]] = None,
        contradictions: Optional[List[Dict[str, Any]]] = None,
        risk_factors: Optional[List[Dict[str, Any]]] = None,
        positive_signals: Optional[List[Dict[str, Any]]] = None,
        negative_signals: Optional[List[Dict[str, Any]]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        processing_time_ms: float = 0.0,
        expected_trust: Optional[float] = None,
        expected_risk: Optional[float] = None,
        expected_confidence: Optional[float] = None,
    ) -> ScanRecord:
        """Save a new immutable scan record. Returns the ScanRecord."""
        scan = HistoricalScan(
            domain=domain,
            url=url,
            trust_score=trust_score,
            confidence=confidence,
            final_verdict=final_verdict,
            risk_score=risk_score,
            collector_results=json.dumps(collector_results or {}),
            evidence_graph=json.dumps(evidence_graph or {}),
            reasoning_graph=json.dumps(reasoning_graph or {}),
            contradictions=json.dumps(contradictions or []),
            risk_factors=json.dumps(risk_factors or []),
            positive_signals=json.dumps(positive_signals or []),
            negative_signals=json.dumps(negative_signals or []),
            scan_metadata=json.dumps(metadata or {}),
            processing_time_ms=processing_time_ms,
            expected_trust=expected_trust,
            expected_risk=expected_risk,
            expected_confidence=expected_confidence,
        )
        self.db.add(scan)
        self.db.commit()
        self.db.refresh(scan)
        return self._to_record(scan)

    def get_scan(self, scan_id: str) -> Optional[ScanRecord]:
        """Get a single scan by ID."""
        scan = self.db.query(HistoricalScan).filter(HistoricalScan.id == scan_id).first()
        return self._to_record(scan) if scan else None

    def get_scans_for_domain(
        self,
        domain: str,
        limit: int = 50,
        offset: int = 0,
    ) -> List[ScanRecord]:
        """Get all scans for a domain, ordered by timestamp descending."""
        scans = (
            self.db.query(HistoricalScan)
            .filter(HistoricalScan.domain == domain)
            .order_by(HistoricalScan.scan_timestamp.desc())
            .limit(limit)
            .offset(offset)
            .all()
        )
        return [self._to_record(s) for s in scans]

    def get_scans_for_url(
        self,
        url: str,
        limit: int = 50,
    ) -> List[ScanRecord]:
        """Get all scans for a URL."""
        scans = (
            self.db.query(HistoricalScan)
            .filter(HistoricalScan.url == url)
            .order_by(HistoricalScan.scan_timestamp.desc())
            .limit(limit)
            .all()
        )
        return [self._to_record(s) for s in scans]

    def get_scans_in_time_range(
        self,
        start: datetime,
        end: datetime,
        limit: int = 100,
    ) -> List[ScanRecord]:
        """Get all scans within a time range."""
        scans = (
            self.db.query(HistoricalScan)
            .filter(
                HistoricalScan.scan_timestamp >= start,
                HistoricalScan.scan_timestamp <= end,
            )
            .order_by(HistoricalScan.scan_timestamp.desc())
            .limit(limit)
            .all()
        )
        return [self._to_record(s) for s in scans]

    def get_latest_scan_for_domain(self, domain: str) -> Optional[ScanRecord]:
        """Get the most recent scan for a domain."""
        scan = (
            self.db.query(HistoricalScan)
            .filter(HistoricalScan.domain == domain)
            .order_by(HistoricalScan.scan_timestamp.desc())
            .first()
        )
        return self._to_record(scan) if scan else None

    def get_previous_scan(self, scan_id: str) -> Optional[ScanRecord]:
        """Get the scan immediately before a given scan for the same domain."""
        current = self.get_scan(scan_id)
        if not current:
            return None
        scan = (
            self.db.query(HistoricalScan)
            .filter(
                HistoricalScan.domain == current.domain,
                HistoricalScan.scan_timestamp < current.scan_timestamp,
            )
            .order_by(HistoricalScan.scan_timestamp.desc())
            .first()
        )
        return self._to_record(scan) if scan else None

    def count_scans(self) -> int:
        """Total number of scans stored."""
        from sqlalchemy import func
        return self.db.query(func.count(HistoricalScan.id)).scalar() or 0

    def count_scans_for_domain(self, domain: str) -> int:
        """Number of scans for a specific domain."""
        from sqlalchemy import func
        return (
            self.db.query(func.count(HistoricalScan.id))
            .filter(HistoricalScan.domain == domain)
            .scalar() or 0
        )

    def get_all_domains(self, limit: int = 1000) -> List[str]:
        """Get all unique domains that have been scanned."""
        results = (
            self.db.query(HistoricalScan.domain)
            .distinct()
            .limit(limit)
            .all()
        )
        return [r[0] for r in results]

    def get_domains_with_multiple_scans(self, min_scans: int = 2) -> List[str]:
        """Get domains that have been scanned at least min_scans times."""
        from sqlalchemy import func
        results = (
            self.db.query(HistoricalScan.domain)
            .group_by(HistoricalScan.domain)
            .having(func.count(HistoricalScan.id) >= min_scans)
            .all()
        )
        return [r[0] for r in results]

    def get_all_scans(self, limit: int = 1000) -> List[ScanRecord]:
        """Get all scans across all domains."""
        scans = (
            self.db.query(HistoricalScan)
            .order_by(HistoricalScan.scan_timestamp.desc())
            .limit(limit)
            .all()
        )
        return [self._to_record(s) for s in scans]

    def delete_scan(self, scan_id: str) -> bool:
        """Delete a scan record. Returns True if deleted."""
        scan = self.db.query(HistoricalScan).filter(HistoricalScan.id == scan_id).first()
        if not scan:
            return False
        self.db.delete(scan)
        self.db.commit()
        return True

    def _to_record(self, scan: HistoricalScan) -> ScanRecord:
        """Convert an ORM model to a ScanRecord dataclass."""
        return ScanRecord(
            id=scan.id,
            domain=scan.domain,
            url=scan.url,
            scan_timestamp=scan.scan_timestamp,
            trust_score=scan.trust_score,
            confidence=scan.confidence,
            final_verdict=scan.final_verdict,
            risk_score=scan.risk_score,
            collector_results=self._safe_json_loads(scan.collector_results),
            evidence_graph=self._safe_json_loads(scan.evidence_graph),
            reasoning_graph=self._safe_json_loads(scan.reasoning_graph),
            contradictions=self._safe_json_loads(scan.contradictions, []),
            risk_factors=self._safe_json_loads(scan.risk_factors, []),
            positive_signals=self._safe_json_loads(scan.positive_signals, []),
            negative_signals=self._safe_json_loads(scan.negative_signals, []),
            metadata=self._safe_json_loads(scan.scan_metadata),
            schema_version=scan.schema_version,
            expected_trust=scan.expected_trust,
            expected_risk=scan.expected_risk,
            expected_confidence=scan.expected_confidence,
            processing_time_ms=scan.processing_time_ms,
        )

    @staticmethod
    def _safe_json_loads(value: Optional[str], default: Any = None) -> Any:
        if not value:
            return default if default is not None else {}
        try:
            return json.loads(value)
        except (json.JSONDecodeError, TypeError):
            return default if default is not None else {}

    def close(self) -> None:
        """Close the database session."""
        self.db.close()
