"""
PhishGuard AI – Connector Manager
====================================
Phase 11: Centralized manager for all threat intelligence feed connectors.

Manages: AbuseCH, URLhaus, MalwareBazaar, OpenPhish, PhishTank, OTX.

Features:
  - fetch(): Retrieve latest IOCs from all enabled connectors
  - normalize(): Convert feed data to standardized format
  - store_ioc(): Persist IOCs via the IOCDatabaseRepository
  - trigger_correlation(): Publish correlation events after ingestion
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from threading import Thread
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.connectors.base import ConnectorBase, IOCFeedEntry
from src.services.enterprise_soc.connectors.abuse_ch import AbuseCHConnector
from src.services.enterprise_soc.connectors.urlhaus import URLhausConnector
from src.services.enterprise_soc.connectors.malwarebazaar import MalwareBazaarConnector
from src.services.enterprise_soc.connectors.openphish import OpenPhishConnector
from src.services.enterprise_soc.connectors.phishtank import PhishTankConnector
from src.services.enterprise_soc.connectors.otx import OTXConnector
from src.services.enterprise_soc.event_bus import EventBus, EventType

logger = logging.getLogger(__name__)


class ConnectorManager:
    """
    Centralized manager for all threat intelligence connectors.

    Coordinates fetching, normalization, storage, and correlation
    across all configured threat feed connectors.
    """

    def __init__(
        self,
        ioc_repo: Any = None,
        event_bus: Optional[EventBus] = None,
        api_keys: Optional[Dict[str, str]] = None,
    ) -> None:
        self.ioc_repo = ioc_repo
        self.event_bus = event_bus
        self._api_keys = api_keys or {}

        # Initialize all connectors
        self.connectors: Dict[str, ConnectorBase] = {
            "abuse_ch": AbuseCHConnector(
                api_key=self._api_keys.get("abuse_ch"),
                enabled=True,
            ),
            "urlhaus": URLhausConnector(enabled=True),
            "malwarebazaar": MalwareBazaarConnector(
                api_key=self._api_keys.get("malwarebazaar"),
                enabled=True,
            ),
            "openphish": OpenPhishConnector(enabled=True),
            "phishtank": PhishTankConnector(
                api_key=self._api_keys.get("phishtank"),
                enabled=True,
            ),
            "otx": OTXConnector(
                api_key=self._api_keys.get("otx"),
                enabled=True,
            ),
        }

        # Tracking
        self._total_fetched: int = 0
        self._total_stored: int = 0
        self._last_fetch_all: Optional[str] = None
        self._errors: List[Dict[str, Any]] = []

    # ── Core Operations ──────────────────────────────────────────

    def fetch_all(self, parallel: bool = False) -> Dict[str, Dict[str, Any]]:
        """
        Fetch IOCs from all enabled connectors.

        Args:
            parallel: If True, fetch connectors in parallel threads.

        Returns:
            Dict mapping connector names to their fetch results.
        """
        results: Dict[str, Dict[str, Any]] = {}

        if parallel:
            threads = []
            import threading
            results_lock = threading.Lock()

            def fetch_connector(name: str) -> None:
                connector = self.connectors.get(name)
                if connector and connector.enabled:
                    entries = connector.fetch_with_stats()
                    stored = self._process_entries(name, entries)
                    with results_lock:
                        results[name] = {
                            "entries": len(entries),
                            "stored": stored,
                            "status": "ok",
                        }

            for name in self.connectors:
                t = Thread(target=fetch_connector, args=(name,))
                threads.append(t)
                t.start()

            for t in threads:
                t.join()
        else:
            for name, connector in self.connectors.items():
                try:
                    if connector.enabled:
                        entries = connector.fetch_with_stats()
                        stored = self._process_entries(name, entries)
                        results[name] = {
                            "entries": len(entries),
                            "stored": stored,
                            "status": "ok",
                        }
                    else:
                        results[name] = {
                            "entries": 0,
                            "stored": 0,
                            "status": "disabled",
                        }
                except Exception as e:
                    logger.error("Connector %s fetch failed: %s", name, e)
                    results[name] = {
                        "entries": 0,
                        "stored": 0,
                        "status": "error",
                        "error": str(e),
                    }
                    self._errors.append({
                        "connector": name,
                        "error": str(e),
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    })

        self._last_fetch_all = datetime.now(timezone.utc).isoformat()
        return results

    def fetch_connector(self, name: str) -> List[IOCFeedEntry]:
        """Fetch IOCs from a single connector by name."""
        connector = self.connectors.get(name)
        if not connector:
            logger.warning("Unknown connector: %s", name)
            return []
        if not connector.enabled:
            logger.info("Connector %s is disabled", name)
            return []

        entries = connector.fetch_with_stats()
        self._process_entries(name, entries)
        return entries

    def get_connector(self, name: str) -> Optional[ConnectorBase]:
        """Get a connector by name."""
        return self.connectors.get(name)

    def enable_connector(self, name: str) -> bool:
        """Enable a connector."""
        connector = self.connectors.get(name)
        if not connector:
            return False
        connector.enabled = True
        logger.info("Connector %s enabled", name)
        return True

    def disable_connector(self, name: str) -> bool:
        """Disable a connector."""
        connector = self.connectors.get(name)
        if not connector:
            return False
        connector.enabled = False
        logger.info("Connector %s disabled", name)
        return True

    # ── Processing Pipeline ─────────────────────────────────────

    def _process_entries(
        self, source: str, entries: List[IOCFeedEntry],
    ) -> int:
        """
        Process fetched entries: normalize → store → correlate.

        Returns the number of entries successfully stored.
        """
        stored_count = 0
        for entry in entries:
            try:
                # Normalize
                normalized = self.normalize(entry)

                # Store IOC
                if self.store_ioc(normalized):
                    stored_count += 1

                # Trigger correlation event
                if self.event_bus:
                    self.trigger_correlation(normalized, source)

            except Exception as e:
                logger.warning("Failed to process entry from %s: %s", source, e)

        self._total_fetched += len(entries)
        self._total_stored += stored_count
        return stored_count

    def normalize(self, entry: IOCFeedEntry) -> IOCFeedEntry:
        """
        Normalize a feed entry to a standard format.

        Ensures consistent ioc_type, confidence scoring, and tagging.
        """
        # Map ioc_type to standard values
        type_map = {
            "domain": "domain", "hostname": "domain",
            "url": "url", "uri": "url",
            "ip": "ipv4", "ipv4": "ipv4", "ipv6": "ipv6",
            "md5": "md5", "sha1": "sha1", "sha256": "sha256",
            "sha-256": "sha256", "sha-1": "sha1", "md-5": "md5",
            "email": "email", "e-mail": "email",
            "certificate": "certificate", "ssl_cert": "certificate",
            "asn": "asn", "as_number": "asn",
            "registrar": "registrar",
            "hosting_provider": "hosting_provider",
            "wallet": "wallet", "crypto": "wallet",
        }
        raw_type = entry.ioc_type.lower().replace(" ", "_")
        entry.ioc_type = type_map.get(raw_type, raw_type)

        # Adjust confidence based on source reliability
        source_boosts = {
            "phishtank": 0.1,
            "malwarebazaar": 0.1,
            "urlhaus": 0.1,
            "otx": 0.05,
        }
        source_lower = entry.source.lower()
        for key, boost in source_boosts.items():
            if key in source_lower:
                entry.confidence = min(entry.confidence + boost, 1.0)
                break

        # Ensure severity is valid
        valid_severities = {"low", "medium", "high", "critical"}
        if entry.severity not in valid_severities:
            if entry.confidence >= 0.8:
                entry.severity = "high"
            elif entry.confidence >= 0.5:
                entry.severity = "medium"
            else:
                entry.severity = "low"

        # Add source tag
        source_tag = entry.source.lower().replace(" ", "_")
        if source_tag not in entry.tags:
            entry.tags.append(source_tag)

        # Truncate very long values
        if len(entry.value) > 2048:
            entry.value = entry.value[:2048]

        return entry

    def store_ioc(self, entry: IOCFeedEntry) -> bool:
        """
        Store a normalized IOC entry via the IOC repository.

        Returns True if stored successfully.
        """
        if not self.ioc_repo:
            logger.warning("No IOC repository configured for storage")
            return False

        try:
            self.ioc_repo.add_ioc(
                ioc_type=entry.ioc_type,
                value=entry.value,
                confidence=entry.confidence,
                severity=entry.severity,
                source=entry.source,
                tags=entry.tags,
                description=entry.description[:500] if entry.description else "",
                properties={"reference": entry.reference, "malware": entry.malware},
            )
            return True
        except Exception as e:
            logger.warning("Failed to store IOC %s: %s", entry.value[:50], e)
            return False

    def trigger_correlation(self, entry: IOCFeedEntry, source: str) -> None:
        """Publish an event to trigger correlation after IOC ingestion."""
        if not self.event_bus:
            return

        self.event_bus.publish(
            EventType.IOC_CREATED,
            source=f"connector:{source}",
            data={
                "ioc_type": entry.ioc_type,
                "value": entry.value[:100],
                "confidence": entry.confidence,
                "severity": entry.severity,
                "source": entry.source,
            },
        )

    # ── Health Check ────────────────────────────────────────────

    def health_check(self, name: str) -> Dict[str, Any]:
        """
        Run a health check on a specific connector.

        Returns dict with status, latency, and error info.
        Does not store results (unlike fetch which processes IOCs).
        """
        connector = self.connectors.get(name)
        if not connector:
            return {"name": name, "status": "unknown", "error": "Connector not found"}

        start = time.time()
        try:
            if connector.enabled:
                # Try to fetch a few entries to test connectivity
                entries = connector.fetch()
                latency_ms = (time.time() - start) * 1000
                return {
                    "name": name,
                    "status": "healthy",
                    "enabled": True,
                    "entries_fetched": len(entries),
                    "latency_ms": round(latency_ms, 1),
                    "last_error": connector._error_count,
                }
            else:
                return {
                    "name": name,
                    "status": "disabled",
                    "enabled": False,
                    "entries_fetched": 0,
                    "latency_ms": 0,
                }
        except Exception as e:
            latency_ms = (time.time() - start) * 1000
            return {
                "name": name,
                "status": "unhealthy",
                "enabled": connector.enabled,
                "error": str(e),
                "latency_ms": round(latency_ms, 1),
            }

    def health_check_all(self) -> Dict[str, Dict[str, Any]]:
        """Run health checks on all connectors."""
        results = {}
        for name in self.connectors:
            results[name] = self.health_check(name)
        return results

    # ── Status & Stats ──────────────────────────────────────────

    def get_all_stats(self) -> List[Dict[str, Any]]:
        """Get statistics for all connectors."""
        return [c.get_stats() for c in self.connectors.values()]

    def get_connector_stats(self, name: str) -> Optional[Dict[str, Any]]:
        """Get statistics for a specific connector."""
        connector = self.connectors.get(name)
        if not connector:
            return None
        return connector.get_stats()

    def get_summary(self) -> Dict[str, Any]:
        """Get a summary of connector manager operations."""
        return {
            "total_fetched": self._total_fetched,
            "total_stored": self._total_stored,
            "connector_count": len(self.connectors),
            "enabled_count": sum(1 for c in self.connectors.values() if c.enabled),
            "last_fetch_all": self._last_fetch_all,
            "error_count": len(self._errors),
            "errors": self._errors[-5:],
        }

    def get_status(self) -> Dict[str, Any]:
        """Get overall connector manager status."""
        return {
            "name": "ConnectorManager",
            "connectors": {n: c.to_dict() for n, c in self.connectors.items()},
            "summary": self.get_summary(),
        }
