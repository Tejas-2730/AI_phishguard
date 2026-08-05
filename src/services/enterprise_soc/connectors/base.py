"""
PhishGuard AI – Connector Base Interface
==========================================
Phase 11: Abstract base class for all threat intelligence feed connectors.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


@dataclass
class IOCFeedEntry:
    """Standardized IOC entry from any threat feed connector."""
    ioc_type: str = "domain"  # domain, url, ipv4, sha256, etc.
    value: str = ""
    confidence: float = 0.5
    severity: str = "medium"
    source: str = ""
    tags: List[str] = field(default_factory=list)
    description: str = ""
    reference: str = ""
    malware: str = ""
    first_seen: Optional[str] = None
    additional: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ioc_type": self.ioc_type,
            "value": self.value,
            "confidence": self.confidence,
            "severity": self.severity,
            "source": self.source,
            "tags": self.tags,
            "description": self.description,
            "reference": self.reference,
            "malware": self.malware,
        }


class ConnectorBase(ABC):
    """Abstract base class for threat intelligence feed connectors."""

    def __init__(self, name: str, enabled: bool = True) -> None:
        self.name = name
        self.enabled = enabled
        self._last_fetch: Optional[str] = None
        self._total_fetched: int = 0
        self._error_count: int = 0

    @abstractmethod
    def fetch(self) -> List[IOCFeedEntry]:
        """Fetch latest IOCs from the threat feed. Returns list of IOCFeedEntry."""
        ...

    def fetch_with_stats(self) -> List[IOCFeedEntry]:
        """Fetch IOCs with error handling and statistics tracking."""
        if not self.enabled:
            logger.info("Connector %s is disabled, skipping fetch", self.name)
            return []

        try:
            entries = self.fetch()
            self._last_fetch = datetime.now(timezone.utc).isoformat()
            self._total_fetched += len(entries)
            logger.info(
                "Connector %s fetched %d IOCs (total: %d)",
                self.name, len(entries), self._total_fetched,
            )
            return entries
        except Exception as e:
            self._error_count += 1
            logger.error("Connector %s fetch failed: %s", self.name, e)
            return []

    def get_stats(self) -> Dict[str, Any]:
        """Get connector statistics."""
        return {
            "name": self.name,
            "enabled": self.enabled,
            "last_fetch": self._last_fetch,
            "total_fetched": self._total_fetched,
            "error_count": self._error_count,
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "enabled": self.enabled,
            "type": self.__class__.__name__,
            "stats": self.get_stats(),
        }
