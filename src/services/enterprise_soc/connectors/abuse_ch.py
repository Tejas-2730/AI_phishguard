"""
PhishGuard AI – Abuse.ch Connector
====================================
Connects to Abuse.ch SSL Blacklist, URLhaus, and ThreatFox feeds.
"""

from __future__ import annotations

import logging
from typing import List, Optional

from src.services.enterprise_soc.connectors.base import ConnectorBase, IOCFeedEntry

logger = logging.getLogger(__name__)


class AbuseCHConnector(ConnectorBase):
    """Connector for Abuse.ch intelligence feeds."""

    FEED_URLS = {
        "ssl_blacklist": "https://sslbl.abuse.ch/blacklist/sslblacklist.csv",
        "threatfox": "https://threatfox.abuse.ch/export/csv/recent/",
    }

    def __init__(self, api_key: Optional[str] = None, enabled: bool = True) -> None:
        super().__init__(name="abuse_ch", enabled=enabled)
        self.api_key = api_key

    def fetch(self) -> List[IOCFeedEntry]:
        """Fetch IOCs from Abuse.ch feeds."""
        entries: List[IOCFeedEntry] = []
        try:
            import httpx
            for feed_name, url in self.FEED_URLS.items():
                try:
                    response = httpx.get(url, timeout=30, follow_redirects=True)
                    if response.status_code == 200:
                        feed_entries = self._parse_csv(response.text, feed_name)
                        entries.extend(feed_entries)
                        logger.debug("Abuse.ch %s: %d entries", feed_name, len(feed_entries))
                except Exception as e:
                    logger.warning("Abuse.ch feed %s error: %s", feed_name, e)
        except ImportError:
            logger.warning("httpx not available — using mock data for Abuse.ch")
            entries = self._get_mock_data()

        return entries

    def _parse_csv(self, csv_text: str, feed_name: str) -> List[IOCFeedEntry]:
        """Parse CSV response from Abuse.ch."""
        entries: List[IOCFeedEntry] = []
        lines = csv_text.strip().split("\n")
        for line in lines:
            if line.startswith("#") or not line.strip():
                continue
            parts = line.split(",")
            if len(parts) < 2:
                continue
            try:
                if feed_name == "ssl_blacklist":
                    entries.append(IOCFeedEntry(
                        ioc_type="certificate",
                        value=parts[0].strip(),
                        source="abuse.ch_sslbl",
                        tags=["ssl_blacklist", "malicious_cert"],
                    ))
                elif feed_name == "threatfox":
                    entries.append(IOCFeedEntry(
                        ioc_type="domain" if "." in parts[2] else "ipv4",
                        value=parts[2].strip(),
                        confidence=0.6,
                        severity="high",
                        source="abuse.ch_threatfox",
                        tags=["threatfox", parts[1].strip() if len(parts) > 1 else "malware"],
                        description=parts[4].strip() if len(parts) > 4 else "",
                        malware=parts[5].strip() if len(parts) > 5 else "",
                    ))
            except (IndexError, ValueError):
                continue
        return entries

    def _get_mock_data(self) -> List[IOCFeedEntry]:
        """Return mock data when external libraries are unavailable."""
        return [
            IOCFeedEntry(
                ioc_type="certificate",
                value="example-malicious-cert-abuse",
                confidence=0.6, severity="high",
                source="abuse.ch_mock", tags=["ssl_blacklist", "mock"],
            ),
            IOCFeedEntry(
                ioc_type="domain",
                value="malware-c2.abuse.ch",
                confidence=0.7, severity="high",
                source="abuse.ch_mock", tags=["threatfox", "mock"],
                malware="Emotet",
            ),
        ]
