"""
PhishGuard AI – URLhaus Connector
====================================
Connects to Abuse.ch URLhaus feed for malicious URLs.
"""

from __future__ import annotations

import logging
from typing import List, Optional

from src.services.enterprise_soc.connectors.base import ConnectorBase, IOCFeedEntry

logger = logging.getLogger(__name__)


class URLhausConnector(ConnectorBase):
    """Connector for URLhaus malicious URL feed."""

    API_URL = "https://urlhaus.abuse.ch/downloads/csv_recent/"

    def __init__(self, enabled: bool = True) -> None:
        super().__init__(name="urlhaus", enabled=enabled)

    def fetch(self) -> List[IOCFeedEntry]:
        entries: List[IOCFeedEntry] = []
        try:
            import httpx
            response = httpx.get(self.API_URL, timeout=30, follow_redirects=True)
            if response.status_code == 200:
                entries = self._parse_csv(response.text)
        except ImportError:
            logger.warning("httpx not available — using mock data for URLhaus")
            entries = self._get_mock_data()
        except Exception as e:
            logger.error("URLhaus fetch failed: %s", e)

        return entries

    def _parse_csv(self, csv_text: str) -> List[IOCFeedEntry]:
        entries: List[IOCFeedEntry] = []
        lines = csv_text.strip().split("\n")
        for line in lines:
            if line.startswith("#") or not line.strip():
                continue
            parts = line.split(",")
            if len(parts) < 3:
                continue
            try:
                url = parts[2].strip()
                threat = parts[4].strip() if len(parts) > 4 else ""
                entries.append(IOCFeedEntry(
                    ioc_type="url",
                    value=url,
                    confidence=0.7, severity="high",
                    source="urlhaus",
                    tags=["malicious_url", threat.lower() if threat else "malware"],
                    description=f"URLhaus: {threat}" if threat else "URLhaus malicious URL",
                    malware=threat,
                    reference=f"https://urlhaus.abuse.ch/url/{parts[0].strip()}" if parts[0].strip() else "",
                ))
            except (IndexError, ValueError):
                continue
        return entries

    def _get_mock_data(self) -> List[IOCFeedEntry]:
        return [
            IOCFeedEntry(ioc_type="url", value="https://malware.example.com/urlhaus-test",
                         confidence=0.7, severity="high", source="urlhaus_mock",
                         tags=["malicious_url", "mock"], malware="AgentTesla"),
        ]
