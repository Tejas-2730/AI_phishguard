"""
PhishGuard AI – PhishTank Connector
======================================
Connects to PhishTank phishing URL feed.
"""

from __future__ import annotations

import logging
from typing import List, Optional

from src.services.enterprise_soc.connectors.base import ConnectorBase, IOCFeedEntry

logger = logging.getLogger(__name__)


class PhishTankConnector(ConnectorBase):
    """Connector for PhishTank phishing URL feed."""

    FEED_URL = "https://data.phishtank.com/data/online-valid.csv"

    def __init__(self, api_key: Optional[str] = None, enabled: bool = True) -> None:
        super().__init__(name="phishtank", enabled=enabled)
        self.api_key = api_key

    def fetch(self) -> List[IOCFeedEntry]:
        entries: List[IOCFeedEntry] = []
        feed_url = f"https://data.phishtank.com/data/{self.api_key}/online-valid.csv" if self.api_key else self.FEED_URL
        try:
            import httpx
            response = httpx.get(feed_url, timeout=30, follow_redirects=True)
            if response.status_code == 200:
                entries = self._parse_csv(response.text)
        except ImportError:
            logger.warning("httpx not available — using mock data for PhishTank")
            entries = self._get_mock_data()
        except Exception as e:
            logger.warning("PhishTank fetch failed: %s", e)

        return entries

    def _parse_csv(self, csv_text: str) -> List[IOCFeedEntry]:
        entries: List[IOCFeedEntry] = []
        lines = csv_text.strip().split("\n")
        for i, line in enumerate(lines):
            if i == 0 or not line.strip():
                continue
            parts = line.split(",")
            if len(parts) < 2:
                continue
            try:
                url = parts[1].strip().strip('"')
                phish_detail = parts[4].strip().strip('"') if len(parts) > 4 else ""
                target = parts[5].strip().strip('"') if len(parts) > 5 else ""
                entries.append(IOCFeedEntry(
                    ioc_type="url",
                    value=url,
                    confidence=0.7, severity="high",
                    source="phishtank",
                    tags=["phishing", "phishtank", target.lower() if target else ""],
                    description=f"PhishTank: {target}" if target else "PhishTank verified phishing URL",
                    reference=phish_detail,
                ))
            except (IndexError, ValueError):
                continue
        return entries

    def _get_mock_data(self) -> List[IOCFeedEntry]:
        return [
            IOCFeedEntry(ioc_type="url", value="https://phishing.phishtank.example.com/login",
                         confidence=0.7, severity="high", source="phishtank_mock",
                         tags=["phishing", "mock"], description="Mock PhishTank phishing URL"),
        ]
