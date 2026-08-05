"""
PhishGuard AI – OpenPhish Connector
======================================
Connects to OpenPhish phishing URL feed.
"""

from __future__ import annotations

import logging
from typing import List

from src.services.enterprise_soc.connectors.base import ConnectorBase, IOCFeedEntry

logger = logging.getLogger(__name__)


class OpenPhishConnector(ConnectorBase):
    """Connector for OpenPhish phishing URL feed."""

    FEED_URL = "https://openphish.com/feed.txt"

    def __init__(self, enabled: bool = True) -> None:
        super().__init__(name="openphish", enabled=enabled)

    def fetch(self) -> List[IOCFeedEntry]:
        entries: List[IOCFeedEntry] = []
        try:
            import httpx
            response = httpx.get(self.FEED_URL, timeout=30)
            if response.status_code == 200:
                urls = response.text.strip().split("\n")
                for url in urls:
                    url = url.strip()
                    if url and not url.startswith("#"):
                        entries.append(IOCFeedEntry(
                            ioc_type="url",
                            value=url,
                            confidence=0.6, severity="medium",
                            source="openphish",
                            tags=["phishing", "openphish"],
                            description="OpenPhish phishing URL",
                        ))
        except ImportError:
            logger.warning("httpx not available — using mock data for OpenPhish")
            entries = [IOCFeedEntry(
                ioc_type="url", value="https://phishing.openphish.example.com",
                confidence=0.6, severity="medium", source="openphish_mock",
                tags=["phishing", "mock"],
            )]
        except Exception as e:
            logger.error("OpenPhish fetch failed: %s", e)

        return entries
