"""
PhishGuard AI – AlienVault OTX Connector
===========================================
Connects to AlienVault Open Threat Exchange (OTX) for pulses and IOCs.
"""

from __future__ import annotations

import logging
from typing import List, Optional

from src.services.enterprise_soc.connectors.base import ConnectorBase, IOCFeedEntry

logger = logging.getLogger(__name__)


class OTXConnector(ConnectorBase):
    """Connector for AlienVault OTX threat intelligence."""

    API_URL = "https://otx.alienvault.com/api/v1/indicators"

    def __init__(self, api_key: Optional[str] = None, enabled: bool = True) -> None:
        super().__init__(name="otx", enabled=enabled)
        self.api_key = api_key

    def fetch(self) -> List[IOCFeedEntry]:
        entries: List[IOCFeedEntry] = []
        if not self.api_key:
            logger.warning("OTX connector requires an API key")
            return self._get_mock_data()

        try:
            import httpx
            headers = {"X-OTX-API-KEY": self.api_key}
            pulses_url = "https://otx.alienvault.com/api/v1/pulses/subscribed?limit=20"
            response = httpx.get(pulses_url, headers=headers, timeout=30)
            if response.status_code == 200:
                data = response.json()
                entries = self._parse_pulses(data.get("results", []))
        except ImportError:
            logger.warning("httpx not available — using mock data for OTX")
            entries = self._get_mock_data()
        except Exception as e:
            logger.warning("OTX fetch failed: %s", e)

        return entries

    def _parse_pulses(self, pulses: List[dict]) -> List[IOCFeedEntry]:
        entries: List[IOCFeedEntry] = []
        for pulse in pulses:
            name = pulse.get("name", "")
            tags = [t.lower() for t in pulse.get("tags", [])]
            for indicator in pulse.get("indicators", []):
                ioc_type = indicator.get("type", "").lower()
                value = indicator.get("indicator", "")
                if not value:
                    continue
                type_map = {
                    "domain": "domain", "hostname": "domain",
                    "url": "url", "uri": "url",
                    "ipv4": "ipv4", "ip": "ipv4",
                    "md5": "md5", "sha1": "sha1", "sha256": "sha256",
                    "email": "email",
                }
                mapped_type = type_map.get(ioc_type, "domain")
                entries.append(IOCFeedEntry(
                    ioc_type=mapped_type,
                    value=value,
                    confidence=0.7, severity="medium",
                    source="otx",
                    tags=["otx"] + tags[:5],
                    description=f"OTX: {name[:100]}",
                ))
        return entries

    def _get_mock_data(self) -> List[IOCFeedEntry]:
        return [
            IOCFeedEntry(ioc_type="domain", value="malware-otx.example.com",
                         confidence=0.7, severity="medium", source="otx_mock",
                         tags=["otx", "malware", "mock"],
                         description="Mock OTX pulse indicator"),
            IOCFeedEntry(ioc_type="sha256", value="b"*64,
                         confidence=0.8, severity="high", source="otx_mock",
                         tags=["otx", "mock"], malware="MockBot"),
        ]
