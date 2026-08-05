"""
Tests for Enterprise SOC – Connectors (Phase 11).
"""

from __future__ import annotations

import pytest
from typing import List

from src.services.enterprise_soc.connectors.base import ConnectorBase, IOCFeedEntry


class MockConnector(ConnectorBase):
    """Mock connector for testing."""

    def __init__(self, name: str = "mock", enabled: bool = True,
                 entries: int = 3, should_fail: bool = False) -> None:
        super().__init__(name=name, enabled=enabled)
        self._entries = entries
        self._should_fail = should_fail

    def fetch(self) -> List[IOCFeedEntry]:
        if self._should_fail:
            raise ConnectionError("Mock fetch failed")
        return [
            IOCFeedEntry(
                ioc_type="domain", value=f"mock-{i}.example.com",
                confidence=0.7, severity="high", source=self.name,
                tags=["mock"], description=f"Mock entry {i}",
            )
            for i in range(self._entries)
        ]


class TestConnectorBase:
    """Tests for the Connector base class."""

    def test_fetch_with_stats_success(self) -> None:
        connector = MockConnector(entries=3)
        entries = connector.fetch_with_stats()
        assert len(entries) == 3
        assert connector._total_fetched == 3
        assert connector._last_fetch is not None
        assert connector._error_count == 0

    def test_fetch_with_stats_disabled(self) -> None:
        connector = MockConnector(enabled=False)
        entries = connector.fetch_with_stats()
        assert len(entries) == 0

    def test_fetch_with_stats_error(self) -> None:
        connector = MockConnector(should_fail=True)
        entries = connector.fetch_with_stats()
        assert len(entries) == 0
        assert connector._error_count == 1

    def test_get_stats(self) -> None:
        connector = MockConnector()
        connector.fetch_with_stats()
        stats = connector.get_stats()
        assert stats["name"] == "mock"
        assert stats["total_fetched"] >= 0
        assert stats["error_count"] == 0

    def test_to_dict(self) -> None:
        connector = MockConnector()
        d = connector.to_dict()
        assert d["name"] == "mock"
        assert d["enabled"] is True
        assert d["type"] == "MockConnector"


class TestIOCFeedEntry:
    """Tests for the IOCFeedEntry dataclass."""

    def test_entry_creation(self) -> None:
        entry = IOCFeedEntry(
            ioc_type="domain",
            value="evil.com",
            confidence=0.8,
            severity="high",
            source="test",
            tags=["phishing"],
            description="A malicious domain",
            reference="https://example.com/report",
            malware="Emotet",
        )
        assert entry.ioc_type == "domain"
        assert entry.value == "evil.com"
        assert entry.confidence == 0.8

    def test_to_dict(self) -> None:
        entry = IOCFeedEntry(ioc_type="url", value="https://evil.com/phish")
        d = entry.to_dict()
        assert d["ioc_type"] == "url"
        assert d["value"] == "https://evil.com/phish"
        assert "confidence" in d
        assert "severity" in d
        assert "source" in d


class TestConnectorManager:
    """Tests for the ConnectorManager."""

    @pytest.fixture
    def manager(self) -> Any:
        from src.services.enterprise_soc.connector_manager import ConnectorManager
        return ConnectorManager()

    def test_manager_initialization(self, manager: Any) -> None:
        assert len(manager.connectors) == 6
        assert "abuse_ch" in manager.connectors
        assert "urlhaus" in manager.connectors
        assert "malwarebazaar" in manager.connectors
        assert "openphish" in manager.connectors
        assert "phishtank" in manager.connectors
        assert "otx" in manager.connectors

    def test_get_connector(self, manager: Any) -> None:
        connector = manager.get_connector("abuse_ch")
        assert connector is not None
        assert connector.name == "abuse_ch"

    def test_get_connector_unknown(self, manager: Any) -> None:
        connector = manager.get_connector("unknown")
        assert connector is None

    def test_enable_disable_connector(self, manager: Any) -> None:
        assert manager.enable_connector("abuse_ch")
        assert manager.connectors["abuse_ch"].enabled
        assert manager.disable_connector("abuse_ch")
        assert not manager.connectors["abuse_ch"].enabled

    def test_get_summary(self, manager: Any) -> None:
        summary = manager.get_summary()
        assert summary["connector_count"] == 6
        assert "total_fetched" in summary

    def test_get_all_stats(self, manager: Any) -> None:
        stats = manager.get_all_stats()
        assert len(stats) == 6

    def test_get_status(self, manager: Any) -> None:
        status = manager.get_status()
        assert status["name"] == "ConnectorManager"
        assert len(status["connectors"]) == 6

    def test_normalize_entry(self, manager: Any) -> None:
        entry = IOCFeedEntry(
            ioc_type="hostname",
            value="Evil.COM",
            confidence=0.6,
            severity="warning",
            source="otx",
        )
        normalized = manager.normalize(entry)
        assert normalized.ioc_type == "domain"
        assert normalized.confidence > 0.6  # Boosted by source
        assert normalized.severity == "medium"  # Mapped from confidence
        assert "otx" in normalized.tags


from typing import Any
