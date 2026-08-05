"""
Tests for Enterprise SOC – IOC Repository (Phase 10/11).
"""

from __future__ import annotations

import pytest
from datetime import datetime, timezone, timedelta

from src.services.enterprise_soc.ioc_repository import (
    IOCRepository, IOCEntry, IOCType, IOCSeverity, IOCObservation,
)


class TestIOCRepository:
    """Tests for the in-memory IOC repository."""

    @pytest.fixture
    def repo(self) -> IOCRepository:
        return IOCRepository()

    def test_add_ioc(self, repo: IOCRepository) -> None:
        entry = repo.add_ioc(IOCType.DOMAIN, "example.com", source="test")
        assert entry is not None
        assert entry.value == "example.com"
        assert entry.ioc_type == IOCType.DOMAIN
        assert entry.source == "test"
        assert entry.confidence == 0.5

    def test_add_ioc_deduplication(self, repo: IOCRepository) -> None:
        entry1 = repo.add_ioc(IOCType.DOMAIN, "example.com", confidence=0.5)
        entry2 = repo.add_ioc(IOCType.DOMAIN, "Example.COM", confidence=0.8)
        assert entry1.id == entry2.id
        assert entry2.confidence >= entry1.confidence

    def test_find_ioc(self, repo: IOCRepository) -> None:
        repo.add_ioc(IOCType.IPV4, "192.168.1.1")
        found = repo.find_ioc(IOCType.IPV4, "192.168.1.1")
        assert found is not None
        assert found.value == "192.168.1.1"

    def test_find_nonexistent(self, repo: IOCRepository) -> None:
        found = repo.find_ioc(IOCType.DOMAIN, "nonexistent.com")
        assert found is None

    def test_search_iocs_by_type(self, repo: IOCRepository) -> None:
        repo.add_ioc(IOCType.DOMAIN, "domain1.com")
        repo.add_ioc(IOCType.DOMAIN, "domain2.com")
        repo.add_ioc(IOCType.IPV4, "10.0.0.1")

        results = repo.search_iocs(ioc_type=IOCType.DOMAIN)
        assert len(results) == 2

        results = repo.search_iocs(ioc_type=IOCType.IPV4)
        assert len(results) == 1

    def test_search_iocs_by_severity(self, repo: IOCRepository) -> None:
        repo.add_ioc(IOCType.DOMAIN, "critical-ioc.com", confidence=0.95)
        repo.add_ioc(IOCType.DOMAIN, "low-ioc.com", confidence=0.2)

        results = repo.search_iocs(severity=IOCSeverity.CRITICAL)
        assert len(results) == 1

    def test_search_iocs_by_query(self, repo: IOCRepository) -> None:
        repo.add_ioc(IOCType.DOMAIN, "phishing-example.com")
        repo.add_ioc(IOCType.DOMAIN, "legitimate-site.com")

        results = repo.search_iocs(query="phishing")
        assert len(results) == 1

    def test_search_iocs_min_confidence(self, repo: IOCRepository) -> None:
        repo.add_ioc(IOCType.DOMAIN, "high-ioc.com", confidence=0.9)
        repo.add_ioc(IOCType.DOMAIN, "low-ioc.com", confidence=0.1)

        results = repo.search_iocs(min_confidence=0.5)
        assert len(results) == 1

    def test_bulk_add_iocs(self, repo: IOCRepository) -> None:
        iocs = [
            {"type": "domain", "value": "domain1.com"},
            {"type": "domain", "value": "domain2.com"},
            {"type": "ipv4", "value": "10.0.0.1"},
        ]
        entries = repo.bulk_add_iocs(iocs, source="bulk_test")
        assert len(entries) == 3

    def test_get_types_counts(self, repo: IOCRepository) -> None:
        repo.add_ioc(IOCType.DOMAIN, "d1.com")
        repo.add_ioc(IOCType.DOMAIN, "d2.com")
        repo.add_ioc(IOCType.IPV4, "10.0.0.1")

        counts = repo.get_ioc_count()
        assert counts.get("domain", 0) == 2
        assert counts.get("ipv4", 0) == 1

    def test_get_severity_counts(self, repo: IOCRepository) -> None:
        repo.add_ioc(IOCType.DOMAIN, "critical.com", confidence=0.95)
        repo.add_ioc(IOCType.DOMAIN, "medium.com", confidence=0.5)

        counts = repo.get_severity_counts()
        assert counts.get("critical", 0) >= 1

    def test_link_to_campaign(self, repo: IOCRepository) -> None:
        entry = repo.add_ioc(IOCType.DOMAIN, "campaign-ioc.com")
        linked = repo.link_to_campaign(entry.id, "campaign-123")
        assert linked
        assert "campaign-123" in entry.related_campaigns

    def test_link_to_threat_actor(self, repo: IOCRepository) -> None:
        entry = repo.add_ioc(IOCType.DOMAIN, "actor-ioc.com")
        linked = repo.link_to_threat_actor(entry.id, "APT-42")
        assert linked
        assert "APT-42" in entry.related_threat_actors

    def test_delete_ioc(self, repo: IOCRepository) -> None:
        entry = repo.add_ioc(IOCType.DOMAIN, "delete-me.com")
        assert repo.get_ioc(entry.id) is not None
        deleted = repo.delete_ioc(entry.id)
        assert deleted
        assert repo.get_ioc(entry.id) is None

    def test_clear(self, repo: IOCRepository) -> None:
        repo.add_ioc(IOCType.DOMAIN, "d1.com")
        repo.add_ioc(IOCType.DOMAIN, "d2.com")
        repo.clear()
        assert len(repo.get_all_iocs()) == 0

    def test_get_recent_iocs(self, repo: IOCRepository) -> None:
        repo.add_ioc(IOCType.DOMAIN, "recent.com")
        recent = repo.get_recent_iocs(24)
        assert len(recent) == 1

    def test_observe_ioc(self, repo: IOCRepository) -> None:
        entry = repo.add_ioc(IOCType.DOMAIN, "observed.com")
        assert entry.times_observed == 1
        repo.observe_ioc(entry.id, source="re-observation", confidence=0.9)
        assert entry.times_observed == 2
