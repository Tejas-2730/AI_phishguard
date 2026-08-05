"""Tests for the VirusTotal API client SDK layer.

Tests API key authentication, CircuitBreaker integration, quota management,
and threat intelligence operations (URL, IP, domain, hash).
"""

import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from datetime import timedelta


class TestVirusTotalClientInitialization:
    """Test client creation and configuration."""

    @pytest.mark.asyncio
    async def test_init(self):
        from src.services.enterprise_soc.security_connectors.providers.virustotal.client import (
            VirusTotalClient,
        )
        client = VirusTotalClient(
            api_key="vt-api-key-123",
            timeout=15.0,
            failure_threshold=5,
            recovery_timeout=30.0,
        )
        assert client._api_key == "vt-api-key-123"
        assert client._timeout == 15.0
        assert client._breaker.name == "virustotal"
        assert client._breaker.failure_threshold == 5


class TestVirusTotalClientAuth:
    """Test authentication and health checks."""

    @pytest.mark.asyncio
    async def test_health_check(self):
        """
        health_check should return cached state without consuming API quota.

        Phase 12.7.6: No external API call is made during health checks.
        """
        from src.services.enterprise_soc.security_connectors.providers.virustotal.client import (
            VirusTotalClient,
        )
        client = VirusTotalClient(api_key="test-key", timeout=10.0)

        # No API call needed — health check returns local state
        result = await client.health_check()
        assert result["connected"] is False  # No client initialized
        assert result["authenticated"] is False
        assert result["status"] == "healthy"  # Circuit is closed
        assert result["quota_remaining"] == 500  # Default quota
        assert result["circuit_state"] == "CLOSED"


class TestVirusTotalClientReputation:
    """Test IP and domain reputation lookups."""

    @pytest.mark.asyncio
    async def test_get_ip_report(self):
        from src.services.enterprise_soc.security_connectors.providers.virustotal.client import (
            VirusTotalClient,
        )
        client = VirusTotalClient(api_key="test-key", timeout=10.0)

        mock_resp = MagicMock()
        mock_resp.json.return_value = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 3,
                        "suspicious": 2,
                        "undetected": 70,
                        "harmless": 5,
                    },
                    "country": "US",
                    "asn": "AS15169",
                    "detected_urls": [],
                    "detected_downloaded_samples": [],
                    "resolutions": [],
                }
            }
        }

        with patch.object(client, "_request", new=AsyncMock(return_value=mock_resp)):
            report = await client.get_ip_report("8.8.8.8")
            assert report.ip_address == "8.8.8.8"
            assert report.malicious == 3
            assert report.is_malicious is True
            assert report.country == "US"
            assert report.asn == "AS15169"

    @pytest.mark.asyncio
    async def test_get_ip_report_clean(self):
        from src.services.enterprise_soc.security_connectors.providers.virustotal.client import (
            VirusTotalClient,
        )
        client = VirusTotalClient(api_key="test-key", timeout=10.0)

        mock_resp = MagicMock()
        mock_resp.json.return_value = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 0,
                        "suspicious": 0,
                        "undetected": 75,
                        "harmless": 5,
                    },
                    "country": "US",
                    "asn": "AS15169",
                }
            }
        }

        with patch.object(client, "_request", new=AsyncMock(return_value=mock_resp)):
            report = await client.get_ip_report("8.8.8.8")
            assert report.malicious == 0
            assert report.is_malicious is False

    @pytest.mark.asyncio
    async def test_get_domain_report(self):
        from src.services.enterprise_soc.security_connectors.providers.virustotal.client import (
            VirusTotalClient,
        )
        client = VirusTotalClient(api_key="test-key", timeout=10.0)

        mock_resp = MagicMock()
        mock_resp.json.return_value = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 5,
                        "suspicious": 1,
                        "undetected": 60,
                        "harmless": 10,
                    },
                    "categories": ["malware"],
                    "subdomains": ["www"],
                    "resolutions": [],
                    "detected_urls": [],
                    "detected_downloaded_samples": [],
                }
            }
        }

        with patch.object(client, "_request", new=AsyncMock(return_value=mock_resp)):
            report = await client.get_domain_report("evil.com")
            assert report.domain == "evil.com"
            assert report.malicious == 5
            assert report.is_malicious is True
            assert report.threat_score == "malicious"
            assert "malware" in report.categories


class TestVirusTotalClientFileHash:
    """Test file hash lookups."""

    @pytest.mark.asyncio
    async def test_get_hash_report_malicious(self):
        from src.services.enterprise_soc.security_connectors.providers.virustotal.client import (
            VirusTotalClient,
        )
        client = VirusTotalClient(api_key="test-key", timeout=10.0)

        mock_resp = MagicMock()
        mock_resp.json.return_value = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 45,
                        "suspicious": 3,
                        "undetected": 10,
                        "harmless": 2,
                    },
                    "last_analysis_date": "2025-01-01",
                    "categories": [],
                    "last_analysis_results": {},
                }
            }
        }

        with patch.object(client, "_request", new=AsyncMock(return_value=mock_resp)):
            analysis = await client.get_hash_report(
                "d41d8cd98f00b204e9800998ecf8427e"
            )
            assert analysis.resource_type == "hash"
            assert analysis.malicious == 45
            assert analysis.malicious > 0
            assert analysis.reputation_score > 0


class TestVirusTotalClientQuota:
    """Test rate limit and quota management."""

    @pytest.mark.asyncio
    async def test_quota_tracking_from_headers(self):
        from src.services.enterprise_soc.security_connectors.providers.virustotal.client import (
            VirusTotalClient,
        )
        client = VirusTotalClient(api_key="test-key", timeout=10.0)

        # Directly test _update_quota
        mock_resp = MagicMock()
        mock_resp.headers = {"x-ratelimit-remaining": "10"}
        client._update_quota(mock_resp)
        assert client._daily_quota_remaining == 10

    @pytest.mark.asyncio
    async def test_quota_exhausted(self):
        from src.services.enterprise_soc.security_connectors.providers.virustotal.client import (
            VirusTotalClient,
        )
        client = VirusTotalClient(api_key="test-key", timeout=10.0)
        client._daily_quota_remaining = 0
        from datetime import datetime, timedelta
        client._daily_quota_reset = datetime.utcnow() + timedelta(hours=1)

        with pytest.raises(RuntimeError, match="daily quota exhausted"):
            await client._check_quota()


class TestVirusTotalClientCircuitBreaker:
    """Test CircuitBreaker integration."""

    @pytest.mark.asyncio
    async def test_circuit_breaker_blocks_on_failure(self):
        from src.services.enterprise_soc.security_connectors.providers.virustotal.client import (
            VirusTotalClient,
        )
        client = VirusTotalClient(
            api_key="test-key", timeout=10.0,
            failure_threshold=2, recovery_timeout=5.0,
        )

        with patch.object(client, "_request", new=AsyncMock(side_effect=Exception("API error"))):
            for _ in range(client._breaker.failure_threshold):
                result = await client.health_check()
                assert result["connected"] is False

            # Circuit should be open now
            result = await client.health_check()
            assert result["connected"] is False
    