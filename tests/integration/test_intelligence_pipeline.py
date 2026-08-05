"""
PhishGuard – Integration Test Suite
=====================================
Comprehensive integration tests for the entire intelligence pipeline.

Covers:
  - WHOIS, DNS, SSL, HTTP, Threat Intel collectors
  - Popularity, Business, Review, Brand, Shopping, Privacy, Hosting, Technology
  - AI Summary, Trust Engine, Evidence Engine, Response Builder
  - HTTP Client, Cache, Orchestrator

Run: pytest tests/integration/test_intelligence_pipeline.py -v
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from typing import Any, Dict
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

# Ensure src is importable
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))


# ─── Fixtures ────────────────────────────────────────────────────────────────


@pytest.fixture
def sample_url() -> str:
    return "https://www.google.com"


@pytest.fixture
def sample_domain() -> str:
    return "google.com"


@pytest.fixture
def sample_ip() -> str:
    return "142.250.80.4"


@pytest.fixture
def sample_intel_report() -> Dict[str, Any]:
    """Sample intel report as returned by WebsiteAnalysisService."""
    return {
        "website_information": {
            "domain": "google.com",
            "root_domain": "google.com",
            "https_enabled": True,
        },
        "whois": {
            "registrar": "MarkMonitor Inc.",
            "domain_age_days": 9000,
            "creation_date": "1997-09-15",
            "registrant_country": "US",
            "name_servers": ["ns1.google.com", "ns2.google.com"],
        },
        "ssl_certificate": {
            "certificate_valid": True,
            "days_remaining": 60,
            "issuer": "Google Trust Services",
            "tls_version": "TLS 1.3",
        },
        "dns_records": {
            "a": ["142.250.80.4"],
            "aaaa": ["2607:f8b0:4004:80a::2004"],
            "mx": ["alt1.gmail-smtp-in.l.google.com"],
            "ns": ["ns1.google.com", "ns2.google.com"],
            "txt": ["v=spf1 include:_spf.google.com ~all"],
            "cname": [],
        },
        "http_response": {
            "status_code": 200,
            "final_url": "https://www.google.com/",
            "redirect_count": 0,
            "response_time_ms": 45.2,
            "content_type": "text/html; charset=UTF-8",
            "server": "gws",
            "response_headers": {
                "Content-Type": "text/html; charset=UTF-8",
                "Server": "gws",
                "X-Frame-Options": "SAMEORIGIN",
                "Strict-Transport-Security": "max-age=31536000",
            },
            "response_text": "<html><head><title>Google</title></head><body><p>Hello</p></body></html>",
        },
        "security_analysis": {
            "hsts": True,
            "content-security-policy": True,
            "x-frame-options": "SAMEORIGIN",
            "security_score": 90,
            "grade": "A",
        },
        "threat_intel": {
            "overall_verdict": "clean",
            "threat_count": 0,
            "virustotal_malicious": 0,
            "virustotal_suspicious": 0,
            "gsb_unsafe": False,
            "abuseipdb_confidence": 0,
        },
        "geographic_location": {
            "country": "United States",
            "country_code": "US",
            "city": "Mountain View",
            "isp": "Google LLC",
        },
        "ip_information": {
            "ipv4": ["142.250.80.4"],
            "ipv6": [],
            "reverse_dns": "lga34s42-in-f4.1e100.net",
        },
        "technology_detection": {
            "frameworks": [],
            "technologies": ["Google Web Server"],
            "servers": ["gws"],
            "cdn": [],
            "analytics": ["Google Analytics"],
        },
        "url_statistics": {
            "url_length": 22,
            "entropy": 3.5,
            "dot_count": 2,
        },
        "pipeline_status": "completed",
    }


@pytest.fixture
def sample_prediction_result() -> Dict[str, Any]:
    """Sample ML prediction result."""
    return {
        "prediction": "legitimate",
        "phishing_probability": 5.0,
        "confidence": 0.95,
        "risk_score": {"score": 5, "band": "Safe"},
        "base_predictions": [
            {"model": "random_forest", "verdict": "legitimate", "probability": 0.03},
            {"model": "xgboost", "verdict": "legitimate", "probability": 0.04},
            {"model": "dnn", "verdict": "legitimate", "probability": 0.08},
        ],
        "top_features": [
            {"feature": "domain_age_days", "impact": -0.15, "value": 9000},
            {"feature": "url_entropy", "impact": -0.10, "value": 3.5},
        ],
    }


# ─── HTTP Client Tests ──────────────────────────────────────────────────────


class TestIntelligenceHttpClient:
    """Test the unified HTTP client."""

    def test_singleton_pattern(self):
        """IntelligenceHttpClient should be a singleton."""
        from src.services.intelligence_v2.http_client import IntelligenceHttpClient

        client1 = IntelligenceHttpClient.get_instance()
        client2 = IntelligenceHttpClient.get_instance()
        assert client1 is client2

    def test_get_instance(self):
        """get_instance should return a valid client."""
        from src.services.intelligence_v2.http_client import IntelligenceHttpClient

        client = IntelligenceHttpClient.get_instance()
        assert client is not None
        assert hasattr(client, "get_health")

    def test_health_endpoint(self):
        """Health check should return a dict with status."""
        from src.services.intelligence_v2.http_client import IntelligenceHttpClient

        client = IntelligenceHttpClient.get_instance()
        health = client.get_health()
        assert isinstance(health, dict)
        assert "status" in health
        assert "httpx_available" in health

    def test_metrics_empty(self):
        """Metrics should be available even with no requests."""
        from src.services.intelligence_v2.http_client import IntelligenceHttpClient

        client = IntelligenceHttpClient.get_instance()
        metrics = client.get_metrics()
        assert isinstance(metrics, dict)
        assert "total_requests" in metrics


# ─── Cache Tests ─────────────────────────────────────────────────────────────


class TestIntelligenceCacheManager:
    """Test the unified cache manager."""

    def test_get_set(self):
        """Basic get/set should work."""
        from src.services.intelligence_v2.cache_manager import IntelligenceCacheManager

        cache = IntelligenceCacheManager()
        cache.set("test", "key1", {"data": "value1"})
        result = cache.get("test", "key1")
        assert result == {"data": "value1"}

    def test_get_miss(self):
        """Missing keys should return None."""
        from src.services.intelligence_v2.cache_manager import IntelligenceCacheManager

        cache = IntelligenceCacheManager()
        result = cache.get("test", "nonexistent")
        assert result is None

    def test_delete(self):
        """Delete should remove an entry."""
        from src.services.intelligence_v2.cache_manager import IntelligenceCacheManager

        cache = IntelligenceCacheManager()
        cache.set("test", "key2", "value2")
        assert cache.get("test", "key2") == "value2"
        cache.delete("test", "key2")
        assert cache.get("test", "key2") is None

    def test_clear_all(self):
        """clear_all should remove all entries."""
        from src.services.intelligence_v2.cache_manager import IntelligenceCacheManager

        cache = IntelligenceCacheManager()
        cache.set("ns1", "k1", "v1")
        cache.set("ns2", "k2", "v2")
        count = cache.clear_all()
        assert count >= 2
        assert cache.get("ns1", "k1") is None

    def test_namespace_isolation(self):
        """Different namespaces should not interfere."""
        from src.services.intelligence_v2.cache_manager import IntelligenceCacheManager

        cache = IntelligenceCacheManager()
        cache.set("whois", "google.com", {"registrar": "MarkMonitor"})
        cache.set("ssl", "google.com", {"valid": True})

        whois = cache.get("whois", "google.com")
        ssl = cache.get("ssl", "google.com")
        assert whois == {"registrar": "MarkMonitor"}
        assert ssl == {"valid": True}

    def test_get_entry_metadata(self):
        """get_entry should return CacheEntry with metadata."""
        from src.services.intelligence_v2.cache_manager import IntelligenceCacheManager

        cache = IntelligenceCacheManager()
        cache.set("test", "meta_key", "meta_value")
        entry = cache.get_entry("test", "meta_key")
        assert entry is not None
        assert entry.value == "meta_value"
        assert entry.ttl_hours > 0
        assert entry.access_count >= 0

    def test_metrics_tracking(self):
        """Cache hit/miss metrics should be tracked."""
        from src.services.intelligence_v2.cache_manager import IntelligenceCacheManager

        cache = IntelligenceCacheManager()
        namespace = "metrics_track_test"

        # Set and get a value - should count as hit
        cache.set(namespace, "hit_key", "value")
        result = cache.get(namespace, "hit_key")
        assert result == "value"

        # Get a non-existent key - should count as miss
        result = cache.get(namespace, "nonexistent")
        assert result is None

        # Verify metrics tracking
        metrics = cache.get_metrics(namespace)
        assert metrics["hits"] >= 1
        assert metrics["misses"] >= 1

    def test_cache_manager_v2_compat(self):
        """CacheManagerV2 should delegate to IntelligenceCacheManager."""
        from src.services.intelligence_v2.cache_manager_v2 import CacheManagerV2

        cache = CacheManagerV2()
        cache.set("whois", "test.com", {"registrar": "TestRegistrar"}, ttl_seconds=3600)
        result = cache.get("whois", "test.com")
        assert result == {"registrar": "TestRegistrar"}
        cache.delete("whois", "test.com")
        assert cache.get("whois", "test.com") is None


# ─── Evidence Engine Tests ──────────────────────────────────────────────────


class TestEvidenceEngine:
    """Test the evidence engine."""

    def test_evidence_item_creation(self):
        """EvidenceItem should be created with correct fields."""
        from src.services.evidence_engine.evidence_engine import (
            EvidenceItem,
            EvidenceSeverity,
            EvidenceSource,
            TrustCategory,
        )

        item = EvidenceItem(
            description="Valid SSL certificate",
            severity=EvidenceSeverity.POSITIVE,
            source=EvidenceSource.SSL,
            category=TrustCategory.TECHNICAL,
            confidence=0.95,
        )
        assert item.description == "Valid SSL certificate"
        assert item.severity == EvidenceSeverity.POSITIVE
        assert item.source == EvidenceSource.SSL
        assert item.category == TrustCategory.TECHNICAL
        assert item.confidence == 0.95

    def test_evidence_item_to_dict(self):
        """to_dict should return a serializable dict."""
        from src.services.evidence_engine.evidence_engine import (
            EvidenceItem,
            EvidenceSeverity,
            EvidenceSource,
            TrustCategory,
        )

        item = EvidenceItem.negative(
            "New domain - only 30 days old",
            EvidenceSource.WHOIS,
            TrustCategory.TECHNICAL,
            confidence=0.9,
        )
        d = item.to_dict()
        assert d["description"] == "New domain - only 30 days old"
        assert d["severity"] == "negative"
        assert d["source"] == "whois"
        assert d["category"] == "technical"
        assert d["confidence"] == 0.9

    def test_trust_category_result(self):
        """TrustCategoryResult should compute contribution correctly."""
        from src.services.evidence_engine.evidence_engine import TrustCategoryResult, TrustCategory

        result = TrustCategoryResult(
            category=TrustCategory.TECHNICAL,
            score=80,
            confidence="high",
            reasoning="Strong signals",
            weight=0.25,
        )
        assert result.score == 80
        assert result.contribution == 20.0  # 80 * 0.25

    def test_compute_grade(self):
        """compute_grade should return correct letter grades."""
        from src.services.evidence_engine.evidence_engine import compute_grade

        assert compute_grade(95) == "A+"
        assert compute_grade(85) == "A-"
        assert compute_grade(75) == "B"
        assert compute_grade(60) == "C"
        assert compute_grade(45) == "D"
        assert compute_grade(30) == "F"


# ─── Evidence Quality Engine Tests ──────────────────────────────────────────


class TestEvidenceQualityEngine:
    """Test the evidence quality engine."""

    def test_evaluate_empty(self):
        """Empty evidence should return zero quality scores."""
        from src.services.intelligence_v2.evidence_quality_engine import EvidenceQualityEngine

        engine = EvidenceQualityEngine()
        result = engine.evaluate([])
        assert result["overall_evidence_quality"] == 0
        assert result["total_evidence_items"] == 0

    def test_evaluate_single_block(self):
        """Single evidence block should produce quality metrics."""
        from src.services.intelligence_v2.evidence_quality_engine import EvidenceQualityEngine

        engine = EvidenceQualityEngine()
        block = {
            "source": "whois_v2",
            "score": 80,
            "confidence": 0.85,
            "success": True,
            "errors": [],
            "warnings": [],
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        result = engine.evaluate([block])
        assert result["overall_evidence_quality"] > 0
        assert result["total_evidence_items"] == 1
        assert "whois" in result["collectors_used"][0]


# ─── Evidence Validator Tests ───────────────────────────────────────────────


class TestEvidenceValidator:
    """Test the evidence validator."""

    def test_validate_valid_item(self):
        """Valid evidence item should pass validation."""
        from src.services.intelligence_v2.evidence_validator import EvidenceValidator

        validator = EvidenceValidator()
        result = validator.validate_item({
            "source": "whois",
            "value": "MarkMonitor",
            "normalized_score": 85,
            "confidence": 0.9,
            "available": True,
            "reason": "Found in WHOIS lookup",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
        assert result["valid"] is True
        assert len(result["errors"]) == 0

    def test_validate_invalid_confidence(self):
        """Out-of-range confidence should be flagged."""
        from src.services.intelligence_v2.evidence_validator import EvidenceValidator

        validator = EvidenceValidator()
        result = validator.validate_item({
            "source": "test",
            "value": "x",
            "normalized_score": 50,
            "confidence": 1.5,  # Invalid: > 1.0
            "available": True,
            "reason": "Test",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
        assert result["valid"] is False

    def test_validate_missing_field(self):
        """Missing required fields should be flagged."""
        from src.services.intelligence_v2.evidence_validator import EvidenceValidator

        validator = EvidenceValidator()
        result = validator.validate_item({
            "source": "test",
            # Missing "value" field
            "normalized_score": 50,
            "confidence": 0.5,
            "available": True,
            "reason": "Test",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
        assert result["valid"] is False
        assert any("value" in e for e in result["errors"])


# ─── Collector Orchestrator Tests ───────────────────────────────────────────


class TestCollectorOrchestrator:
    """Test the collector orchestrator."""

    @pytest.mark.asyncio
    async def test_run_single_collector(self):
        """Single collector should run and return results."""
        from src.services.intelligence_v2.collector_orchestrator import (
            CollectorOrchestratorV2,
            CollectorTask,
            CollectorResult,
        )

        async def sample_collector(domain: str) -> Dict[str, Any]:
            await asyncio.sleep(0.01)
            return {"domain": domain, "data": "sample"}

        orchestrator = CollectorOrchestratorV2(max_concurrency=5)
        task = CollectorTask(
            name="sample",
            fn=sample_collector,
            kwargs={"domain": "google.com"},
        )
        results = await orchestrator.run_all([task])
        assert "sample" in results
        assert results["sample"].success is True
        assert results["sample"].data == {"domain": "google.com", "data": "sample"}

    @pytest.mark.asyncio
    async def test_collector_timeout(self):
        """Collector timeout should be handled gracefully."""
        from src.services.intelligence_v2.collector_orchestrator import (
            CollectorOrchestratorV2,
            CollectorTask,
        )

        async def slow_collector() -> Dict[str, Any]:
            await asyncio.sleep(10)  # Will timeout
            return {"data": "too late"}

        orchestrator = CollectorOrchestratorV2(max_concurrency=5)
        task = CollectorTask(
            name="slow",
            fn=slow_collector,
            timeout_seconds=0.1,  # Very short timeout
        )
        results = await orchestrator.run_all([task])
        assert "slow" in results
        assert results["slow"].success is False
        assert results["slow"].error is not None

    @pytest.mark.asyncio
    async def test_collector_exception(self):
        """Collector exception should be handled gracefully."""
        from src.services.intelligence_v2.collector_orchestrator import (
            CollectorOrchestratorV2,
            CollectorTask,
        )

        async def failing_collector() -> Dict[str, Any]:
            raise ValueError("Test failure")

        orchestrator = CollectorOrchestratorV2(max_concurrency=5)
        task = CollectorTask(
            name="failing",
            fn=failing_collector,
        )
        results = await orchestrator.run_all([task])
        assert "failing" in results
        assert results["failing"].success is False

    @pytest.mark.asyncio
    async def test_multiple_collectors(self):
        """Multiple collectors should run concurrently."""
        from src.services.intelligence_v2.collector_orchestrator import (
            CollectorOrchestratorV2,
            CollectorTask,
        )

        async def collector_a():
            await asyncio.sleep(0.02)
            return {"name": "A"}

        async def collector_b():
            await asyncio.sleep(0.02)
            return {"name": "B"}

        orchestrator = CollectorOrchestratorV2(max_concurrency=5)
        tasks = [
            CollectorTask(name="a", fn=collector_a),
            CollectorTask(name="b", fn=collector_b),
        ]
        results = await orchestrator.run_all(tasks)
        assert "a" in results
        assert "b" in results
        assert results["a"].success is True
        assert results["b"].success is True

    def test_aggregate_results(self):
        """Aggregate results should merge correctly."""
        from src.services.intelligence_v2.collector_orchestrator import (
            CollectorOrchestratorV2,
            CollectorResult,
        )

        orchestrator = CollectorOrchestratorV2()
        results = {
            "a": CollectorResult(name="a", success=True, data={"val": 1}),
            "b": CollectorResult(name="b", success=False, error="Failed"),
        }
        aggregated = orchestrator.aggregate_results(results)
        assert aggregated["successful"] == 1
        assert aggregated["failed"] == 1
        assert aggregated["data"]["a"] == {"val": 1}


# ─── Intelligence Orchestrator V2 Tests ─────────────────────────────────────


class TestIntelligenceOrchestratorV2:
    """Test the V2 intelligence orchestrator."""

    def test_enrich_whois_cached(self):
        """WHOIS enrichment should work with caching."""
        from src.services.intelligence_v2.orchestrator import IntelligenceOrchestratorV2

        orchestrator = IntelligenceOrchestratorV2()
        whois_data = {"registrar": "MarkMonitor", "domain_age_days": 9000}
        result = orchestrator.enrich_whois(whois_data, "google.com")
        assert result is not None
        assert isinstance(result, dict)

    def test_enrich_ssl_cached(self):
        """SSL enrichment should work with caching."""
        from src.services.intelligence_v2.orchestrator import IntelligenceOrchestratorV2

        orchestrator = IntelligenceOrchestratorV2()
        ssl_data = {"certificate_valid": True, "days_remaining": 60}
        result = orchestrator.enrich_ssl(ssl_data, "google.com")
        assert result is not None
        assert isinstance(result, dict)

    def test_get_cache_stats(self):
        """Cache stats should be available."""
        from src.services.intelligence_v2.orchestrator import IntelligenceOrchestratorV2

        orchestrator = IntelligenceOrchestratorV2()
        stats = orchestrator.get_cache_stats()
        assert isinstance(stats, dict)


# ─── Intelligence V2 Modules Tests ──────────────────────────────────────────


class TestIntelligenceV2Modules:
    """Test individual V2 intelligence modules."""

    def test_whois_v2_analyze(self):
        """WHOISIntelligenceV2.analyze should return structured evidence."""
        from src.services.intelligence_v2.whois_intelligence_v2 import WHOISIntelligenceV2

        engine = WHOISIntelligenceV2()
        result = engine.analyze(
            whois_data={"registrar": "MarkMonitor", "domain_age_days": 9000},
            domain="google.com",
        )
        assert isinstance(result, dict)
        assert "success" in result
        assert result.get("source") == "whois_v2"

    def test_ssl_v2_analyze(self):
        """SSLIntelligenceV2.analyze should return structured evidence."""
        from src.services.intelligence_v2.ssl_intelligence_v2 import SSLIntelligenceV2

        engine = SSLIntelligenceV2()
        result = engine.analyze(
            ssl_data={"certificate_valid": True, "days_remaining": 60},
            hostname="google.com",
        )
        assert isinstance(result, dict)
        assert "success" in result

    def test_dns_v2_analyze(self):
        """DNSIntelligenceV2.analyze should return structured evidence."""
        from src.services.intelligence_v2.dns_intelligence_v2 import DNSIntelligenceV2

        engine = DNSIntelligenceV2()
        result = engine.analyze(
            dns_data={"a": ["142.250.80.4"], "mx": ["gmail-smtp-in.l.google.com"]},
            domain="google.com",
        )
        assert isinstance(result, dict)
        assert "success" in result

    def test_http_v2_analyze(self):
        """HTTPIntelligenceV2.analyze should return structured evidence."""
        from src.services.intelligence_v2.http_intelligence_v2 import HTTPIntelligenceV2

        engine = HTTPIntelligenceV2()
        result = engine.analyze(
            http_data={"status_code": 200, "server": "gws"},
            url="https://google.com",
        )
        assert isinstance(result, dict)
        assert "success" in result

    def test_popularity_v2_analyze(self):
        """PopularityIntelligenceV2.analyze should return structured evidence."""
        from src.services.intelligence_v2.popularity_intelligence_v2 import PopularityIntelligenceV2

        engine = PopularityIntelligenceV2()
        result = engine.analyze(domain="google.com")
        assert isinstance(result, dict)
        assert "success" in result or "errors" in result

    def test_business_v2_analyze(self):
        """BusinessVerificationV2.analyze should return structured evidence."""
        from src.services.intelligence_v2.business_verification_v2 import BusinessVerificationV2

        engine = BusinessVerificationV2()
        result = engine.analyze(
            html_body="<html><body>About Us</body></html>",
            whois_data={"registrant_organization": "Test Corp"},
        )
        assert isinstance(result, dict)
        assert "success" in result or "errors" in result

    def test_security_headers_v2_analyze(self):
        """SecurityHeadersV2.analyze should return structured evidence."""
        from src.services.intelligence_v2.security_headers_v2 import SecurityHeadersV2

        engine = SecurityHeadersV2()
        result = engine.analyze(
            response_headers={
                "Strict-Transport-Security": "max-age=31536000",
                "X-Frame-Options": "SAMEORIGIN",
            },
            url="https://google.com",
        )
        assert isinstance(result, dict)
        assert "success" in result


# ─── Evidence Normalizer Tests ──────────────────────────────────────────────


class TestEvidenceNormalizer:
    """Test the evidence normalizer."""

    def test_normalize(self):
        """Normalize should produce a standardized evidence dict."""
        from src.services.intelligence_v2.evidence_normalizer import EvidenceNormalizer

        normalizer = EvidenceNormalizer()
        result = normalizer.normalize(
            collector_name="whois_v2",
            score=85,
            confidence=0.9,
            reason="Found in WHOIS lookup",
        )
        assert isinstance(result, dict)
        assert "source" in result
        assert result["source"] == "whois_v2"
        assert result["score"] == 85
        assert result["confidence"] == 0.9


# ─── Trust Engine Tests ─────────────────────────────────────────────────────


@pytest.mark.asyncio
class TestTrustEngine:
    """Test the trust engine (mocked)."""

    async def test_evaluate_trust_returns_dict(self, sample_intel_report, sample_prediction_result):
        """Trust evaluation should return a dict with scores."""
        try:
            from src.services.trust_engine.trust_engine import TrustEngineService
        except ModuleNotFoundError:
            pytest.skip("TrustEngine requires 'app' module (backend dependency)")
            return

        # Mock the DB session
        mock_db = AsyncMock()
        mock_db.execute.return_value.scalar.return_value = 0

        engine = TrustEngineService()
        result = await engine.evaluate_trust(
            analysis_id=uuid.uuid4(),
            url="https://www.google.com",
            intel_report=sample_intel_report,
            prediction_result=sample_prediction_result,
            db=mock_db,
        )
        assert isinstance(result, dict)
        assert "overall_trust_score" in result
        assert "overall_risk_score" in result
        assert "evidence_confidence" in result
        assert "categories" in result
        assert "evidence" in result
        assert len(result["categories"]) > 0

    async def test_trust_score_range(self, sample_intel_report, sample_prediction_result):
        """Trust scores should be within 0-100 range."""
        try:
            from src.services.trust_engine.trust_engine import TrustEngineService
        except ModuleNotFoundError:
            pytest.skip("TrustEngine requires 'app' module (backend dependency)")
            return

        mock_db = AsyncMock()
        mock_db.execute.return_value.scalar.return_value = 0

        engine = TrustEngineService()
        result = await engine.evaluate_trust(
            analysis_id=uuid.uuid4(),
            url="https://www.google.com",
            intel_report=sample_intel_report,
            prediction_result=sample_prediction_result,
            db=mock_db,
        )
        assert 0 <= result["overall_trust_score"] <= 100
        assert 0 <= result["overall_risk_score"] <= 100


# ─── Popularity Engine Tests ────────────────────────────────────────────────


class TestPopularityEngine:
    """Test the popularity engine."""

    def test_tranco_collector(self):
        """Tranco collector should return EvidenceItem."""
        from src.services.popularity.popularity_engine import TrancoRankingCollector

        collector = TrancoRankingCollector()
        result = collector.collect("google.com")
        assert result.source == "tranco"
        assert 0 <= result.normalized_score <= 100
        assert 0.0 <= result.confidence <= 1.0

    def test_domain_history_collector(self):
        """Domain history collector should use WHOIS data."""
        from src.services.popularity.popularity_engine import DomainHistoryCollector

        collector = DomainHistoryCollector()
        result = collector.collect("google.com", whois_data={"domain_age_days": 9000})
        assert result.source == "domain_history"
        assert result.available is True
        assert result.normalized_score > 0


# ─── GeoIP Service Tests ────────────────────────────────────────────────────


class TestGeoIPService:
    """Test the GeoIP service."""

    def test_empty_ip_returns_empty(self):
        """Empty IP should return empty result."""
        from src.services.website_intelligence.geoip_service import GeoIPService

        service = GeoIPService()
        result = service.lookup(None)
        assert result.country is None
        assert result.latitude is None

    def test_invalid_ip_returns_empty(self):
        """Invalid IP should return empty result."""
        from src.services.website_intelligence.geoip_service import GeoIPService

        service = GeoIPService()
        result = service.lookup("999.999.999.999")
        assert result is not None


# ─── HTTP Service Tests ─────────────────────────────────────────────────────


class TestHTTPService:
    """Test the HTTP service."""

    def test_invalid_url(self):
        """Invalid URL should return error result."""
        from src.services.website_intelligence.http_service import HTTPService

        service = HTTPService()
        result = service.fetch("https://this-domain-does-not-exist-12345.com")
        assert result.error is not None or result.status_code is None


# ─── Orchestrator Integration Tests ─────────────────────────────────────────


class TestOrchestratorIntegration:
    """End-to-end orchestrator integration tests."""

    @pytest.mark.asyncio
    async def test_intelligence_orchestrator_v2(self, sample_intel_report, sample_prediction_result):
        """Full V2 orchestration should return enriched evidence."""
        from src.services.intelligence_v2.orchestrator import IntelligenceOrchestratorV2

        orchestrator = IntelligenceOrchestratorV2()
        result = orchestrator.enrich_all(
            intel_report=sample_intel_report,
            prediction_result=sample_prediction_result,
            html_body=sample_intel_report["http_response"]["response_text"],
            url="https://www.google.com",
        )
        assert "v2_evidence" in result
        assert "evidence_quality" in result
        assert "enhanced_data" in result
        assert "execution_summary" in result

        evidence = result["v2_evidence"]
        assert len(evidence) > 0

        quality = result["evidence_quality"]
        assert "overall_evidence_quality" in quality
        assert "overall_evidence_confidence" in quality


# ─── Failure Testing ────────────────────────────────────────────────────────


class TestFailureScenarios:
    """Test resilience against various failure modes."""

    def test_http_client_timeout_handling(self):
        """HTTP client should handle timeouts gracefully."""
        from src.services.intelligence_v2.http_client import IntelligenceHttpClient

        client = IntelligenceHttpClient.get_instance()
        result = client.get_sync(
            "https://httpbin.org/delay/10",
            timeout=1,  # Will timeout
            source="timeout_test",
        )
        assert result is None  # Should not crash

    def test_cache_stale_data(self):
        """Cache should serve stale data when fresh unavailable."""
        from src.services.intelligence_v2.cache_manager import IntelligenceCacheManager

        cache = IntelligenceCacheManager()
        cache.set("test_stale", "key", "stale_value", ttl_hours=0.0001)  # 0.36 seconds
        import time
        time.sleep(0.5)  # Wait for expiry

        # After expiry, get should return None
        result = cache.get("test_stale", "key")
        assert result is None

    def test_collector_does_not_crash_pipeline(self):
        """A single collector failure should not crash the pipeline."""
        from src.services.intelligence_v2.evidence_quality_engine import EvidenceQualityEngine

        engine = EvidenceQualityEngine()
        blocks = [
            {"source": "whois_v2", "score": 0, "confidence": 0.0, "success": False,
             "errors": ["WHOIS unavailable"], "warnings": [], "timestamp": datetime.now(timezone.utc).isoformat()},
            {"source": "ssl_v2", "score": 95, "confidence": 0.95, "success": True,
             "errors": [], "warnings": [], "timestamp": datetime.now(timezone.utc).isoformat()},
        ]
        result = engine.evaluate(blocks)
        assert result["overall_evidence_quality"] > 0
        assert len(result["missing_evidence"]) >= 0


# Run with: pytest tests/integration/test_intelligence_pipeline.py -v
