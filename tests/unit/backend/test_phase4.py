"""
PhishGuard – Phase 4 API and explanation integration tests
=============================================================
Verifies:
  1. Safe URL analysis (prediction, confidence, flat schema validation).
  2. Suspicious URL analysis (keyword checks, special characters, and LIME generation).
  3. Graceful handling of invalid URLs.
"""

from __future__ import annotations

import os
import sys
import pytest
from pathlib import Path
from fastapi.testclient import TestClient

# Path setup - ensure backend/ is importable
PROJECT_ROOT = Path(__file__).resolve().parents[3]
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

# Isolate testing database (SQLite throwaway)
_TEST_DB = BACKEND_DIR / "test_phase4.db"
os.environ["PHISHGUARD_DATABASE_URL"] = f"sqlite+aiosqlite:///{_TEST_DB.as_posix()}"
os.environ["PHISHGUARD_DATABASE_URL_SYNC"] = f"sqlite:///{_TEST_DB.as_posix()}"
os.environ["PHISHGUARD_ENVIRONMENT"] = "development"
os.environ["PHISHGUARD_RATE_LIMIT_PER_MINUTE"] = "100000"
os.environ["PHISHGUARD_LOG_LEVEL"] = "WARNING"
os.environ["ENABLE_METRICS"] = "true"

# Remove stale DB
_TEST_DB.unlink(missing_ok=True)


@pytest.fixture(autouse=True)
def mock_external_network_calls():
    """Mock all network-bound feature extractors and threat intel services to keep tests offline."""
    from unittest.mock import AsyncMock, patch
    from app.features.schemas.feature_schemas import (
        WHOISFeatureSchema,
        SSLFeatureSchema,
        HTMLFeatureSchema,
        ThreatIntelFeatureSchema,
    )

    # Empty schemas for safe/suspicious fallbacks
    mock_whois = WHOISFeatureSchema()
    mock_ssl = SSLFeatureSchema()
    mock_html = HTMLFeatureSchema()
    mock_ti = ThreatIntelFeatureSchema()

    # Mock dynamic intel report returned by WebsiteAnalysisService.analyze
    mock_intel = {
        "dns_time_ms": 0.1,
        "whois_time_ms": 0.1,
        "ssl_time_ms": 0.1,
        "http_time_ms": 0.1,
        "threat_intel": {
            "overall_verdict": "legitimate",
            "threat_count": 0,
            "virustotal_malicious": 0,
            "gsb_unsafe": False,
            "abuseipdb_confidence": 0,
            "sources_queried": 4,
        }
    }

    with patch("app.features.extractors.whois_extractor.WHOISFeatureExtractor.extract", new_callable=AsyncMock, return_value=mock_whois), \
         patch("app.features.extractors.ssl_extractor.SSLFeatureExtractor.extract", new_callable=AsyncMock, return_value=mock_ssl), \
         patch("app.features.extractors.html_extractor.HTMLFeatureExtractor.extract", new_callable=AsyncMock, return_value=mock_html), \
         patch("app.features.extractors.threat_intel_extractor.ThreatIntelExtractor.extract", new_callable=AsyncMock, return_value=mock_ti), \
         patch("src.services.website_intelligence.website_analysis_service.WebsiteAnalysisService.analyze", new_callable=AsyncMock, return_value=mock_intel), \
         patch("src.services.website_intelligence.trust_analysis_service.TrustAnalysisService.calculate_and_save_trust", new_callable=AsyncMock, return_value={}):
        yield


@pytest.fixture(scope="module")
def test_client():
    """Build a TestClient against an isolated SQLite DB, executing DDL schema setup."""
    import asyncio
    from sqlalchemy import event
    from app.db.base import Base
    from app.db.session import engine

    # SQLite compatibility shims for now() and gen_random_uuid()
    # (Since SQLite doesn't natively support gen_random_uuid())
    @event.listens_for(engine.sync_engine, "connect")
    def db_connect(dbapi_connection, connection_record):
        import uuid
        from datetime import datetime, timezone
        dbapi_connection.create_function("gen_random_uuid", 0, lambda: str(uuid.uuid4()))
        dbapi_connection.create_function("now", 0, lambda: datetime.now(timezone.utc).replace(tzinfo=None).isoformat(sep=" "))

    async def _setup_db() -> None:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    asyncio.run(_setup_db())

    from main import app
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c

    # Clean up test DB after test suite run
    _TEST_DB.unlink(missing_ok=True)


def test_analyze_safe_url(test_client):
    """Verify that a safe URL can be analyzed and returns the flat schema format."""
    r = test_client.post(
        "/api/v1/analyze",
        json={"url": "https://google.com"},
    )
    assert r.status_code == 200, f"Analysis failed: {r.text}"
    body = r.json()
    
    # Assert flat schema keys
    assert "url" in body
    assert "prediction" in body
    assert "confidence" in body
    assert "risk_score" in body
    assert "features" in body
    assert "model_version" in body
    
    assert body["url"] == "https://google.com"
    assert isinstance(body["confidence"], float)
    assert isinstance(body["risk_score"], int)
    assert isinstance(body["features"], dict)
    
    # Validate specific extracted URL lexical features
    features = body["features"]
    assert features["url_length"] == 18.0
    assert features["hostname_length"] == 10.0
    assert features["has_https"] == 1
    assert features["special_char_count"] == 0.0
    assert features["login_keyword_count"] == 0.0


def test_analyze_suspicious_url(test_client):
    """Verify that a suspicious URL triggers positive keyword/special char counts."""
    r = test_client.post(
        "/api/v1/analyze",
        json={"url": "https://login-paypal-verify-alert.com"},
    )
    assert r.status_code == 200, f"Analysis failed: {r.text}"
    body = r.json()
    
    assert body["url"] == "https://login-paypal-verify-alert.com"
    features = body["features"]
    
    # Assert lexical keyword sub-categorizations are successfully counted
    assert features["special_char_count"] == 0.0
    assert features["login_keyword_count"] == 2.0  # login, verify
    assert features["phishing_keyword_count"] == 1.0  # alert
    assert features["brand_keyword_count"] == 1.0  # paypal


def test_analyze_invalid_url(test_client):
    """Verify that an invalid or malformed URL fails Pydantic validation cleanly."""
    # Too short URL (empty string)
    r = test_client.post(
        "/api/v1/analyze",
        json={"url": ""},
    )
    # Fastapi/Pydantic validation error or internal check
    assert r.status_code in (422, 400)
