"""
PhishGuard – Intelligence V2 Package
======================================
Enhanced evidence collection engines for Production.

Each engine wraps existing V1 services and enriches their output
with additional fields, quality scoring, and structured evidence.

All engines preserve backward compatibility with V1 outputs.

Includes:
  - IntelligenceCacheManager: Unified cache (LRU, TTL, stale-while-revalidate)
  - IntelligenceHttpClient: Unified HTTP client (connection pool, retry, rate limiting)
  - CacheManagerV2: Per-module caching wrapper (uses IntelligenceCacheManager internally)
  - IntelligenceOrchestratorV2: Coordinates all V2 engines
"""

from src.services.intelligence_v2.cache_manager import IntelligenceCacheManager, CacheMetrics, CacheEntry, DEFAULT_COLLECTOR_TTLS
from src.services.intelligence_v2.cache_manager_v2 import CacheManagerV2
from src.services.intelligence_v2.http_client import IntelligenceHttpClient
from src.services.intelligence_v2.whois_intelligence_v2 import WHOISIntelligenceV2
from src.services.intelligence_v2.ssl_intelligence_v2 import SSLIntelligenceV2
from src.services.intelligence_v2.dns_intelligence_v2 import DNSIntelligenceV2
from src.services.intelligence_v2.http_intelligence_v2 import HTTPIntelligenceV2
from src.services.intelligence_v2.security_headers_v2 import SecurityHeadersV2
from src.services.intelligence_v2.popularity_intelligence_v2 import PopularityIntelligenceV2
from src.services.intelligence_v2.business_verification_v2 import BusinessVerificationV2
from src.services.intelligence_v2.evidence_normalizer import EvidenceNormalizer
from src.services.intelligence_v2.evidence_quality_engine import EvidenceQualityEngine
from src.services.intelligence_v2.orchestrator import IntelligenceOrchestratorV2

__all__ = [
    "IntelligenceCacheManager",
    "CacheMetrics",
    "CacheEntry",
    "DEFAULT_COLLECTOR_TTLS",
    "CacheManagerV2",
    "IntelligenceHttpClient",
    "WHOISIntelligenceV2",
    "SSLIntelligenceV2",
    "DNSIntelligenceV2",
    "HTTPIntelligenceV2",
    "SecurityHeadersV2",
    "PopularityIntelligenceV2",
    "BusinessVerificationV2",
    "EvidenceNormalizer",
    "EvidenceQualityEngine",
    "IntelligenceOrchestratorV2",
]
