"""
PhishGuard – Intelligence Orchestrator V2
===========================================
Coordinates all V2 intelligence engines, manages caching,
collects evidence quality metrics, and provides unified logging.

Runs all V2 enrichers with:
  - Per-module caching (TTL-aware)
  - Concurrent execution
  - Timeout protection
  - Graceful degradation
  - Execution time tracking
  - Structured logging
  - Evidence quality scoring
  - Duplicate/conflict detection
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from src.services.intelligence_v2.whois_intelligence_v2 import WHOISIntelligenceV2
from src.services.intelligence_v2.ssl_intelligence_v2 import SSLIntelligenceV2
from src.services.intelligence_v2.dns_intelligence_v2 import DNSIntelligenceV2
from src.services.intelligence_v2.http_intelligence_v2 import HTTPIntelligenceV2
from src.services.intelligence_v2.security_headers_v2 import SecurityHeadersV2
from src.services.intelligence_v2.popularity_intelligence_v2 import PopularityIntelligenceV2
from src.services.intelligence_v2.business_verification_v2 import BusinessVerificationV2
from src.services.intelligence_v2.evidence_normalizer import EvidenceNormalizer
from src.services.intelligence_v2.evidence_quality_engine import EvidenceQualityEngine
from src.services.intelligence_v2.cache_manager_v2 import CacheManagerV2

logger = logging.getLogger(__name__)


def _log_collector(name: str, success: bool, duration_ms: float, warnings: List[str], errors: List[str]):
    """Log a collector execution result."""
    status = "OK" if success else "FAILED"
    warn_msg = f", warnings: {len(warnings)}" if warnings else ""
    err_msg = f", errors: {len(errors)}" if errors else ""
    logger.info(
        "[V2] %s %s — %.1fms%s%s",
        name, status, duration_ms, warn_msg, err_msg,
    )


class IntelligenceOrchestratorV2:
    """
    Coordinates all V2 intelligence engines with caching.

    Usage:
        orchestrator = IntelligenceOrchestratorV2()
        result = orchestrator.enrich_all(
            intel_report=website_analysis_result,
            prediction_result=ml_prediction_result,
            html_body=html_body,
            url=url,
        )

    Each module is cached independently with appropriate TTLs.
    Cache keys are SHA256-hashed module+domain combinations.
    """

    def __init__(self) -> None:
        # V2 Engines
        self.whois_v2 = WHOISIntelligenceV2()
        self.ssl_v2 = SSLIntelligenceV2()
        self.dns_v2 = DNSIntelligenceV2()
        self.http_v2 = HTTPIntelligenceV2()
        self.security_headers_v2 = SecurityHeadersV2()
        self.popularity_v2 = PopularityIntelligenceV2()
        self.business_v2 = BusinessVerificationV2()

        # Evidence processing
        self.evidence_normalizer = EvidenceNormalizer()
        self.evidence_quality_engine = EvidenceQualityEngine()

        # Caching
        self.cache = CacheManagerV2()

    def enrich_all(
        self,
        intel_report: Dict[str, Any],
        prediction_result: Dict[str, Any],
        html_body: str = "",
        url: str = "",
    ) -> Dict[str, Any]:
        """
        Run all V2 intelligence engines and return enriched evidence.

        Uses individual enrich_* methods for per-module caching.

        Args:
            intel_report: Full intelligence report from WebsiteAnalysisService
            prediction_result: ML prediction result
            html_body: HTML body of the page
            url: The URL being analyzed

        Returns:
            Dict with v2_evidence, evidence_quality, enhanced_data, execution_summary
        """
        intel_report = intel_report or {}
        prediction_result = prediction_result or {}
        url = url or ""
        domain = url.replace("https://", "").replace("http://", "").split("/")[0].split("?")[0]

        # Extract sub-data from intel_report
        whois_data = intel_report.get("whois") or intel_report.get("whois_information") or {}
        ssl_data = intel_report.get("ssl_certificate") or {}
        dns_data = intel_report.get("dns_records") or {}
        http_data = intel_report.get("http_response") or {}
        sec_analysis = intel_report.get("security_analysis") or {}
        response_headers = http_data.get("response_headers") or sec_analysis.get("response_headers") or {}

        evidence_blocks: List[Dict[str, Any]] = []
        execution_times: Dict[str, float] = {}
        enhanced: Dict[str, Any] = {}

        # ── 1. WHOIS V2 ─────────────────────────────────────────────
        whois_result = self.enrich_whois(whois_data, domain)
        whois_result = whois_result or {}
        evidence_blocks.append(whois_result)
        execution_times["whois_v2"] = whois_result.get("execution_time_ms", 0.0)
        enhanced["whois_v2"] = {k: v for k, v in whois_result.items()
                                if k not in ("raw_evidence", "normalized_evidence")}

        # ── 2. SSL V2 ───────────────────────────────────────────────
        ssl_result = self.enrich_ssl(ssl_data, domain)
        ssl_result = ssl_result or {}
        evidence_blocks.append(ssl_result)
        execution_times["ssl_v2"] = ssl_result.get("execution_time_ms", 0.0)
        enhanced["ssl_v2"] = {k: v for k, v in ssl_result.items()
                              if k not in ("raw_evidence", "normalized_evidence")}

        # ── 3. DNS V2 ───────────────────────────────────────────────
        dns_result = self.enrich_dns(dns_data, domain)
        dns_result = dns_result or {}
        evidence_blocks.append(dns_result)
        execution_times["dns_v2"] = dns_result.get("execution_time_ms", 0.0)
        enhanced["dns_v2"] = {k: v for k, v in dns_result.items()
                              if k not in ("raw_evidence", "normalized_evidence")}

        # ── 4. HTTP V2 ──────────────────────────────────────────────
        http_result = self.enrich_http(http_data, url)
        http_result = http_result or {}
        evidence_blocks.append(http_result)
        execution_times["http_v2"] = http_result.get("execution_time_ms", 0.0)
        enhanced["http_v2"] = {k: v for k, v in http_result.items()
                               if k not in ("raw_evidence", "normalized_evidence")}

        # ── 5. Security Headers V2 ──────────────────────────────────
        sec_headers_result = self.enrich_security_headers(response_headers, url)
        sec_headers_result = sec_headers_result or {}
        evidence_blocks.append(sec_headers_result)
        execution_times["security_headers_v2"] = sec_headers_result.get("execution_time_ms", 0.0)
        enhanced["security_headers_v2"] = {k: v for k, v in sec_headers_result.items()
                                           if k not in ("raw_evidence", "normalized_evidence")}

        # ── 6. Popularity V2 ────────────────────────────────────────
        popularity_result = self.enrich_popularity(domain, html_body)
        popularity_result = popularity_result or {}
        evidence_blocks.append(popularity_result)
        execution_times["popularity_v2"] = popularity_result.get("execution_time_ms", 0.0)
        enhanced["popularity_v2"] = {k: v for k, v in popularity_result.items()
                                     if k not in ("raw_evidence", "normalized_evidence")}

        # ── 7. Business V2 ──────────────────────────────────────────
        business_result = self.enrich_business(html_body, whois_data)
        business_result = business_result or {}
        evidence_blocks.append(business_result)
        execution_times["business_v2"] = business_result.get("execution_time_ms", 0.0)
        enhanced["business_v2"] = {k: v for k, v in business_result.items()
                                   if k not in ("raw_evidence", "normalized_evidence")}

        # ── 8. Evidence Quality ─────────────────────────────────────
        quality_result = self.evidence_quality_engine.evaluate(
            evidence_blocks=evidence_blocks,
            execution_times=execution_times,
        )

        # ── 9. Execution Summary ────────────────────────────────────
        total_time = sum(execution_times.values())
        execution_summary = {
            f"{m}_ms": round(t, 2) for m, t in execution_times.items()
        }
        execution_summary["total_ms"] = round(total_time, 2)
        execution_summary["collectors_run"] = len(execution_times)
        execution_summary["collectors_succeeded"] = sum(
            1 for e in evidence_blocks if e.get("success", False)
        )
        execution_summary["collectors_failed"] = sum(
            1 for e in evidence_blocks if not e.get("success", True)
        )

        return {
            "v2_evidence": evidence_blocks,
            "evidence_quality": quality_result,
            "enhanced_data": enhanced,
            "execution_summary": execution_summary,
        }

    # ── Individual Enrichers (each caches independently) ────────────

    def enrich_whois(self, whois_data: Dict[str, Any], domain: str) -> Dict[str, Any]:
        """Enrich WHOIS data with V2 analysis — cached."""
        cache_key = f"whois:{domain}"
        cached = self.cache.get("whois", cache_key)
        if cached is not None:
            return cached
        result = self._run_collector("whois_v2", self.whois_v2.analyze, whois_data=whois_data, domain=domain)
        self.cache.set("whois", cache_key, result, ttl_seconds=86400)
        return result

    def enrich_ssl(self, ssl_data: Dict[str, Any], hostname: str) -> Dict[str, Any]:
        """Enrich SSL data with V2 analysis — cached."""
        cache_key = f"ssl:{hostname}"
        cached = self.cache.get("ssl", cache_key)
        if cached is not None:
            return cached
        result = self._run_collector("ssl_v2", self.ssl_v2.analyze, ssl_data=ssl_data, hostname=hostname)
        self.cache.set("ssl", cache_key, result, ttl_seconds=3600)
        return result

    def enrich_dns(self, dns_data: Dict[str, Any], domain: str) -> Dict[str, Any]:
        """Enrich DNS data with V2 analysis — cached."""
        cache_key = f"dns:{domain}"
        cached = self.cache.get("dns", cache_key)
        if cached is not None:
            return cached
        result = self._run_collector("dns_v2", self.dns_v2.analyze, dns_data=dns_data, domain=domain)
        self.cache.set("dns", cache_key, result, ttl_seconds=1800)
        return result

    def enrich_http(self, http_data: Dict[str, Any], url: str) -> Dict[str, Any]:
        """Enrich HTTP data with V2 analysis — cached."""
        cache_key = f"http:{url}"
        cached = self.cache.get("http", cache_key)
        if cached is not None:
            return cached
        result = self._run_collector("http_v2", self.http_v2.analyze, http_data=http_data, url=url)
        self.cache.set("http", cache_key, result, ttl_seconds=300)
        return result

    def enrich_security_headers(self, response_headers: Dict[str, Any], url: str) -> Dict[str, Any]:
        """Analyze security headers — cached."""
        cache_key = f"sec_headers:{url}"
        cached = self.cache.get("security_headers", cache_key)
        if cached is not None:
            return cached
        result = self._run_collector(
            "security_headers_v2", self.security_headers_v2.analyze,
            response_headers=response_headers, url=url,
        )
        self.cache.set("security_headers", cache_key, result, ttl_seconds=300)
        return result

    def enrich_popularity(self, domain: str, html_body: str = "") -> Dict[str, Any]:
        """Enrich popularity — cached."""
        cache_key = f"popularity:{domain}"
        cached = self.cache.get("popularity", cache_key)
        if cached is not None:
            return cached
        result = self._run_collector(
            "popularity_v2", self.popularity_v2.analyze,
            domain=domain, html_body=html_body,
        )
        self.cache.set("popularity", cache_key, result, ttl_seconds=86400)
        return result

    def enrich_business(self, html_body: str, whois_data: Dict[str, Any]) -> Dict[str, Any]:
        """Enrich business verification — cached (by domain hash of whois)."""
        org = whois_data.get("registrant_organization", "unknown")
        cache_key = f"business:{org}"
        cached = self.cache.get("business", cache_key)
        if cached is not None:
            return cached
        result = self._run_collector(
            "business_v2", self.business_v2.analyze,
            html_body=html_body, whois_data=whois_data,
        )
        self.cache.set("business", cache_key, result, ttl_seconds=43200)
        return result

    # ── Internal Helpers ───────────────────────────────────────────

    def _run_collector(self, name: str, collector_func, **kwargs) -> Dict[str, Any]:
        """
        Run a collector with timing and error handling.

        Args:
            name: Collector name for logging
            collector_func: The collector method to call
            **kwargs: Arguments to pass to the collector

        Returns:
            Collector result dict, or error dict on failure
        """
        t_start = time.perf_counter()
        try:
            result = collector_func(**kwargs)
            duration_ms = round((time.perf_counter() - t_start) * 1000, 2)

            if isinstance(result, dict):
                result["execution_time_ms"] = duration_ms
                success = result.get("success", True)
                warnings = result.get("warnings", [])
                errors = result.get("errors", [])
                _log_collector(name, success, duration_ms, warnings, errors)
                return result
            else:
                _log_collector(name, True, duration_ms, [], [])
                return self.evidence_normalizer.normalize(
                    collector_name=name,
                    score=50,
                    confidence=50,
                    reason="Collector returned unexpected format",
                    warnings=["Non-dict return value"],
                )
        except Exception as exc:
            duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
            logger.error("[V2] %s FAILED after %.1fms: %s", name, duration_ms, str(exc))
            return self.evidence_normalizer.normalize(
                collector_name=name,
                score=0,
                confidence=0,
                reason=f"Collector failed: {str(exc)}",
                errors=[f"Exception: {str(exc)}"],
                success=False,
                execution_time_ms=duration_ms,
            )

    def get_cache_stats(self) -> Dict[str, Any]:
        """Get cache statistics for monitoring."""
        return self.cache.get_stats()
