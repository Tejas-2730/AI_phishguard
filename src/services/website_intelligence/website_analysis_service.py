from __future__ import annotations

import logging
import math
import asyncio
import time
import datetime
from dataclasses import dataclass
from typing import Any, Optional
from urllib.parse import urlparse

from src.services.website_intelligence.dns_service import DNSService, DNSResult
from src.services.website_intelligence.domain_service import DomainResult, DomainService
from src.services.website_intelligence.geoip_service import GeoIPService, GeoLocationResult
from src.services.website_intelligence.http_service import HTTPService, HTTPResult
from src.services.website_intelligence.ip_service import IPService, IPResult
from src.services.website_intelligence.report_data_service import ReportDataService
from src.services.website_intelligence.security_service import SecurityService, SecurityResult
from src.services.website_intelligence.ssl_service import SSLService, SSLResult
from src.services.website_intelligence.threat_intel_service import ThreatIntelService, ThreatIntelResult
from src.services.website_intelligence.whois_service import WhoisService, WhoisResult
from src.services.website_intelligence.technology_service import TechnologyService, TechnologyResult

logger = logging.getLogger(__name__)

@dataclass(slots=True)
class ParsedWebsite:
    url: str
    scheme: str
    hostname: str | None
    display_hostname: str | None
    root_domain: str | None
    subdomain: str | None
    tld: str | None
    port: int | None
    https_enabled: bool

class WebsiteAnalysisService:
    def __init__(
        self,
        domain_service: DomainService | None = None,
        ip_service: IPService | None = None,
        geoip_service: GeoIPService | None = None,
        dns_service: DNSService | None = None,
        ssl_service: SSLService | None = None,
        whois_service: WhoisService | None = None,
        http_service: HTTPService | None = None,
        security_service: SecurityService | None = None,
        threat_intel_service: ThreatIntelService | None = None,
        report_data_service: ReportDataService | None = None,
    ) -> None:
        self.domain_service = domain_service or DomainService()
        self.ip_service = ip_service or IPService()
        self.geoip_service = geoip_service or GeoIPService()
        self.dns_service = dns_service or DNSService()
        self.ssl_service = ssl_service or SSLService()
        self.whois_service = whois_service or WhoisService()
        self.http_service = http_service or HTTPService()
        self.security_service = security_service or SecurityService()
        self.threat_intel_service = threat_intel_service or ThreatIntelService()
        self.report_data_service = report_data_service or ReportDataService()
        self.technology_service = TechnologyService()

    async def analyze(self, url: str) -> dict[str, Any]:
        t_start = time.monotonic()
        
        def log_timing(msg: str):
            logger.info(msg)
            try:
                import os
                root_path = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
                log_path = os.path.join(root_path, "backend", "timing.log")
                with open(log_path, "a", encoding="utf-8") as f:
                    f.write(f"[{datetime.datetime.now().isoformat()}] [WEBSITE_INTEL] {msg}\n")
                    f.flush()
            except Exception as e:
                import sys
                sys.stderr.write(f"LOG_TIMING_ERROR: {e}\n")
                sys.stderr.flush()

        parsed = self._parse_url(url)
        log_timing(f"[TIMING] URL parsed in {time.monotonic() - t_start:.4f}s")
        
        t_step = time.monotonic()

        # ── PHASE 1: Run Independent Lookups Concurrently ──────────────────────
        # Run IP, HTTP, SSL, WHOIS, and DNS in parallel.
        # DNS, WHOIS, SSL, and HTTP will utilize our _safe_run wrapper with retry logic and error mapping.
        task_ip = asyncio.create_task(
            self._safe_run("IP", self.ip_service.resolve, parsed.display_hostname, retry_enabled=False)
        )
        task_http = asyncio.create_task(
            self._safe_run("HTTP", self.http_service.fetch, url, retry_enabled=True)
        )
        task_ssl = asyncio.create_task(
            self._safe_run("SSL", self.ssl_service.inspect, parsed.display_hostname, parsed.port, parsed.https_enabled, retry_enabled=True)
        )
        task_whois = asyncio.create_task(
            self._safe_run("WHOIS", self.whois_service.lookup, parsed.root_domain, retry_enabled=True)
        )
        task_dns = asyncio.create_task(
            self._safe_run("DNS", self.dns_service.lookup, parsed.root_domain, retry_enabled=True)
        )

        # Wait for IP resolution first (needed for GeoIP and Threat Intel)
        ip_result: IPResult = await task_ip
        log_timing(f"[TIMING] IP resolution (DNS) completed in {time.monotonic() - t_step:.4f}s")
        primary_ip = ip_result.ipv4[0] if ip_result.ipv4 else (ip_result.ipv6[0] if ip_result.ipv6 else None)

        # ── PHASE 2: Start Dependent IP-Based Lookups Concurrently ─────────────
        # GeoIP and ThreatIntel depend on primary_ip.
        task_geoip = asyncio.create_task(
            self._safe_run("GeoIP", self.geoip_service.lookup, primary_ip, retry_enabled=False)
        )
        task_threat = asyncio.create_task(
            self._safe_run("ThreatIntel", self.threat_intel_service.analyze, url, primary_ip, retry_enabled=False)
        )

        # Wait for HTTP and SSL to finish to spin up technology & security analysis
        http_result: HTTPResult = await task_http
        log_timing(f"[TIMING] HTTP fetch completed in {time.monotonic() - t_step:.4f}s")

        ssl_result: SSLResult = await task_ssl
        log_timing(f"[TIMING] SSL inspection completed in {time.monotonic() - t_step:.4f}s")

        # ── PHASE 3: Start Content & Certificate Analyses Concurrently ─────────
        task_tech = asyncio.create_task(
            self._safe_run("Tech", self.technology_service.analyze, http_result, retry_enabled=False)
        )
        task_sec = asyncio.create_task(
            self._safe_run("Security", self.security_service.analyze, parsed, http_result, ssl_result, retry_enabled=False)
        )

        # Await remaining tasks
        whois_result: WhoisResult = await task_whois
        log_timing(f"[TIMING] WHOIS lookup completed in {time.monotonic() - t_step:.4f}s")

        dns_result: DNSResult = await task_dns
        log_timing(f"[TIMING] DNS records lookup completed in {time.monotonic() - t_step:.4f}s")

        geo_result: GeoLocationResult = await task_geoip
        log_timing(f"[TIMING] GeoIP lookup completed in {time.monotonic() - t_step:.4f}s")

        tech_result: TechnologyResult = await task_tech
        log_timing(f"[TIMING] Tech analysis completed in {time.monotonic() - t_step:.4f}s")

        security_result: SecurityResult = await task_sec
        log_timing(f"[TIMING] Security analysis completed in {time.monotonic() - t_step:.4f}s")

        threat_intel_result: ThreatIntelResult = await task_threat
        log_timing(f"[TIMING] Threat intel analysis completed in {time.monotonic() - t_step:.4f}s")

        log_timing(f"[TIMING] Total WebsiteAnalysisService.analyze took {time.monotonic() - t_start:.4f}s")

        # Determine if any of the network lookups failed to report partial info
        failures = []
        for name, res in [("DNS", dns_result), ("WHOIS", whois_result), ("SSL", ssl_result), ("HTTP", http_result)]:
            if getattr(res, "status", "success") == "failed":
                failures.append(f"{name}: {getattr(res, 'message', 'Failed')}")
        
        status_message = "OK"
        status_code = "completed"
        if failures:
            status_code = "partial"
            status_message = f"Analysis completed with partial information. Failures: {', '.join(failures)}"
            logger.info("[PARTIAL_SCAN] %s", status_message)

        report = self.report_data_service.build_report(
            {
                "website_information": {
                    "original_url": parsed.url,
                    "protocol": parsed.scheme,
                    "domain": parsed.display_hostname,
                    "root_domain": parsed.root_domain,
                    "subdomain": parsed.subdomain,
                    "tld": parsed.tld,
                    "port": parsed.port,
                    "path": urlparse(url).path or None,
                    "query_string": urlparse(url).query or None,
                    "fragment": urlparse(url).fragment or None,
                    "https_enabled": parsed.https_enabled,
                },
                "ip_information": {
                    "ipv4": ip_result.ipv4,
                    "ipv6": ip_result.ipv6,
                    "reverse_dns": ip_result.reverse_dns,
                    "hostname": ip_result.hostname,
                },
                "geographic_location": {
                    "country": geo_result.country,
                    "country_code": geo_result.country_code,
                    "region": geo_result.region,
                    "city": geo_result.city,
                    "latitude": geo_result.latitude,
                    "longitude": geo_result.longitude,
                    "timezone": geo_result.timezone,
                    "isp": geo_result.isp,
                    "organization": geo_result.organization,
                    "asn": geo_result.asn,
                },
                "whois": {
                    "registrar": whois_result.registrar,
                    "domain_age_days": whois_result.domain_age_days,
                    "creation_date": whois_result.creation_date,
                    "updated_date": whois_result.updated_date,
                    "expiration_date": whois_result.expiration_date,
                    "registrant_country": whois_result.registrant_country,
                },
                "ssl_certificate": {
                    "certificate_issuer": ssl_result.issuer,
                    "subject": ssl_result.subject,
                    "valid_from": ssl_result.valid_from,
                    "valid_until": ssl_result.valid_until,
                    "days_remaining": ssl_result.days_remaining,
                    "certificate_valid": ssl_result.certificate_valid,
                    "tls_version": ssl_result.tls_version,
                    "validation_error": ssl_result.invalid_reason or (ssl_result.message if ssl_result.status == "failed" else None),
                },
                "dns_records": {
                    "a": dns_result.a_records,
                    "aaaa": dns_result.aaaa_records,
                    "mx": dns_result.mx_records,
                    "ns": dns_result.ns_records,
                    "txt": dns_result.txt_records,
                    "cname": dns_result.cname_records,
                },
                "threat_intel": {
                    "overall_verdict": threat_intel_result.overall_verdict,
                    "threat_count": threat_intel_result.threat_count,
                    "virustotal_malicious": threat_intel_result.virustotal_malicious,
                    "virustotal_suspicious": threat_intel_result.virustotal_suspicious,
                    "virustotal_harmless": threat_intel_result.virustotal_harmless,
                    "virustotal_reputation": threat_intel_result.virustotal_reputation,
                    "gsb_unsafe": threat_intel_result.gsb_unsafe,
                    "gsb_threat_type": threat_intel_result.gsb_threat_type,
                    "abuseipdb_confidence": threat_intel_result.abuseipdb_confidence,
                    "abuseipdb_country": threat_intel_result.abuseipdb_country,
                    "abuseipdb_is_tor": threat_intel_result.abuseipdb_is_tor,
                    "phishtank_match": threat_intel_result.phishtank_match,
                    "openphish_match": threat_intel_result.openphish_match,
                    "urlhaus_match": threat_intel_result.urlhaus_match,
                    "sources_queried": threat_intel_result.sources_queried,
                },
                "technology_detection": {
                    "frameworks": tech_result.frameworks,
                    "technologies": tech_result.technologies,
                    "servers": tech_result.servers,
                    "cdn": tech_result.cdn,
                    "analytics": tech_result.analytics,
                },
                "http_response": {
                    "status_code": http_result.status_code,
                    "final_url": http_result.final_url,
                    "redirect_count": http_result.redirect_count,
                    "response_time_ms": http_result.response_time_ms,
                    "content_type": http_result.content_type,
                    "server": http_result.server,
                    "x_powered_by": http_result.x_powered_by,
                    "page_title": http_result.page_title,
                },
                "security_analysis": {
                    "security_score": security_result.security_score,
                    "risk_level": security_result.risk_level,
                    "grade": security_result.grade,
                    "security_headers": [
                        {
                            "header": header.header,
                            "present": header.present,
                            "value": header.value,
                            "severity": header.severity,
                            "description": header.description,
                            "recommendation": header.recommendation,
                        }
                        for header in security_result.security_headers
                    ],
                    "issues": [
                        {
                            "code": issue.code,
                            "title": issue.title,
                            "explanation": issue.explanation,
                            "severity": issue.severity,
                            "recommendation": issue.recommendation,
                        }
                        for issue in security_result.issues
                    ],
                    "explanations": security_result.explanations,
                },
                "url_statistics": self._build_url_statistics(url, parsed),
                "pipeline_status": status_code,
                "pipeline_message": status_message,
            }
        )
        
        # Attach individual timings to report output
        report["dns_time_ms"] = getattr(dns_result, "duration_ms", 0.0)
        report["whois_time_ms"] = getattr(whois_result, "duration_ms", 0.0)
        report["ssl_time_ms"] = getattr(ssl_result, "duration_ms", 0.0)
        report["http_time_ms"] = getattr(http_result, "duration_ms", 0.0)
        return report

    async def _safe_run(self, name: str, service_func, *args, retry_enabled: bool = False, **kwargs):
        """
        Runs a service method inside a worker thread with exponential backoff retries and exception mapping.
        """
        t_start = time.perf_counter()
        retries = 3 if retry_enabled else 1
        backoff = 1.0
        last_exc = None
        
        fallback_factory = {
            "IP": lambda: IPResult(),
            "DNS": lambda: DNSResult(status="failed"),
            "WHOIS": lambda: WhoisResult(status="failed"),
            "SSL": lambda: SSLResult(status="failed", invalid_reason="SSL handshake failed"),
            "HTTP": lambda: HTTPResult(status="failed"),
            "GeoIP": lambda: GeoLocationResult(),
            "ThreatIntel": lambda: ThreatIntelResult(),
            "Tech": lambda: TechnologyResult(),
            "Security": lambda: SecurityResult(),
        }

        for attempt in range(1, retries + 1):
            try:
                # Run the blocking network call inside a worker thread
                res = await asyncio.to_thread(service_func, *args, **kwargs)
                
                # Dynamic defaults injection
                if hasattr(res, "status"):
                    if getattr(res, "status") is None:
                        res.status = "success"
                if hasattr(res, "message"):
                    if getattr(res, "message") is None:
                        res.message = "OK"

                # Check if HTTPResult reported requests connection failure
                if name == "HTTP" and getattr(res, "error", None):
                    raise Exception(res.error)

                duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
                if hasattr(res, "duration_ms"):
                    res.duration_ms = duration_ms
                return res

            except Exception as exc:
                last_exc = exc
                if attempt < retries:
                    # Exponential backoff: 1s -> 2s
                    sleep_time = backoff * (2 ** (attempt - 1))
                    await asyncio.sleep(sleep_time)

        # All attempts failed. Map exceptions to friendly messages.
        err_msg = self._map_error_message(last_exc, name)
        
        res = fallback_factory.get(name, lambda: None)()
        if res is not None:
            if hasattr(res, "status"):
                res.status = "failed"
            if hasattr(res, "message"):
                res.message = err_msg
            if hasattr(res, "invalid_reason"):
                res.invalid_reason = err_msg
            if hasattr(res, "error"):
                res.error = err_msg
            
            duration_ms = round((time.perf_counter() - t_start) * 1000, 2)
            if hasattr(res, "duration_ms"):
                res.duration_ms = duration_ms
        return res

    def _map_error_message(self, exc: Exception | None, name: str) -> str:
        if not exc:
            return f"{name} lookup failed"
            
        exc_str = str(exc).lower()
        # Timeout exceptions
        if isinstance(exc, (TimeoutError, asyncio.TimeoutError)) or "timeout" in exc_str:
            if name == "DNS":
                return "DNS lookup timed out"
            if name == "HTTP":
                return "HTTP request timeout"
            return f"{name} lookup timed out"
            
        # Socket or requests errors
        if "connection refused" in exc_str or "refused" in exc_str:
            return "Website refused connection"
        if "connection reset" in exc_str:
            return "Connection reset"
        if "unreachable" in exc_str or "gaierror" in exc_str or "dns" in exc_str:
            return "Website unreachable"
        if "ssl" in exc_str or "certificate" in exc_str:
            return "SSL certificate could not be retrieved"
        if "whois" in exc_str:
            return "WHOIS server unavailable"
        if "403" in exc_str:
            return "Website refused connection"
        if "404" in exc_str:
            return "Website unreachable"
        if "429" in exc_str:
            return "Rate limited by target website"
        if "500" in exc_str:
            return "Website unreachable"
            
        return f"{name} lookup failed"

    def _build_url_statistics(self, url: str, parsed: ParsedWebsite) -> dict[str, Any]:
        parsed_url = urlparse(url)
        hostname = parsed.display_hostname or parsed_url.hostname or ""
        path = parsed_url.path or ""
        query = parsed_url.query or ""

        return {
            "url_length": len(url),
            "hostname_length": len(hostname),
            "path_length": len(path),
            "query_length": len(query),
            "dot_count": url.count("."),
            "hyphen_count": url.count("-"),
            "digit_count": sum(char.isdigit() for char in url),
            "special_character_count": sum(1 for char in url if not char.isalnum()),
            "entropy": round(self._entropy(url), 4),
            "subdomain_count": len(
                [part for part in (parsed.subdomain or "").split(".") if part]
            ),
        }

    def _parse_url(self, url: str) -> ParsedWebsite:
        parsed = urlparse(url)
        hostname = parsed.hostname.lower() if parsed.hostname else ""
        root_domain, subdomain, tld = self._split_domain(hostname)
        return ParsedWebsite(
            url=url,
            scheme=parsed.scheme.lower(),
            hostname=hostname,
            display_hostname=hostname,
            root_domain=root_domain,
            subdomain=subdomain,
            tld=tld,
            port=parsed.port or (443 if parsed.scheme.lower() == "https" else 80),
            https_enabled=parsed.scheme.lower() == "https",
        )

    def _split_domain(self, hostname: str | None) -> tuple[str | None, str | None, str | None]:
        if not hostname:
            return None, None, None

        labels = [label for label in hostname.split(".") if label]
        if len(labels) < 2:
            return hostname, None, labels[-1] if labels else None

        root_domain = ".".join(labels[-2:])
        subdomain = ".".join(labels[:-2]) or None
        tld = labels[-1]
        return root_domain, subdomain, tld

    @staticmethod
    def _entropy(value: str) -> float:
        if not value:
            return 0.0
        probabilities = [value.count(char) / len(value) for char in set(value)]
        return -sum(probability * math.log2(probability) for probability in probabilities)
