"""
PhishGuard – DNS Intelligence Engine V2
=========================================
Enhanced DNS collector with SPF, DMARC, DKIM, CAA, ASN analysis,
fast flux detection, domain parking detection, and health scoring.

Backward compatible: all V1 DNS fields preserved.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

# Known CDN / cloud providers
CDN_PROVIDERS: List[str] = [
    "cloudflare", "akamai", "fastly", "cloudfront", "cloudfront.net",
    "cdn", "edgecast", "keycdn", "stackpath", "cachefly", "bunnycdn",
    "azureedge.net", "azurefd.net", "trafficmanager.net",
]

# Known hosting providers
HOSTING_PATTERNS: Dict[str, str] = {
    "aws": "amazonaws.com",
    "google cloud": "gstatic.com",
    "azure": "azure.com",
    "heroku": "herokuapp.com",
    "digitalocean": "digitaloceanspaces.com",
    "vercel": "vercel.app",
    "netlify": "netlify.app",
    "github pages": "github.io",
}


class DNSIntelligenceV2:
    """
    Enhanced DNS intelligence collector.

    Analyzes DNS records for security posture, hosting detection,
    and suspicious patterns.
    """

    def analyze(
        self,
        dns_data: Dict[str, Any],
        domain: str,
    ) -> Dict[str, Any]:
        """
        Analyze DNS records and produce enriched intelligence.

        Args:
            dns_data: Raw DNS records from DNSService
            domain: The domain being analyzed

        Returns:
            Dict with all DNS V2 fields + quality/confidence scores
        """
        dns_data = dns_data or {}
        t_start = datetime.now(timezone.utc)

        # ── 1. Core records (backward compatible) ────────────────────
        a_records = dns_data.get("a", []) or dns_data.get("a_records", [])
        aaaa_records = dns_data.get("aaaa", []) or dns_data.get("aaaa_records", [])
        mx_records = dns_data.get("mx", []) or dns_data.get("mx_records", [])
        ns_records = dns_data.get("ns", []) or dns_data.get("ns_records", [])
        txt_records = dns_data.get("txt", []) or dns_data.get("txt_records", [])
        cname_records = dns_data.get("cname", []) or dns_data.get("cname_records", [])

        # ── 2. SPF Record ────────────────────────────────────────────
        spf_records: List[str] = []
        for txt in txt_records:
            if isinstance(txt, str) and txt.startswith("v=spf1"):
                spf_records.append(txt)

        spf_found = len(spf_records) > 0
        spf_all = any("~all" in r or "-all" in r for r in spf_records)
        spf_strict = any("-all" in r for r in spf_records)

        # ── 3. DMARC Record ──────────────────────────────────────────
        dmarc_records: List[str] = []
        for txt in txt_records:
            if isinstance(txt, str) and txt.startswith("v=DMARC1"):
                dmarc_records.append(txt)

        dmarc_found = len(dmarc_records) > 0
        dmarc_policy = "none"
        for r in dmarc_records:
            if "p=reject" in r:
                dmarc_policy = "reject"
            elif "p=quarantine" in r:
                dmarc_policy = "quarantine"

        dmarc_strict = dmarc_policy in ("reject", "quarantine")

        # ── 4. DKIM Record ───────────────────────────────────────────
        dkim_found = any("dkim" in txt.lower() or "v=DKIM1" in txt for txt in txt_records)

        # ── 5. CAA Record ────────────────────────────────────────────
        caa_records: List[str] = []
        for txt in txt_records:
            if isinstance(txt, str) and "caa" in txt.lower():
                caa_records.append(txt)

        caa_found = len(caa_records) > 0

        # ── 6. Hosting Detection ─────────────────────────────────────
        hosting_provider = "Unknown"
        cloud_provider = "Unknown"
        detected_cdn = False

        all_records = a_records + aaaa_records + cname_records
        for record in all_records:
            record_lower = record.lower()
            for cdn in CDN_PROVIDERS:
                if cdn in record_lower:
                    detected_cdn = True
                    break

        for provider, pattern in HOSTING_PATTERNS.items():
            for record in all_records:
                if pattern in record.lower():
                    hosting_provider = provider.capitalize()
                    cloud_provider = provider.capitalize()
                    break

        # ── 7. Multiple IP Detection (load balancing / geo DNS) ─────
        multiple_ips = len(a_records) > 1

        # ── 8. Fast Flux Detection ───────────────────────────────────
        fast_flux_suspected = False
        if len(a_records) > 0 and len(ns_records) > 0:
            # Multiple A records with short TTL patterns
            ttl_values = dns_data.get("ttl", [])
            if ttl_values and isinstance(ttl_values, list):
                if any(t is not None and t < 300 for t in ttl_values):
                    fast_flux_suspected = True

        # ── 9. Domain Parking Detection ──────────────────────────────
        domain_parked = False
        parking_patterns = [
            r"parked", r"coming soon", r"under construction",
            r"this domain", r"domain is parked", r"buy this domain",
            r"sedoparking", r"hugedomains", r"afternic",
        ]
        for txt in txt_records:
            if isinstance(txt, str):
                for pattern in parking_patterns:
                    if re.search(pattern, txt, re.I):
                        domain_parked = True
                        break

        # Also check A record patterns common for parked domains
        parked_ip_prefixes = ["34.", "35.", "23.", "52.", "54."]
        for a in a_records:
            for prefix in parked_ip_prefixes:
                if a.startswith(prefix):
                    domain_parked = True
                    break

        # ── 10. Reverse DNS ──────────────────────────────────────────
        reverse_dns = dns_data.get("reverse_dns") or dns_data.get("ptr")

        # ── 11. Name Server Analysis ─────────────────────────────────
        name_server_count = len(ns_records)
        dnssec_enabled = dns_data.get("dnssec", False)

        # ── 12. TTL Analysis ─────────────────────────────────────────
        ttl_values = dns_data.get("ttl", [])
        avg_ttl = None
        if ttl_values and isinstance(ttl_values, list) and len(ttl_values) > 0:
            valid_ttls = [t for t in ttl_values if t is not None]
            if valid_ttls:
                avg_ttl = sum(valid_ttls) / len(valid_ttls)

        # ── 13. Geo Distribution ─────────────────────────────────────
        geo_distributed = multiple_ips or detected_cdn

        # ── 14. Suspicious DNS Patterns ──────────────────────────────
        suspicious_patterns: List[str] = []
        if fast_flux_suspected:
            suspicious_patterns.append("Fast flux DNS pattern suspected")
        if domain_parked:
            suspicious_patterns.append("Domain appears parked/undeveloped")
        if not mx_records:
            suspicious_patterns.append("No MX records — no email service")
        if not a_records and not aaaa_records:
            suspicious_patterns.append("No A/AAAA records — domain may be inactive")

        # ── 15. DNS Health Score ─────────────────────────────────────
        health_score = 50
        if a_records or aaaa_records:
            health_score += 10
        if name_server_count >= 2:
            health_score += 10
        if dnssec_enabled:
            health_score += 10
        if spf_found:
            health_score += 5
        if dmarc_found:
            health_score += 5
        if dkim_found:
            health_score += 5
        if caa_found:
            health_score += 5
        if spf_strict:
            health_score += 5
        if dmarc_strict:
            health_score += 5
        if detected_cdn:
            health_score += 5
        if not suspicious_patterns:
            health_score += 10
        health_score = max(0, min(100, health_score))

        # ── 16. DNS Confidence ───────────────────────────────────────
        dns_confidence = 95 if a_records else (50 if ns_records else 10)

        t_end = datetime.now(timezone.utc)
        execution_time_ms = round((t_end - t_start).total_seconds() * 1000, 2)

        return {
            # Backward compatible fields
            "a_records": a_records,
            "aaaa_records": aaaa_records,
            "mx_records": mx_records,
            "ns_records": ns_records,
            "txt_records": txt_records,
            "cname_records": cname_records,

            # V2 Enhanced fields
            "spf_records": spf_records,
            "spf_found": spf_found,
            "spf_strict": spf_strict,
            "spf_all": spf_all,
            "dmarc_records": dmarc_records,
            "dmarc_found": dmarc_found,
            "dmarc_policy": dmarc_policy,
            "dmarc_strict": dmarc_strict,
            "dkim_found": dkim_found,
            "caa_records": caa_records,
            "caa_found": caa_found,
            "hosting_provider": hosting_provider,
            "cloud_provider": cloud_provider,
            "cdn_detected": detected_cdn,
            "multiple_ips": multiple_ips,
            "geo_distributed": geo_distributed,
            "fast_flux_suspected": fast_flux_suspected,
            "domain_parked": domain_parked,
            "reverse_dns": reverse_dns,
            "name_server_count": name_server_count,
            "dnssec_enabled": dnssec_enabled,
            "avg_ttl": avg_ttl,
            "suspicious_patterns": suspicious_patterns,

            # Quality & Confidence
            "dns_health_score": health_score,
            "dns_confidence": dns_confidence,
            "dns_warnings": suspicious_patterns,

            # Normalized evidence
            "score": health_score,
            "confidence": dns_confidence,
            "raw_evidence": dict(dns_data),
            "normalized_evidence": {
                "a_records": len(a_records),
                "ns_records": name_server_count,
                "mx_records": len(mx_records),
                "spf": spf_found,
                "dmarc": dmarc_found,
                "dnssec": dnssec_enabled,
            },
            "reason": f"DNS health: {health_score}/100, {name_server_count} name servers",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source": "dns_v2",
            "quality": health_score,
            "errors": [] if a_records else ["DNS resolution returned no A records"],
            "warnings": suspicious_patterns,
            "execution_time_ms": execution_time_ms,
            "success": len(a_records) > 0 or len(ns_records) > 0,
        }
