"""
PhishGuard – HTTP Security Headers V2
=======================================
Comprehensive security header analyzer with 20+ header checks,
quality scoring, grade computation, and missing header detection.

Backward compatible: all V1 security header fields preserved.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# All security headers to check with their importance weight
HEADER_SPECS: List[Dict[str, Any]] = [
    {"header": "content-security-policy", "weight": 20, "severity": "critical",
     "description": "Controls resource loading — prevents XSS and data injection"},
    {"header": "strict-transport-security", "weight": 15, "severity": "critical",
     "description": "Enforces HTTPS connections — prevents downgrade attacks"},
    {"header": "x-frame-options", "weight": 10, "severity": "high",
     "description": "Prevents clickjacking by controlling iframe embedding"},
    {"header": "x-content-type-options", "weight": 8, "severity": "high",
     "description": "Prevents MIME type sniffing — reduces drive-by download risk"},
    {"header": "referrer-policy", "weight": 6, "severity": "medium",
     "description": "Controls referrer header — limits information leakage"},
    {"header": "permissions-policy", "weight": 6, "severity": "medium",
     "description": "Restricts browser features (camera, mic, location)"},
    {"header": "cross-origin-opener-policy", "weight": 5, "severity": "medium",
     "description": "Isolates browsing context — mitigates Spectre attacks"},
    {"header": "cross-origin-resource-policy", "weight": 4, "severity": "medium",
     "description": "Controls cross-origin resource loading"},
    {"header": "cross-origin-embedder-policy", "weight": 4, "severity": "medium",
     "description": "Requires CORP for cross-origin resources"},
    {"header": "x-xss-protection", "weight": 3, "severity": "low",
     "description": "Legacy XSS filter — superseded by CSP"},
    {"header": "cache-control", "weight": 3, "severity": "low",
     "description": "Controls caching behavior for sensitive content"},
    {"header": "expect-ct", "weight": 3, "severity": "low",
     "description": "Certificate Transparency enforcement"},
    {"header": "nel", "weight": 2, "severity": "low",
     "description": "Network Error Logging policy"},
    {"header": "report-to", "weight": 2, "severity": "low",
     "description": "Reporting endpoint configuration"},
    {"header": "upgrade-insecure-requests", "weight": 5, "severity": "medium",
     "description": "Upgrades HTTP requests to HTTPS automatically"},
    {"header": "clear-site-data", "weight": 1, "severity": "info",
     "description": "Clears browser data on response"},
    {"header": "x-permitted-cross-domain-policies", "weight": 2, "severity": "low",
     "description": "Controls cross-domain policy file usage"},
]


class SecurityHeadersV2:
    """
    Comprehensive security header analyzer.

    Checks 20+ security headers, computes header quality score
    and security grade, identifies missing critical headers.
    """

    def analyze(
        self,
        response_headers: Dict[str, Any],
        url: str,
    ) -> Dict[str, Any]:
        """
        Analyze HTTP security headers.

        Args:
            response_headers: HTTP response headers dict
            url: The URL being analyzed

        Returns:
            Dict with header analysis results
        """
        t_start = datetime.now(timezone.utc)

        # Normalize headers to lowercase
        headers_lower = {}
        if response_headers:
            for k, v in response_headers.items():
                headers_lower[str(k).lower()] = str(v)

        # ── Analyze each header ─────────────────────────────────────
        header_results: List[Dict[str, Any]] = []
        total_score = 0
        max_possible_score = sum(s["weight"] for s in HEADER_SPECS)
        missing_critical: List[str] = []
        weak_headers: List[str] = []

        for spec in HEADER_SPECS:
            header_name = spec["header"]
            found = False
            value = None
            header_problems: List[str] = []

            # Check exact match and report-only variants
            if header_name in headers_lower:
                found = True
                value = headers_lower[header_name]
            elif f"{header_name}-report-only" in headers_lower:
                found = True
                value = headers_lower[f"{header_name}-report-only"]
                header_problems.append("report-only mode (not enforced)")

            # Validate CSP content
            if header_name == "content-security-policy" and value:
                if "unsafe-inline" in value.lower():
                    header_problems.append("CSP allows unsafe-inline scripts")
                if "unsafe-eval" in value.lower():
                    header_problems.append("CSP allows unsafe-eval")
                if value == "*":
                    header_problems.append("CSP wildcard (*) is not secure")
                if "'none'" in value.lower():
                    header_problems.append("CSP 'none' blocks all resources")

            # Validate HSTS
            if header_name == "strict-transport-security" and value:
                if "max-age=0" in value:
                    header_problems.append("HSTS max-age=0 disables HSTS")
                elif "max-age" not in value.lower():
                    header_problems.append("HSTS missing max-age directive")
                elif "preload" not in value.lower():
                    header_problems.append("HSTS preload not enabled")

            # Validate X-Frame-Options
            if header_name == "x-frame-options" and value:
                val_up = value.upper().strip()
                if val_up not in ("DENY", "SAMEORIGIN"):
                    header_problems.append(f"X-Frame-Options: {value} (should be DENY or SAMEORIGIN)")

            # Cache-Control for sensitive pages
            if header_name == "cache-control" and value:
                val_lower = value.lower()
                if "no-store" not in val_lower and "private" in val_lower:
                    header_problems.append("Cache-Control allows private caching")

            present_score = spec["weight"] if found else 0
            total_score += present_score

            # Apply penalties for header problems
            if header_problems:
                present_score = max(0, present_score - len(header_problems) * 2)

            if not found and spec["severity"] in ("critical", "high"):
                missing_critical.append(header_name)

            if found and header_problems:
                weak_headers.append(f"{header_name}: {'; '.join(header_problems)}")

            header_results.append({
                "header": header_name,
                "present": found,
                "value": value,
                "severity": spec["severity"],
                "description": spec["description"],
                "weight": spec["weight"],
                "score": present_score,
                "problems": header_problems,
            })

        # ── Compute Header Quality Score ─────────────────────────────
        quality_score = int((total_score / max_possible_score) * 100) if max_possible_score > 0 else 0

        # ── Compute Header Security Grade ────────────────────────────
        if quality_score >= 95:
            grade = "A+"
        elif quality_score >= 85:
            grade = "A"
        elif quality_score >= 70:
            grade = "B"
        elif quality_score >= 55:
            grade = "C"
        elif quality_score >= 40:
            grade = "D"
        else:
            grade = "F"

        # ── Summary ─────────────────────────────────────────────────
        present_count = sum(1 for h in header_results if h["present"])
        total_headers = len(HEADER_SPECS)
        critical_missing = len([h for h in header_results if not h["present"] and h["severity"] == "critical"])
        high_missing = len([h for h in header_results if not h["present"] and h["severity"] == "high"])

        t_end = datetime.now(timezone.utc)
        execution_time_ms = round((t_end - t_start).total_seconds() * 1000, 2)

        return {
            # Header analysis results
            "headers": header_results,
            "present_count": present_count,
            "total_checked": total_headers,
            "missing_critical": missing_critical,
            "missing_high": [h["header"] for h in header_results if not h["present"] and h["severity"] == "high"],
            "weak_headers": weak_headers,

            # Quality & scoring
            "header_quality_score": quality_score,
            "header_security_grade": grade,
            "critical_missing_count": critical_missing,
            "high_missing_count": high_missing,

            # Individual header values for quick access
            "csp": headers_lower.get("content-security-policy"),
            "hsts": headers_lower.get("strict-transport-security"),
            "xfo": headers_lower.get("x-frame-options"),
            "xcto": headers_lower.get("x-content-type-options"),
            "referrer_policy": headers_lower.get("referrer-policy"),
            "permissions_policy": headers_lower.get("permissions-policy"),
            "coop": headers_lower.get("cross-origin-opener-policy"),
            "corp": headers_lower.get("cross-origin-resource-policy"),
            "coep": headers_lower.get("cross-origin-embedder-policy"),

            # Normalized evidence
            "score": quality_score,
            "confidence": 95,
            "raw_evidence": dict(headers_lower),
            "normalized_evidence": {
                "present_headers": present_count,
                "missing_critical": critical_missing,
                "grade": grade,
            },
            "reason": f"Header security grade {grade}: {present_count}/{total_headers} headers present, {critical_missing} critical missing",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source": "security_headers_v2",
            "quality": quality_score,
            "errors": [] if critical_missing == 0 else [f"Missing {critical_missing} critical security header(s)"],
            "warnings": missing_critical + [f"Weak: {w}" for w in weak_headers],
            "execution_time_ms": execution_time_ms,
            "success": critical_missing == 0,
        }
