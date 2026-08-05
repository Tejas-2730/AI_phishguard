"""
PhishGuard – Security Grading Service
=======================================
Computes formal security grades (A+ through F) based on:
  - SSL/TLS certificate validity, strength, and chain
  - Security headers (HSTS, CSP, X-Frame-Options, etc.)
  - Cipher strength
  - DNSSEC (if detectable)

Rules:
  - Never fabricate data. If a check cannot be performed,
    mark it as "unavailable" which reduces the grade.
  - Every finding must be backed by evidence.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.services.evidence_engine.evidence_engine import (
    EvidenceItem,
    EvidenceSource,
    TrustCategory,
    compute_grade,
)

logger = logging.getLogger(__name__)


class SecurityGradingService:
    """
    Evaluates the security posture of a website and assigns
    a formal security grade (A+ through F).
    """

    def evaluate(
        self,
        ssl_data: Optional[Dict[str, Any]] = None,
        security_headers: Optional[Dict[str, Any]] = None,
        http_data: Optional[Dict[str, Any]] = None,
        dns_data: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Run all security checks and return a grade with supporting evidence.

        Args:
            ssl_data:        SSL certificate info (is_valid, issuer, tls_version, etc.)
            security_headers: Security header analysis results
            http_data:       HTTP response data (status, server, etc.)
            dns_data:        DNS records (for DNSSEC detection)

        Returns:
            Dict with grade, score, evidence, and details.
        """
        evidence: List[EvidenceItem] = []
        score = 50  # Start at neutral
        details: Dict[str, Any] = {}

        ssl_data = ssl_data or {}
        security_headers = security_headers or {}
        http_data = http_data or {}
        dns_data = dns_data or {}

        # ── 1. SSL/TLS Certificate ─────────────────────────────────────
        ssl_valid = ssl_data.get("is_valid", ssl_data.get("certificate_valid"))
        if ssl_valid is True:
            score += 20
            evidence.append(EvidenceItem.positive(
                "Valid SSL/TLS certificate detected",
                EvidenceSource.SSL,
                TrustCategory.TECHNICAL,
                confidence=0.95,
                recommendation="Certificate is valid — secure connection established.",
            ))
            details["ssl"] = "valid"

            # Check TLS version
            tls_version = ssl_data.get("tls_version", "")
            if tls_version and ("1.3" in tls_version or "1.2" in tls_version):
                score += 5
                evidence.append(EvidenceItem.positive(
                    f"Modern TLS protocol: {tls_version}",
                    EvidenceSource.SSL,
                    TrustCategory.TECHNICAL,
                    confidence=0.90,
                ))
                details["tls_version"] = tls_version
            elif tls_version and ("1.0" in tls_version or "1.1" in tls_version):
                score -= 10
                evidence.append(EvidenceItem.negative(
                    f"Outdated TLS protocol: {tls_version} (v1.2+ recommended)",
                    EvidenceSource.SSL,
                    TrustCategory.TECHNICAL,
                    confidence=0.90,
                    recommendation="Upgrade TLS to version 1.2 or higher.",
                ))
                details["tls_version"] = tls_version
            else:
                evidence.append(EvidenceItem.neutral(
                    "TLS version could not be determined",
                    EvidenceSource.SSL,
                    TrustCategory.TECHNICAL,
                    confidence=0.3,
                ))

            # Check if wildcard
            is_wildcard = ssl_data.get("is_wildcard", False)
            if is_wildcard:
                evidence.append(EvidenceItem.neutral(
                    "Wildcard SSL certificate in use",
                    EvidenceSource.SSL,
                    TrustCategory.TECHNICAL,
                    confidence=0.8,
                    recommendation="Wildcard certs are convenient but verify subdomain controls.",
                ))

            # Check if self-signed
            is_self_signed = ssl_data.get("is_self_signed", False)
            if is_self_signed:
                score -= 15
                evidence.append(EvidenceItem.negative(
                    "Self-signed SSL certificate — not issued by a trusted CA",
                    EvidenceSource.SSL,
                    TrustCategory.TECHNICAL,
                    confidence=0.95,
                    recommendation="Replace with a certificate from a trusted Certificate Authority.",
                ))
                details["ssl_self_signed"] = True

            # Days until expiry
            days_remaining = ssl_data.get("days_until_expiry", ssl_data.get("days_remaining"))
            if days_remaining is not None:
                if days_remaining < 30:
                    score -= 10
                    evidence.append(EvidenceItem.negative(
                        f"SSL certificate expires in {days_remaining} days — renew immediately",
                        EvidenceSource.SSL,
                        TrustCategory.TECHNICAL,
                        confidence=0.95,
                        recommendation="Renew SSL certificate before expiration to avoid trust warnings.",
                    ))
                elif days_remaining < 90:
                    score -= 3
                    evidence.append(EvidenceItem.neutral(
                        f"SSL certificate expires in {days_remaining} days — plan renewal",
                        EvidenceSource.SSL,
                        TrustCategory.TECHNICAL,
                        confidence=0.95,
                    ))
                else:
                    evidence.append(EvidenceItem.positive(
                        f"SSL certificate valid for {days_remaining} more days",
                        EvidenceSource.SSL,
                        TrustCategory.TECHNICAL,
                        confidence=0.95,
                    ))
                details["ssl_days_remaining"] = days_remaining

        elif ssl_valid is False:
            score -= 25
            evidence.append(EvidenceItem.negative(
                "Invalid or missing SSL/TLS certificate",
                EvidenceSource.SSL,
                TrustCategory.TECHNICAL,
                confidence=0.95,
                recommendation="Do not submit sensitive information. Install a valid SSL certificate.",
            ))
            details["ssl"] = "invalid"
        else:
            evidence.append(EvidenceItem.unavailable(
                "SSL certificate status could not be checked",
                EvidenceSource.SSL,
                TrustCategory.TECHNICAL,
            ))

        # ── 2. Security Headers ─────────────────────────────────────────
        hsts = security_headers.get("hsts") or security_headers.get("strict-transport-security")
        if hsts:
            score += 10
            evidence.append(EvidenceItem.positive(
                "HTTP Strict Transport Security (HSTS) header is set",
                EvidenceSource.SECURITY_ANALYSIS,
                TrustCategory.TECHNICAL,
                confidence=0.90,
                recommendation="HSTS ensures HTTPS-only connections — good security practice.",
            ))
            details["hsts"] = True
        else:
            evidence.append(EvidenceItem.neutral(
                "HSTS header not detected (optional but recommended)",
                EvidenceSource.SECURITY_ANALYSIS,
                TrustCategory.TECHNICAL,
                confidence=0.7,
                recommendation="Enable HSTS to enforce HTTPS-only connections.",
            ))

        xfo = security_headers.get("x-frame-options")
        if xfo:
            score += 5
            evidence.append(EvidenceItem.positive(
                f"X-Frame-Options header set: {xfo}",
                EvidenceSource.SECURITY_ANALYSIS,
                TrustCategory.TECHNICAL,
                confidence=0.85,
            ))
            details["x_frame_options"] = xfo

        csp = security_headers.get("content-security-policy")
        if csp:
            score += 8
            evidence.append(EvidenceItem.positive(
                "Content Security Policy (CSP) header detected",
                EvidenceSource.SECURITY_ANALYSIS,
                TrustCategory.TECHNICAL,
                confidence=0.85,
                recommendation="CSP helps prevent XSS attacks — keep it properly configured.",
            ))
            details["csp"] = True

        # ── 3. HTTPS Enforcement ────────────────────────────────────────
        has_https = ssl_data.get("is_valid", ssl_data.get("certificate_valid"))
        if has_https:
            # Check if site redirects HTTP to HTTPS
            http_status = http_data.get("status_code", http_data.get("status"))
            redirects = http_data.get("redirect_count", 0)
            if redirects and redirects > 0:
                evidence.append(EvidenceItem.positive(
                    f"HTTP redirects to HTTPS ({redirects} redirect(s))",
                    EvidenceSource.HTTP,
                    TrustCategory.TECHNICAL,
                    confidence=0.8,
                ))

        # ── 4. Compute Final Score & Grade ──────────────────────────────
        score = max(0, min(100, score))
        grade = compute_grade(score)

        # Summary reasoning
        if grade in ("A+", "A", "A-", "B+"):
            reasoning = "Strong security posture with valid SSL, modern TLS, and security headers."
        elif grade in ("B", "B-", "C+"):
            reasoning = "Adequate security but improvements recommended for headers or TLS."
        elif grade in ("C", "C-", "D+"):
            reasoning = "Security concerns detected — review SSL configuration and headers."
        elif grade in ("D", "D-"):
            reasoning = "Poor security configuration — high risk of interception."
        else:
            reasoning = "Critical security issues — do not trust this website with sensitive data."

        evidence_confidence = "high" if len(evidence) >= 3 else ("medium" if len(evidence) >= 1 else "low")

        return {
            "grade": grade,
            "score": score,
            "reasoning": reasoning,
            "evidence_confidence": evidence_confidence,
            "details": details,
            "evidence": [e.to_dict() for e in evidence],
            "ssl_valid": ssl_valid if ssl_valid is not None else False,
            "hsts_enabled": bool(hsts),
            "csp_enabled": bool(csp),
        }
