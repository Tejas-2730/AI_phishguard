from __future__ import annotations

from dataclasses import dataclass, field
import re

from src.services.website_intelligence.domain_service import DomainResult
from src.services.website_intelligence.http_service import HTTPResult
from src.services.website_intelligence.ssl_service import SSLResult


@dataclass(slots=True)
class SecurityIssue:
    code: str
    title: str
    explanation: str
    severity: str
    recommendation: str


@dataclass(slots=True)
class SecurityHeaderStatus:
    header: str
    present: bool
    value: str | None
    severity: str
    description: str
    recommendation: str


@dataclass(slots=True)
class SecurityResult:
    security_score: int = 100
    risk_level: str = "Safe"
    grade: str = "A"
    security_headers: list[SecurityHeaderStatus] = field(default_factory=list)
    issues: list[SecurityIssue] = field(default_factory=list)
    explanations: list[str] = field(default_factory=list)


class SecurityService:
    def analyze(
        self,
        domain: DomainResult,
        http_result: HTTPResult,
        ssl_result: SSLResult,
    ) -> SecurityResult:

        scheme = getattr(domain, "scheme", getattr(domain, "protocol", None))
        url = getattr(domain, "url", getattr(domain, "original_url", ""))

        https_enabled = getattr(domain, "https_enabled", False)
        unicode_domain = getattr(domain, "unicode_domain", False)
        embedded_ip_address = getattr(domain, "embedded_ip_address", False)

        response_headers = {
            str(k).lower(): str(v)
            for k, v in (http_result.response_headers or {}).items()
        }

        header_specs = [
            (
                "content-security-policy",
                "high",
                "Protects against XSS.",
                "Configure CSP.",
            ),
            (
                "strict-transport-security",
                "high",
                "Forces HTTPS.",
                "Enable HSTS.",
            ),
            (
                "x-frame-options",
                "medium",
                "Prevents clickjacking.",
                "Set SAMEORIGIN or DENY.",
            ),
            (
                "x-content-type-options",
                "medium",
                "Prevents MIME sniffing.",
                "Set nosniff.",
            ),
            (
                "referrer-policy",
                "low",
                "Controls referrer leakage.",
                "Set strict-origin-when-cross-origin.",
            ),
            (
                "permissions-policy",
                "low",
                "Restricts browser features.",
                "Configure Permissions-Policy.",
            ),
        ]

        security_headers = []

        for header, severity, description, recommendation in header_specs:
            present = (
                header in response_headers
                or f"{header}-report-only" in response_headers
                or any(h.startswith(header) for h in response_headers.keys())
            )

            value = (
                response_headers.get(header)
                or response_headers.get(f"{header}-report-only")
            )

                       # Accept alternative header variants
            if header == "content-security-policy":
                if "content-security-policy-report-only" in response_headers:
                    present = True

            value = (
                response_headers.get(header)
                or response_headers.get(f"{header}-report-only")
            )

            security_headers.append(
                SecurityHeaderStatus(
                    header=header,
                    present=present,
                    value=value,
                    severity=severity,
                    description=description,
                    recommendation=recommendation,
                )
            )

        missing_headers = [
            h.header
            for h in security_headers
            if not h.present
        ]

        print("\n========== SECURITY HEADERS ==========")
        print(response_headers)
        print("======================================\n")

        response_text = http_result.response_text or ""

        #
        # Better mixed-content detection
        #

        mixed_content = False

        if https_enabled and response_text:

            resource_patterns = [
                r'<img[^>]+src=["\']http://',
                r'<script[^>]+src=["\']http://',
                r'<iframe[^>]+src=["\']http://',
                r'<audio[^>]+src=["\']http://',
                r'<video[^>]+src=["\']http://',
                r'<source[^>]+src=["\']http://',
                r'<link[^>]+href=["\']http://',
            ]

            for pattern in resource_patterns:
                if re.search(pattern, response_text, re.IGNORECASE):
                    mixed_content = True
                    break

        hidden_login_form = (
            bool(
                re.search(
                    r'(?is)<form[^>]*>.*?<input[^>]*type=["\']password.*?</form>',
                    response_text,
                )
            )
            and bool(
                re.search(
                    r'(?is)(display\s*:\s*none|visibility\s*:\s*hidden|hidden)',
                    response_text,
                )
            )
        )

        suspicious_redirects = http_result.redirect_count > 3

        invalid_ssl = bool(ssl_result.invalid_reason)

        expired_ssl = (
            ssl_result.days_remaining is not None
            and ssl_result.days_remaining < 0
        )

        very_long_url = len(url) > 120

        issues: list[SecurityIssue] = []

        score = 100

        def add_issue(
            code: str,
            title: str,
            explanation: str,
            severity: str,
            penalty: int,
            recommendation: str,
        ):
            nonlocal score

            issues.append(
                SecurityIssue(
                    code,
                    title,
                    explanation,
                    severity,
                    recommendation,
                )
            )

            score -= penalty

        if scheme == "http":
            add_issue(
                "http",
                "HTTP instead of HTTPS",
                "Traffic is not encrypted.",
                "high",
                15,
                "Use HTTPS.",
            )

        if missing_headers:
            add_issue(
                "headers",
                "Missing security headers",
                f"Missing: {', '.join(missing_headers)}",
                "medium",
                min(len(missing_headers) * 2, 10),
                "Configure the missing headers.",
            )

        if suspicious_redirects:
            add_issue(
                "redirects",
                "Too many redirects",
                "The URL redirects multiple times.",
                "medium",
                5,
                "Reduce redirect chains.",
            )

        if invalid_ssl:
            add_issue(
                "ssl",
                "Invalid SSL",
                ssl_result.invalid_reason or "SSL validation failed.",
                "high",
                20,
                "Fix the certificate.",
            )

        if expired_ssl:
            add_issue(
                "expired_ssl",
                "Expired SSL",
                "Certificate expired.",
                "high",
                20,
                "Renew the certificate.",
            )

        if mixed_content:
            add_issue(
                "mixed_content",
                "Mixed content",
                "HTTP resources detected.",
                "medium",
                8,
                "Serve every resource over HTTPS.",
            )

        if hidden_login_form:
            add_issue(
                "hidden_login",
                "Hidden login form",
                "Hidden password field detected.",
                "high",
                10,
                "Inspect the page.",
            )

        if very_long_url:
            add_issue(
                "long_url",
                "Very long URL",
                "URL exceeds recommended length.",
                "medium",
                6,
                "Simplify the URL.",
            )

        if unicode_domain:
            add_issue(
                "unicode",
                "Unicode domain",
                "IDN detected.",
                "medium",
                5,
                "Verify punycode.",
            )

        if embedded_ip_address:
            add_issue(
                "ip_domain",
                "Embedded IP",
                "URL uses an IP instead of a hostname.",
                "high",
                10,
                "Use a proper domain.",
            )

        status_code = http_result.status_code

        if isinstance(status_code, int) and status_code >= 400:
            add_issue(
                "http_error",
                f"HTTP {status_code}",
                "Server returned an error.",
                "medium",
                8,
                "Fix server errors.",
            )

        if not issues:
            issues.append(
                SecurityIssue(
                    "clean",
                    "No notable issues",
                    "No significant security issues detected.",
                    "low",
                    "Continue monitoring.",
                )
            )

        score = max(0, min(score, 100))

        if score >= 95:
            grade = "A+"
            risk = "Safe"
        elif score >= 90:
            grade = "A"
            risk = "Safe"
        elif score >= 80:
            grade = "B"
            risk = "Low"
        elif score >= 70:
            grade = "C"
            risk = "Medium"
        elif score >= 60:
            grade = "D"
            risk = "High"
        else:
            grade = "F"
            risk = "Critical"

        return SecurityResult(
            security_score=score,
            risk_level=risk,
            grade=grade,
            security_headers=security_headers,
            issues=issues,
            explanations=[i.explanation for i in issues],
        )