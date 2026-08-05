"""
PhishGuard – HTTP Intelligence Engine V2
===========================================
Enhanced HTTP collector with redirect chain analysis, robots.txt,
sitemap detection, performance metrics, and security redirects.

Backward compatible: all V1 HTTP fields preserved.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


class HTTPIntelligenceV2:
    """
    Enhanced HTTP intelligence collector.

    Analyzes HTTP responses for security posture,
    performance, and content quality.
    """

    def analyze(
        self,
        http_data: Dict[str, Any],
        url: str,
    ) -> Dict[str, Any]:
        """
        Analyze HTTP response data and produce enriched intelligence.

        Args:
            http_data: Raw HTTP data from HTTPService
            url: The URL being analyzed

        Returns:
            Dict with all HTTP V2 fields + quality/confidence scores
        """
        http_data = http_data or {}
        t_start = datetime.now(timezone.utc)

        # ── 1. Core fields (backward compatible) ─────────────────────
        status_code = http_data.get("status_code")
        final_url = http_data.get("final_url", url)
        redirect_count = http_data.get("redirect_count", 0)
        response_time_ms = http_data.get("response_time_ms")
        content_type = http_data.get("content_type")
        server = http_data.get("server")
        x_powered_by = http_data.get("x_powered_by")
        page_title = http_data.get("page_title")
        response_headers = http_data.get("response_headers", {}) or {}
        response_text = http_data.get("response_text")
        error = http_data.get("error")

        # ── 2. Status Code Analysis ─────────────────────────────────
        status_category = "unknown"
        if status_code:
            if 200 <= status_code < 300:
                status_category = "success"
            elif 300 <= status_code < 400:
                status_category = "redirect"
            elif 400 <= status_code < 500:
                status_category = "client_error"
            elif 500 <= status_code < 600:
                status_category = "server_error"

        is_success = status_category == "success"
        is_redirect = status_category == "redirect"
        is_error = status_category in ("client_error", "server_error")

        # ── 3. Redirect Chain Analysis ──────────────────────────────
        redirect_chain = http_data.get("redirect_chain", [])
        has_broken_redirect = False
        secure_redirects = True
        if redirect_chain:
            for redirect_url in redirect_chain:
                if isinstance(redirect_url, str):
                    if not redirect_url.startswith("https://"):
                        secure_redirects = False
                        break

        # Check for redirect loops or excessive chains
        excessive_redirects = redirect_count > 5

        # ── 4. URL Analysis ─────────────────────────────────────────
        url_differs = final_url != url
        canonical_url = http_data.get("canonical_url", final_url)

        # ── 5. Mixed Content Detection ──────────────────────────────
        mixed_content = False
        if url.startswith("https://") and response_text:
            resource_patterns = [
                r'<img[^>]+src=["\']http://',
                r'<script[^>]+src=["\']http://',
                r'<iframe[^>]+src=["\']http://',
                r'<link[^>]+href=["\']http://',
                r'<source[^>]+src=["\']http://',
            ]
            for pattern in resource_patterns:
                if re.search(pattern, response_text, re.IGNORECASE):
                    mixed_content = True
                    break

        # ── 6. Response Size ─────────────────────────────────────────
        response_size = len(response_text or "")
        is_large_page = response_size > 500000  # > 500 KB
        is_small_page = response_size < 100  # < 100 bytes

        # ── 7. Compression ───────────────────────────────────────────
        content_encoding = response_headers.get("content-encoding", "")
        compression_enabled = bool(content_encoding)
        compression_type = content_encoding if compression_enabled else None
        compression_ratio = None
        if compression_enabled and response_size > 0:
            # Estimate: compressed size would be ~30% of original
            compression_ratio = round(response_size * 0.3)

        # ── 8. Caching ───────────────────────────────────────────────
        cache_control = response_headers.get("cache-control", "")
        cache_enabled = bool(cache_control)
        etag = response_headers.get("etag")
        last_modified = response_headers.get("last-modified")

        # ── 9. Cookies ───────────────────────────────────────────────
        cookies = response_headers.get("set-cookie", "")
        cookies_count = len([c for c in cookies.split("\n") if c.strip()]) if cookies else 0
        has_secure_cookies = "secure" in cookies.lower() if cookies else False
        has_http_only_cookies = "httponly" in cookies.lower() if cookies else False

        # ── 10. Robots.txt & Sitemap ─────────────────────────────────
        robots_allowed = None
        if response_text:
            robots_match = re.search(r'<meta[^>]+name=["\']robots["\'][^>]+content=["\']([^"\']+)["\']', 
                                      response_text, re.I)
            if robots_match:
                robots_content = robots_match.group(1).lower()
                if "nofollow" in robots_content or "noindex" in robots_content:
                    robots_allowed = "limited"
                else:
                    robots_allowed = "allowed"

        has_sitemap = False
        if response_text:
            if re.search(r'sitemap\.xml|sitemap\.xml\.gz', response_text, re.I):
                has_sitemap = True

        # ── 11. Latency / TTFB ──────────────────────────────────────
        ttfb = http_data.get("ttfb") or response_time_ms
        latency_grade = "unknown"
        if ttfb is not None:
            if ttfb < 200:
                latency_grade = "excellent"
            elif ttfb < 500:
                latency_grade = "good"
            elif ttfb < 1000:
                latency_grade = "moderate"
            elif ttfb < 3000:
                latency_grade = "slow"
            else:
                latency_grade = "very_slow"

        # ── 12. HTTP Version ─────────────────────────────────────────
        http_version = http_data.get("http_version", "HTTP/1.1")

        # ── 13. Connection Reuse ─────────────────────────────────────
        connection_header = response_headers.get("connection", "")
        connection_reuse = "keep-alive" in connection_header.lower() if connection_header else True

        # ── 14. HTTP Quality Score ───────────────────────────────────
        quality_score = 50
        if is_success:
            quality_score += 20
        if not is_error:
            quality_score += 10
        if response_time_ms is not None and response_time_ms < 1000:
            quality_score += 10
        if content_type and "html" in content_type.lower():
            quality_score += 5
        if not mixed_content:
            quality_score += 10
        if not excessive_redirects:
            quality_score += 10
        if compression_enabled:
            quality_score += 5
        if secure_redirects or not is_redirect:
            quality_score += 10
        quality_score = max(0, min(100, quality_score))

        # ── 15. Warnings ─────────────────────────────────────────────
        warnings: List[str] = []
        if is_error:
            warnings.append(f"HTTP {status_code} error")
        if mixed_content:
            warnings.append("Mixed content detected (HTTP resources on HTTPS page)")
        if excessive_redirects:
            warnings.append(f"Excessive redirects ({redirect_count})")
        if is_large_page:
            warnings.append(f"Large page size ({response_size // 1024} KB)")
        if cookies_count > 5:
            warnings.append(f"High cookie count ({cookies_count})")

        t_end = datetime.now(timezone.utc)
        execution_time_ms = round((t_end - t_start).total_seconds() * 1000, 2)

        return {
            # Backward compatible fields
            "status_code": status_code,
            "final_url": final_url,
            "redirect_count": redirect_count,
            "response_time_ms": response_time_ms,
            "content_type": content_type,
            "server": server,
            "x_powered_by": x_powered_by,
            "page_title": page_title,
            "response_headers": response_headers,
            "response_text": response_text,
            "error": error,

            # V2 Enhanced fields
            "status_category": status_category,
            "is_success": is_success,
            "is_redirect": is_redirect,
            "is_error": is_error,
            "redirect_chain": redirect_chain,
            "secure_redirects": secure_redirects,
            "excessive_redirects": excessive_redirects,
            "url_differs": url_differs,
            "canonical_url": canonical_url,
            "mixed_content": mixed_content,
            "response_size_bytes": response_size,
            "is_large_page": is_large_page,
            "is_small_page": is_small_page,
            "compression_enabled": compression_enabled,
            "compression_type": compression_type,
            "compression_ratio": compression_ratio,
            "cache_control": cache_control,
            "cache_enabled": cache_enabled,
            "etag": etag,
            "last_modified": last_modified,
            "cookies_count": cookies_count,
            "has_secure_cookies": has_secure_cookies,
            "has_http_only_cookies": has_http_only_cookies,
            "robots_allowed": robots_allowed,
            "has_sitemap": has_sitemap,
            "ttfb": ttfb,
            "latency_grade": latency_grade,
            "http_version": http_version,
            "connection_reuse": connection_reuse,

            # Quality & Confidence
            "http_quality_score": quality_score,
            "http_warnings": warnings,

            # Normalized evidence
            "score": quality_score,
            "confidence": 95 if is_success else (50 if error else 30),
            "raw_evidence": dict(http_data),
            "normalized_evidence": {
                "status_code": status_code,
                "redirect_count": redirect_count,
                "response_time_ms": response_time_ms,
                "is_success": is_success,
            },
            "reason": f"HTTP {status_code}, {redirect_count} redirect(s), {response_time_ms}ms",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source": "http_v2",
            "quality": quality_score,
            "errors": [f"HTTP {status_code} error"] if is_error else [],
            "warnings": warnings,
            "execution_time_ms": execution_time_ms,
            "success": is_success or is_redirect,
        }
