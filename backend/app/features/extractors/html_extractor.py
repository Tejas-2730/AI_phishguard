"""
PhishGuard – HTML Content Feature Extractor
=============================================
Fetches the URL and extracts 11 structural and semantic HTML features
using BeautifulSoup.

Architecture decisions:
  - httpx (async) is used instead of requests (sync) so page fetching
    doesn't block the event loop. httpx.AsyncClient is re-used across
    multiple calls via dependency injection to enable connection pooling.
  - max_redirects=3 prevents infinite redirect chains (common in phishing
    kits) while still following legitimate CDN redirects.
  - verify=False is intentional: phishing pages frequently use self-signed
    or expired certificates. We want the HTML regardless of cert validity
    (SSL validity is already captured by SSLFeatureExtractor).
  - Content is truncated at 512 KB before parsing. Malicious pages sometimes
    serve extremely large HTML documents to slow analysis tools.
  - Suspicious keyword matching uses a pre-compiled set for O(1) lookups.
    Keywords are case-insensitive tokens extracted from the visible text and
    title. Both full-phrase ("password reset") and single-token patterns are
    checked.

Suspicious keyword list (research-grounded):
  Based on Mohammad et al. (2014) IEEE, Table III – "suspicious words in
  phishing pages" combined with Khonji et al. (2013) survey:
    login, verify, secure, update account, banking, password reset,
    confirm, account suspended, unusual activity, sign in, verification
"""

from __future__ import annotations

import asyncio
import re
from urllib.parse import urlparse

import httpx
from bs4 import BeautifulSoup, Tag

from app.features.schemas.feature_schemas import HTMLFeatureSchema
from app.core.logging import get_logger

logger = get_logger(__name__)

_MAX_CONTENT_BYTES = 512 * 1024   # 512 KB
_FETCH_TIMEOUT = 5.0              # seconds (hard budget: < 2 s for parsing)
_MAX_REDIRECTS = 3

# Suspicious keywords – case-insensitive token search in visible text
_SUSPICIOUS_KEYWORDS: frozenset[str] = frozenset({
    "login", "verify", "secure", "update account", "banking",
    "password reset", "confirm", "account suspended", "unusual activity",
    "sign in", "verification", "authenticate", "credential",
    "credit card", "social security", "ssn", "account locked",
    "enter your", "validate your", "update your information",
    "limited access", "temporary suspension",
})


class HTMLFeatureExtractor:
    """
    Fetches and parses the target page to extract 11 content features.

    Usage:
        async with httpx.AsyncClient() as client:
            extractor = HTMLFeatureExtractor(client)
            features = await extractor.extract("https://phishing-site.xyz")
    """

    def __init__(self, client: httpx.AsyncClient | None = None) -> None:
        self._client = client
        self._owns_client = client is None

    async def extract(self, url: str) -> HTMLFeatureSchema:
        """
        Fetch the page and extract 11 HTML content features.

        Args:
            url: The URL to analyze.

        Returns:
            HTMLFeatureSchema (all None if fetch fails).
        """
        client = self._client or httpx.AsyncClient(
            verify=False,
            follow_redirects=True,
            max_redirects=_MAX_REDIRECTS,
            timeout=httpx.Timeout(_FETCH_TIMEOUT),
            headers={
                "User-Agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/120.0.0.0 Safari/537.36"
                )
            },
        )

        try:
            response = await client.get(url)
            # Accept any 2xx or 3xx status (redirect content may be meaningful)
            content = response.content[:_MAX_CONTENT_BYTES]
            html = content.decode("utf-8", errors="replace")
            return self._parse_html(html, url)

        except httpx.TooManyRedirects:
            logger.debug("[HTML] Too many redirects for %s", url[:80])
            return HTMLFeatureSchema(has_suspicious_redirect=1)

        except Exception as exc:
            logger.debug("[HTML] Fetch failed for %s: %s", url[:80], exc)
            return HTMLFeatureSchema()

        finally:
            if self._owns_client and client is not None:
                await client.aclose()

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _parse_html(self, html: str, url: str) -> HTMLFeatureSchema:
        """Parse raw HTML string into HTMLFeatureSchema."""
        soup = BeautifulSoup(html, "html.parser")
        parsed = urlparse(url)
        base_domain = (parsed.netloc or "").lower()

        # --- Forms ---
        forms = soup.find_all("form")
        form_count = len(forms)
        password_field_count = len(soup.find_all("input", {"type": "password"}))
        has_login_form = int(
            any(f.find("input", {"type": "password"}) for f in forms)
            or bool(soup.find("input", {"type": "password"}))
        )

        # --- Hidden inputs and iframes ---
        hidden_inputs = soup.find_all("input", {"type": "hidden"})
        hidden_input_count = len(hidden_inputs)
        hidden_iframes = self._count_hidden_iframes(soup)

        # --- Links ---
        all_links = soup.find_all("a", href=True)
        external_links = 0
        internal_links = 0
        for a in all_links:
            href = a.get("href", "")
            link_host = urlparse(href).netloc.lower()
            if not link_host or link_host == base_domain:
                internal_links += 1
            else:
                external_links += 1

        # --- Scripts ---
        scripts = soup.find_all("script")
        script_count = len(scripts)

        # --- Meta refresh ---
        meta_refresh_tag = soup.find(
            "meta", attrs={"http-equiv": re.compile(r"^refresh$", re.IGNORECASE)}
        )
        has_meta_refresh = int(bool(meta_refresh_tag))

        # --- Suspicious redirect (JS window.location or meta refresh) ---
        js_redirect = any(
            "window.location" in (s.string or "") for s in scripts if s.string
        )
        has_suspicious_redirect = int(bool(has_meta_refresh) or js_redirect)

        # --- Suspicious keywords in visible text ---
        visible_text = soup.get_text(" ", strip=True).lower()
        title_text = (soup.title.string or "").lower() if soup.title else ""
        combined_text = visible_text + " " + title_text
        has_suspicious_keywords = int(
            any(kw in combined_text for kw in _SUSPICIOUS_KEYWORDS)
        )

        return HTMLFeatureSchema(
            form_count=float(form_count),
            has_login_form=has_login_form,
            password_field_count=float(password_field_count),
            hidden_input_count=float(hidden_input_count),
            hidden_iframe_count=float(hidden_iframes),
            external_link_count=float(external_links),
            internal_link_count=float(internal_links),
            script_count=float(script_count),
            has_meta_refresh=has_meta_refresh,
            has_suspicious_redirect=has_suspicious_redirect,
            has_suspicious_keywords=has_suspicious_keywords,
        )

    @staticmethod
    def _count_hidden_iframes(soup: BeautifulSoup) -> int:
        """
        Count iframes that are visually hidden via CSS or zero dimensions.

        Phishing kits use hidden iframes to:
          - Load credential-harvesting forms from remote servers
          - Perform clickjacking attacks
          - Execute drive-by download scripts invisibly
        """
        count = 0
        for iframe in soup.find_all("iframe"):
            if not isinstance(iframe, Tag):
                continue
            style = iframe.get("style", "").lower().replace(" ", "")
            is_hidden = (
                "display:none" in style
                or "visibility:hidden" in style
                or iframe.get("hidden") is not None
                or (iframe.get("width") in ("0", "0px"))
                or (iframe.get("height") in ("0", "0px"))
                or iframe.get("type") == "hidden"
            )
            if is_hidden:
                count += 1
        return count
