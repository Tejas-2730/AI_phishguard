"""
PhishGuard – URL Feature Extractor
=====================================
Extracts 22 lexical, structural, and statistical features from a raw URL string.

This module is intentionally pure (zero network I/O) so it:
  - Runs synchronously without blocking the async event loop
  - Completes in < 1 ms per URL
  - Is trivially testable with plain string inputs
  - Can process millions of URLs for dataset construction without threading

Feature engineering decisions:
  url_entropy:  Shannon entropy in bits/character. DGA-generated phishing
                domains typically show entropy > 4.0 bits/char due to their
                pseudo-random character sequences (vs natural English domains).

  digit_ratio:  Phishing URLs often embed IP octets or random sequences in
                the path/query, boosting the digit ratio above 0.15.

  at_symbol_count: The '@' in a URL causes browsers to treat everything before
                it as credentials, so "http://paypal.com@evil.com" navigates to
                evil.com. Presence of '@' is a near-certain phishing signal.

  has_ip_address: Legitimate sites almost never use raw IP addresses as hostnames.
                  ipaddress.ip_address() handles both IPv4 and IPv6.

  subdomain_count: Phishing kits sometimes chain subdomains:
                   paypal.com.secure.verify.xyz. We count dots in the hostname
                   minus 1 for domain.tld = number of subdomain levels.
"""

from __future__ import annotations

import ipaddress
import math
import re
from urllib.parse import parse_qs, urlparse

from app.features.schemas.feature_schemas import URLFeatureSchema
from app.core.logging import get_logger

logger = get_logger(__name__)

# Pre-compiled patterns for speed (applied to thousands of URLs per minute)
_SPECIAL_CHARS_PATTERN = re.compile(r'[!$&\'()*+,;=\[\]{}|\\^`<>]')
_DIGIT_PATTERN = re.compile(r'\d')
_ALPHA_PATTERN = re.compile(r'[a-zA-Z]')


def normalize_url(url: str) -> str:
    """
    Ensure the URL is normalized by prepending https:// if it lacks a scheme.
    """
    url_str = url.strip()
    if not url_str.lower().startswith(("http://", "https://")):
        url_str = "https://" + url_str
    return url_str


class URLFeatureExtractor:
    """
    Extracts 22 offline lexical, structural, and statistical features.

    Usage:
        extractor = URLFeatureExtractor()
        features = extractor.extract("https://paypal.verify-login.com/secure?id=123")
    """

    def extract(self, url: str) -> URLFeatureSchema:
        """
        Extract all URL features.

        Args:
            url: Raw URL string (already normalized by the pipeline).

        Returns:
            URLFeatureSchema with all fields populated (or None on parse failure).
        """
        try:
            url = normalize_url(url)
            parsed = urlparse(url)
            hostname = (parsed.hostname or "").lower()
            path = parsed.path or ""
            query = parsed.query or ""
            fragment = parsed.fragment or ""

            domain_label = self._domain_label(hostname)
            brand_sim, brand_dist, brand_in = self._brand_similarity(domain_label, hostname)
            return URLFeatureSchema(
                # --- Lengths ---
                url_length=float(len(url)),
                hostname_length=float(len(hostname)),
                path_length=float(len(path)),
                query_length=float(len(query)),
                fragment_length=float(len(fragment)),

                # --- Character counts ---
                dot_count=float(url.count(".")),
                hyphen_count=float(url.count("-")),
                underscore_count=float(url.count("_")),
                slash_count=float(url.count("/")),
                question_mark_count=float(url.count("?")),
                equal_sign_count=float(url.count("=")),
                percent_sign_count=float(url.count("%")),
                ampersand_count=float(url.count("&")),
                at_symbol_count=float(url.count("@")),

                # --- Structural ---
                has_https=int(parsed.scheme == "https"),
                has_port=int(parsed.port is not None),
                has_ip_address=int(self._is_ip_address(hostname)),
                subdomain_count=float(self._count_subdomains(hostname)),
                path_depth=float(len([p for p in path.split("/") if p])),
                query_param_count=float(len(parse_qs(query))),

                # --- Statistical ---
                url_entropy=self._shannon_entropy(url),
                digit_ratio=self._digit_ratio(url),

                # --- Phase 2 advanced features (see module docstring) ---
                domain_entropy=self._shannon_entropy(domain_label),
                suspicious_keyword_count=float(self._suspicious_keyword_count(url)),
                tld_risk_score=float(self._tld_risk_score(hostname)),
                has_unicode=int(self._has_unicode(hostname)),
                has_punycode=int("xn--" in hostname),
                homograph_risk=int(self._homograph_risk(hostname)),
                special_char_ratio=self._special_char_ratio(url),
                digit_ratio_hostname=self._digit_ratio(hostname),
                brand_similarity_max=brand_sim,
                brand_edit_distance_min=float(brand_dist),
                brand_in_hostname=int(brand_in),
                https_in_hostname=int("https" in hostname),
                special_char_count=float(len(_SPECIAL_CHARS_PATTERN.findall(url))),
                login_keyword_count=float(self._login_keyword_count(url)),
                phishing_keyword_count=float(self._phishing_keyword_count(url)),
                brand_keyword_count=float(self._brand_keyword_count(url)),
            )

        except Exception as exc:
            logger.warning("URL feature extraction failed for %r: %s", url[:80], exc)
            return URLFeatureSchema()   # all None – will be imputed by ML pipeline

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _is_ip_address(hostname: str) -> bool:
        """Return True if the hostname is a numeric IP address (v4 or v6)."""
        if not hostname:
            return False
        # Strip surrounding brackets for IPv6 literal (e.g. [::1])
        host = hostname.strip("[]")
        try:
            ipaddress.ip_address(host)
            return True
        except ValueError:
            return False

    @staticmethod
    def _count_subdomains(hostname: str) -> int:
        """
        Count subdomain levels.

        Examples:
            example.com          → 0
            www.example.com      → 1
            login.secure.xyz.com → 2
        """
        if not hostname:
            return 0
        parts = hostname.split(".")
        # domain.tld has 2 parts → 0 subdomains
        return max(0, len(parts) - 2)

    @staticmethod
    def _shannon_entropy(text: str) -> float:
        """
        Shannon entropy H(X) = -Σ p(x) log₂ p(x)

        Range: 0 (single repeated character) to log₂(|alphabet|) ≈ 6.6 for URLs.
        Typical values:
          Legitimate:  3.0 – 4.0 bits/char  (e.g. "https://www.google.com/search")
          Phishing DGA: 4.2 – 5.2 bits/char  (e.g. "http://xvqz8k2m.ru/payload")
        """
        if not text:
            return 0.0
        freq: dict[str, int] = {}
        for ch in text:
            freq[ch] = freq.get(ch, 0) + 1
        total = len(text)
        return -sum((c / total) * math.log2(c / total) for c in freq.values())

    @staticmethod
    def _digit_ratio(text: str) -> float:
        """Proportion of characters that are digits (0–9)."""
        if not text:
            return 0.0
        return len(_DIGIT_PATTERN.findall(text)) / len(text)

    # ------------------------------------------------------------------
    # Phase 2 advanced features
    # ------------------------------------------------------------------

    @staticmethod
    def _domain_label(hostname: str) -> str:
        """Extract the registrable domain label (second-level domain).

        e.g. ``login.paypal.com`` → ``paypal``; ``secure.example.co.uk`` → ``example``.
        Falls back to the full hostname when it cannot be split.
        """
        host = (hostname or "").strip("[]").lower()
        if not host:
            return ""
        parts = [p for p in host.split(".") if p]
        if len(parts) <= 2:
            return parts[0] if parts else ""
        # crude ccSLD handling for common two-part TLDs
        if len(parts) >= 3 and parts[-2] in {"co", "com", "org", "net", "gov", "ac", "edu"} and len(parts[-1]) == 2:
            return parts[-3]
        return parts[-2]

    @staticmethod
    def _shannon_entropy(text: str) -> float:
        """Shannon entropy H(X) = -Σ p(x) log₂ p(x) (shared with url_entropy)."""
        if not text:
            return 0.0
        freq: dict[str, int] = {}
        for ch in text:
            freq[ch] = freq.get(ch, 0) + 1
        total = len(text)
        return -sum((c / total) * math.log2(c / total) for c in freq.values())

    _SUSPICIOUS_KEYWORDS: tuple[str, ...] = (
        "login", "verify", "secure", "account", "update", "confirm", "signin",
        "webscr", "password", "wallet", "credential", "billing", "unlock",
        "suspended", "alert", "recover", "bonus", "prize", "lottery", "free",
        "gift", "invoice", "refund", "banking", "customer", "support",
        "verification", "security", "limited", "restricted", "action-required",
    )

    def _suspicious_keyword_count(self, url: str) -> int:
        """Count phishing-indicative keywords in the URL (case-insensitive)."""
        lowered = url.lower()
        return sum(1 for kw in self._SUSPICIOUS_KEYWORDS if kw in lowered)

    _LOGIN_KEYWORDS: tuple[str, ...] = (
        "login", "signin", "secure", "webscr", "verify", "password", "wallet", "credential", "billing", "unlock"
    )

    _PHISHING_KEYWORDS: tuple[str, ...] = (
        "update", "suspended", "alert", "recover", "bonus", "prize", "lottery", "free", "gift", "invoice", "refund", "banking", "customer", "support", "verification", "security", "limited", "restricted", "action-required"
    )

    def _login_keyword_count(self, url: str) -> int:
        """Count login-related keywords in the URL (case-insensitive)."""
        lowered = url.lower()
        return sum(1 for kw in self._LOGIN_KEYWORDS if kw in lowered)

    def _phishing_keyword_count(self, url: str) -> int:
        """Count phishing-related keywords in the URL (case-insensitive)."""
        lowered = url.lower()
        return sum(1 for kw in self._PHISHING_KEYWORDS if kw in lowered)

    def _brand_keyword_count(self, url: str) -> int:
        """Count brand names in the URL (case-insensitive)."""
        lowered = url.lower()
        return sum(1 for brand in self._TOP_BRANDS if brand in lowered)

    _RISKY_TLDS: frozenset[str] = frozenset({
        # free / throwaway TLDs heavily abused by phishing kits
        "tk", "ml", "ga", "cf", "gq", "xyz", "top", "club", "work", "click",
        "link", "icu", "online", "site", "live", "buzz", "loan", "win", "bid",
        "zip", "mov", "su", "cc", "info", "biz", "stream", "download", "country",
        "kim", "party", "review", "trade", "men", "accountant", "science",
        "racing", "date", "website", "space", "store", "shop", "vip", "pw",
        # high-abuse country TLDs
        "cn", "ru", "tk", "ml", "cf", "ga", "gq", "in", "co",
    })

    def _tld_risk_score(self, hostname: str) -> float:
        """Return 1.0 if the hostname's TLD is on the high-risk list."""
        parts = (hostname or "").split(".")
        if len(parts) < 2:
            return 0.0
        return 1.0 if parts[-1].lower() in self._RISKY_TLDS else 0.0

    @staticmethod
    def _has_unicode(hostname: str) -> bool:
        """True if the hostname contains non-ASCII characters."""
        return any(ord(ch) > 127 for ch in hostname or "")

    # Lookalike / mixed-script characters commonly used in homograph attacks
    _HOMOGRAPH_CHARS: frozenset[str] = frozenset(
        # Cyrillic letters that visually mimic Latin
        "авекмнорстух"
        # Greek letters that mimic Latin
        "αβϲεηικμνορτυχ"
        # Full-width Latin lookalikes
        "ａｂｃｄｅｆｇｈｉｊｋｌｍｎｏｐｑｒｓｔｕｖｗｘｙｚ"
    )

    @staticmethod
    def _homograph_risk(hostname: str) -> bool:
        """True if the hostname mixes scripts or contains lookalike chars."""
        host = hostname or ""
        if not host or host.startswith("xn--"):
            return host.startswith("xn--")
        has_latin = any("a" <= ch.lower() <= "z" for ch in host)
        has_lookalike = any(ch in URLFeatureExtractor._HOMOGRAPH_CHARS for ch in host)
        return bool(has_lookalike and has_latin) or bool(
            has_lookalike and any(ord(ch) > 127 for ch in host)
        )

    @staticmethod
    def _special_char_ratio(url: str) -> float:
        """Ratio of special characters to total URL length."""
        if not url:
            return 0.0
        specials = len(_SPECIAL_CHARS_PATTERN.findall(url))
        return round(specials / len(url), 4)

    _TOP_BRANDS: tuple[str, ...] = (
        "paypal", "amazon", "apple", "google", "microsoft", "netflix",
        "facebook", "instagram", "twitter", "chase", "wellsfargo",
        "bankofamerica", "linkedin", "dropbox", "ebay", "whatsapp",
        "telegram", "coinbase", "binance", "outlook", "adobe", "dhl",
        "fedex", "usps", "ups", "irs", "appleid", "icloud",
    )

    @staticmethod
    def _levenshtein(a: str, b: str) -> int:
        """Iterative Levenshtein edit distance (optimised: keeps two rows)."""
        if not a:
            return len(b)
        if not b:
            return len(a)
        if len(a) > len(b):
            a, b = b, a
        prev = list(range(len(b) + 1))
        for i, ca in enumerate(a, 1):
            curr = [i]
            for j, cb in enumerate(b, 1):
                cost = 0 if ca == cb else 1
                curr.append(min(
                    prev[j] + 1,        # deletion
                    curr[j - 1] + 1,    # insertion
                    prev[j - 1] + cost, # substitution
                ))
            prev = curr
        return prev[-1]

    def _brand_similarity(self, domain_label: str, hostname: str = "") -> tuple[float, int, bool]:
        """
        Compare the registrable domain label against top consumer brands.

        Candidates compared per brand: the full label, its first hyphen-segment
        (typosquats like ``paypa1-secure``), and hostname tokens.

        Returns:
            (max_similarity, min_edit_distance, brand_token_in_hostname)
            similarity = 1 - normalized edit distance (0..1)
        """
        label = (domain_label or "").lower()
        candidates = [label]
        if label:
            candidates.append(label.split("-")[0])
        tokens: list[str] = []
        for seg in (hostname or "").lower().split("."):
            tokens.extend(seg.split("-"))
        tokens = [t for t in tokens if t]
        candidates = list(dict.fromkeys(c for c in candidates if c))

        max_sim = 0.0
        min_dist = 99
        in_host = False
        for brand in self._TOP_BRANDS:
            for cand in candidates:
                dist = self._levenshtein(cand, brand)
                if dist < min_dist:
                    min_dist = dist
                sim = 1.0 - (dist / max(len(cand), len(brand), 1))
                if sim > max_sim:
                    max_sim = sim
            for token in tokens:
                if brand == token or (len(brand) >= 5 and brand in token):
                    in_host = True
        return round(max_sim, 4), min_dist, in_host
