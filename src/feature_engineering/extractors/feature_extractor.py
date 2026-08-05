"""
PhishGuard – Feature Extraction Engine
========================================
Extracts four feature groups from a URL:

  Group A  URL Lexical Features   (offline, <1 ms/URL)
  Group B  WHOIS Domain Features  (network, ~2 s/URL)
  Group C  SSL Certificate        (network, ~1 s/URL)
  Group D  Web Content            (network, ~5 s/URL, disabled by default)

Architecture decisions:
  - Each group is a standalone function (extract_url_features, etc.) so
    researchers can run individual groups in notebooks without the full
    pipeline.
  - Network-bound extractors (WHOIS, SSL, content) use Python's
    concurrent.futures.ThreadPoolExecutor to parallelize across rows.
    ThreadPoolExecutor is chosen over ProcessPoolExecutor because these
    tasks are I/O-bound (waiting on DNS, TLS, HTTP), not CPU-bound.
  - Failed extractions return NaN for each feature of that group rather
    than raising an exception. This lets the pipeline continue on partial
    failures (e.g. WHOIS timeout) and the ML model imputes missing values.
  - URL entropy is Shannon entropy of the character distribution. High
    entropy (>4.5 bits/char) is characteristic of algorithmically-generated
    domain names used in phishing campaigns (DGA domains).

Feature list (33 features total):

URL (14):
  url_length, url_dot_count, url_hyphen_count, url_digit_count,
  url_special_char_count, url_has_at_symbol, url_has_https,
  url_subdomain_count, url_path_depth, url_query_param_count,
  url_has_ip_address, url_has_port, url_length_hostname, url_entropy

WHOIS (4):
  domain_age_days, domain_registration_days_remaining,
  domain_lifetime_days, domain_has_whois

SSL (5):
  ssl_is_valid, ssl_cert_age_days, ssl_days_until_expiry,
  ssl_is_self_signed, ssl_is_wildcard

Content (10, network):
  content_form_count, content_has_login_form, content_hidden_iframe_count,
  content_js_count, content_external_link_count,
  content_has_suspicious_redirect, content_favicon_external,
  content_password_field_count, content_meta_refresh, content_https_token
"""

from __future__ import annotations

import math
import re
import socket
import ssl
import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import date, datetime, timezone
from typing import Any
from urllib.parse import urlparse, parse_qs

import numpy as np
import pandas as pd
from src.services.intelligence_v2.http_client import IntelligenceHttpClient
import whois
from bs4 import BeautifulSoup

from src.utils.config import FeaturesConfig, get_logger

logger = get_logger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_SPECIAL_CHARS = re.compile(r"[!@#$%^&*()+=\[\]{};':\"\\|,<>?/~`]")
_IP_PATTERN = re.compile(
    r"^(?:\d{1,3}\.){3}\d{1,3}$"  # IPv4
    r"|^\[?[0-9a-fA-F:]+\]?$"     # IPv6
)

# ---------------------------------------------------------------------------
# Group A – URL Lexical Features (offline)
# ---------------------------------------------------------------------------

def extract_url_features(url: str) -> dict[str, Any]:
    """
    Extract 14 lexical features from a URL string.
    This function is intentionally pure (no I/O) for speed and testability.
    """
    features: dict[str, Any] = {}
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
        path = parsed.path or ""
        query = parsed.query or ""

        features["url_length"] = len(url)
        features["url_dot_count"] = url.count(".")
        features["url_hyphen_count"] = url.count("-")
        features["url_digit_count"] = sum(c.isdigit() for c in url)
        features["url_special_char_count"] = len(_SPECIAL_CHARS.findall(url))
        features["url_has_at_symbol"] = int("@" in url)
        features["url_has_https"] = int(parsed.scheme == "https")
        # Subdomain count: split hostname on dots; subtract 2 for domain + TLD
        parts = hostname.split(".")
        features["url_subdomain_count"] = max(0, len(parts) - 2)
        features["url_path_depth"] = len([p for p in path.split("/") if p])
        features["url_query_param_count"] = len(parse_qs(query))
        features["url_has_ip_address"] = int(_is_ip(hostname))
        features["url_has_port"] = int(bool(parsed.port))
        features["url_length_hostname"] = len(hostname)
        features["url_entropy"] = _shannon_entropy(url)

    except Exception as exc:
        logger.debug("URL feature extraction failed for %r: %s", url, exc)
        # Fill all features with NaN on failure
        feature_names = [
            "url_length", "url_dot_count", "url_hyphen_count", "url_digit_count",
            "url_special_char_count", "url_has_at_symbol", "url_has_https",
            "url_subdomain_count", "url_path_depth", "url_query_param_count",
            "url_has_ip_address", "url_has_port", "url_length_hostname", "url_entropy",
        ]
        features = {k: np.nan for k in feature_names}

    return features


def _is_ip(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _shannon_entropy(text: str) -> float:
    """Shannon entropy of a string in bits/character."""
    if not text:
        return 0.0
    freq = {}
    for c in text:
        freq[c] = freq.get(c, 0) + 1
    total = len(text)
    return -sum((cnt / total) * math.log2(cnt / total) for cnt in freq.values())


# ---------------------------------------------------------------------------
# Group B – WHOIS Domain Features (network)
# ---------------------------------------------------------------------------

def extract_whois_features(url: str, timeout: int = 10) -> dict[str, Any]:
    """
    Extract 4 WHOIS-based features.

    Returns NaN for all features on any WHOIS lookup failure.
    Common failure modes: domain privacy protection, rate limiting,
    WHOIS server unavailability.
    """
    nan_result: dict[str, Any] = {
        "domain_age_days": np.nan,
        "domain_registration_days_remaining": np.nan,
        "domain_lifetime_days": np.nan,
        "domain_has_whois": 0,
    }

    try:
        hostname = urlparse(url).hostname or ""
        # Strip subdomains to get the registrable domain
        parts = hostname.split(".")
        domain = ".".join(parts[-2:]) if len(parts) >= 2 else hostname

        w = whois.whois(domain)
        if w is None or not w.domain_name:
            return nan_result

        today = date.today()

        # Handle list (some WHOIS servers return lists of dates)
        def _to_date(val: Any) -> date | None:
            if isinstance(val, list):
                val = val[0]
            if isinstance(val, datetime):
                return val.date()
            if isinstance(val, date):
                return val
            return None

        reg_date = _to_date(w.creation_date)
        exp_date = _to_date(w.expiration_date)

        domain_age_days = (today - reg_date).days if reg_date else np.nan
        days_remaining = (exp_date - today).days if exp_date else np.nan
        lifetime_days = (
            (exp_date - reg_date).days if (exp_date and reg_date) else np.nan
        )

        return {
            "domain_age_days": domain_age_days,
            "domain_registration_days_remaining": days_remaining,
            "domain_lifetime_days": lifetime_days,
            "domain_has_whois": 1,
        }

    except Exception as exc:
        logger.debug("WHOIS failed for %r: %s", url, exc)
        return nan_result


# ---------------------------------------------------------------------------
# Group C – SSL Certificate Features (network)
# ---------------------------------------------------------------------------

def extract_ssl_features(url: str, timeout: int = 10) -> dict[str, Any]:
    """
    Extract 5 SSL/TLS certificate features.

    Connects to the host on port 443 and retrieves the certificate using
    Python's ssl module (no external dependencies beyond stdlib).
    """
    nan_result: dict[str, Any] = {
        "ssl_is_valid": np.nan,
        "ssl_cert_age_days": np.nan,
        "ssl_days_until_expiry": np.nan,
        "ssl_is_self_signed": np.nan,
        "ssl_is_wildcard": np.nan,
    }

    try:
        parsed = urlparse(url)
        if parsed.scheme != "https":
            # HTTP URLs cannot have SSL certificates
            return {
                "ssl_is_valid": 0,
                "ssl_cert_age_days": np.nan,
                "ssl_days_until_expiry": np.nan,
                "ssl_is_self_signed": np.nan,
                "ssl_is_wildcard": np.nan,
            }

        hostname = parsed.hostname or ""
        port = parsed.port or 443

        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()

        if not cert:
            return {**nan_result, "ssl_is_valid": 0}

        # Parse not_before and not_after
        def _parse_ssl_date(dt_str: str) -> date:
            return datetime.strptime(dt_str, "%b %d %H:%M:%S %Y %Z").date()

        not_before = _parse_ssl_date(cert["notBefore"])
        not_after = _parse_ssl_date(cert["notAfter"])
        today = date.today()

        cert_age_days = (today - not_before).days
        days_until_expiry = (not_after - today).days
        is_valid = int(not_before <= today <= not_after)

        # Self-signed: issuer == subject
        issuer = dict(x[0] for x in cert.get("issuer", []))
        subject = dict(x[0] for x in cert.get("subject", []))
        is_self_signed = int(
            issuer.get("commonName", "x") == subject.get("commonName", "y")
        )

        # Wildcard: CN starts with '*'
        cn = subject.get("commonName", "")
        is_wildcard = int(cn.startswith("*"))

        return {
            "ssl_is_valid": is_valid,
            "ssl_cert_age_days": cert_age_days,
            "ssl_days_until_expiry": days_until_expiry,
            "ssl_is_self_signed": is_self_signed,
            "ssl_is_wildcard": is_wildcard,
        }

    except Exception as exc:
        logger.debug("SSL extraction failed for %r: %s", url, exc)
        return {**nan_result, "ssl_is_valid": 0}


# ---------------------------------------------------------------------------
# Group D – Web Content Features (network, optional)
# ---------------------------------------------------------------------------

def extract_content_features(url: str, timeout: int = 15) -> dict[str, Any]:
    """
    Fetch the page and extract 10 HTML content features.

    Uses IntelligenceHttpClient for HTTP fetching and BeautifulSoup for parsing.
    Follows up to 3 redirects (redirect_count is a phishing signal).
    """
    nan_result: dict[str, Any] = {
        "content_form_count": np.nan,
        "content_has_login_form": np.nan,
        "content_hidden_iframe_count": np.nan,
        "content_js_count": np.nan,
        "content_external_link_count": np.nan,
        "content_has_suspicious_redirect": np.nan,
        "content_favicon_external": np.nan,
        "content_password_field_count": np.nan,
        "content_meta_refresh": np.nan,
        "content_https_token": np.nan,
    }

    try:
        http_client = IntelligenceHttpClient.get_instance()
        response = http_client.get_sync(
            url,
            timeout=timeout,
            source="feature_extractor",
        )
        if response is None:
            raise RuntimeError("HTTP request returned None")
        if response.status_code >= 400:
            response.raise_for_status()

        soup = BeautifulSoup(response.text, "html.parser")
        parsed = urlparse(url)
        base_domain = parsed.netloc.lower()

        # Forms
        forms = soup.find_all("form")
        has_login = any(
            f.find("input", {"type": "password"}) for f in forms
        )

        # Hidden iframes
        iframes = soup.find_all("iframe")
        hidden_iframes = sum(
            1 for f in iframes
            if f.get("style", "").lower().replace(" ", "").find("display:none") != -1
            or f.get("hidden") is not None
            or (f.get("width") == "0" and f.get("height") == "0")
        )

        # Scripts
        scripts = soup.find_all("script")

        # External links
        links = soup.find_all("a", href=True)
        external_links = sum(
            1 for a in links
            if urlparse(a["href"]).netloc
            and urlparse(a["href"]).netloc.lower() != base_domain
        )

        # Suspicious redirect (meta refresh or JS window.location)
        meta_refresh = soup.find("meta", attrs={"http-equiv": re.compile(r"refresh", re.I)})
        js_redirect = any(
            "window.location" in (s.string or "") for s in scripts
        )
        has_suspicious_redirect = int(bool(meta_refresh) or js_redirect)

        # External favicon
        favicon_tag = soup.find("link", rel=lambda r: r and "icon" in r)
        favicon_external = 0
        if favicon_tag and favicon_tag.get("href"):
            fav_host = urlparse(favicon_tag["href"]).netloc
            if fav_host and fav_host.lower() != base_domain:
                favicon_external = 1

        # Password fields
        pwd_fields = soup.find_all("input", {"type": "password"})

        # HTTPS token in URL path (phishing signal: "/https/...")
        https_token = int("https" in parsed.path.lower() or "https" in parsed.query.lower())

        return {
            "content_form_count": len(forms),
            "content_has_login_form": int(has_login),
            "content_hidden_iframe_count": hidden_iframes,
            "content_js_count": len(scripts),
            "content_external_link_count": external_links,
            "content_has_suspicious_redirect": has_suspicious_redirect,
            "content_favicon_external": favicon_external,
            "content_password_field_count": len(pwd_fields),
            "content_meta_refresh": int(bool(meta_refresh)),
            "content_https_token": https_token,
        }

    except Exception as exc:
        logger.debug("Content extraction failed for %r: %s", url, exc)
        return nan_result


# ---------------------------------------------------------------------------
# FeatureExtractor orchestrator
# ---------------------------------------------------------------------------

class FeatureExtractor:
    """
    Extracts all feature groups for a full DataFrame of URLs.

    Usage:
        extractor = FeatureExtractor(config.features)
        feature_df = extractor.extract(cleaned_df)
    """

    def __init__(self, config: FeaturesConfig) -> None:
        self.config = config

    def extract(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Extract features for all rows in the DataFrame.

        Args:
            df: Must contain at minimum columns: ['url', 'label']

        Returns:
            DataFrame with original columns + all feature columns.
        """
        urls = df["url"].tolist()
        n = len(urls)
        logger.info("Starting feature extraction for %d URLs …", n)

        # --- Group A: URL features (offline, vectorized) ---
        if self.config.url_features:
            logger.info("Extracting URL lexical features …")
            url_feature_rows = [extract_url_features(u) for u in urls]
            url_df = pd.DataFrame(url_feature_rows)
        else:
            url_df = pd.DataFrame()

        # --- Group B: WHOIS features DISABLED ---
        logger.info("Skipping WHOIS features")
        whois_df = pd.DataFrame()

        # --- Group C: SSL features DISABLED ---
        logger.info("Skipping SSL features")
        ssl_df = pd.DataFrame()

        # --- Group D: Content features (optional, parallel network) ---
        if self.config.content_features:
            logger.info("Extracting content features (parallel, %d workers) …", self.config.max_workers)
            content_rows = self._parallel_extract(
                urls,
                extract_content_features,
                timeout=self.config.content_timeout_seconds,
            )
            content_df = pd.DataFrame(content_rows)
        else:
            content_df = pd.DataFrame()

        # --- Combine ---
        parts = [df.reset_index(drop=True)]
        for part_df in [url_df, whois_df, ssl_df, content_df]:
            if not part_df.empty:
                parts.append(part_df)

        result = pd.concat(parts, axis=1)
        logger.info(
            "Feature extraction complete: %d rows × %d columns",
            len(result),
            len(result.columns),
        )
        return result

    def _parallel_extract(
        self,
        urls: list[str],
        fn: Any,
        timeout: int,
    ) -> list[dict[str, Any]]:
        """
        Apply fn(url, timeout=timeout) in parallel using ThreadPoolExecutor.

        Results are returned in the original URL order.
        """
        results: dict[int, dict[str, Any]] = {}

        with ThreadPoolExecutor(max_workers=self.config.max_workers) as executor:
            future_to_idx = {
                executor.submit(fn, url, timeout): idx
                for idx, url in enumerate(urls)
            }
            completed = 0
            for future in as_completed(future_to_idx):
                idx = future_to_idx[future]
                try:
                    results[idx] = future.result()
                except Exception as exc:
                    logger.warning("Parallel extraction error at index %d: %s", idx, exc)
                    results[idx] = {}
                completed += 1
                if completed % 500 == 0:
                    logger.info("  … %d / %d URLs processed", completed, len(urls))

        return [results[i] for i in range(len(urls))]
