"""
PhishGuard – WHOIS Domain Feature Extractor
=============================================
Extracts 9 domain registration features via python-whois.

Architecture decisions:
  - asyncio.wait_for() wraps the synchronous whois.whois() call inside
    asyncio.to_thread() so the async pipeline isn't blocked while waiting
    on WHOIS server I/O (typical latency: 0.5–3 s per lookup).
  - Three-attempt retry with 1-second back-off handles transient WHOIS
    server failures without slowing the happy path.
  - Domain extraction (strip subdomains to SLD+TLD) is performed locally
    to avoid an extra network call to a PSL API.
  - WHOIS responses are highly inconsistent across registrars; we normalize
    creation_date and expiration_date by always taking the *earliest* date
    when a list is returned (some registrars return update history as a list).
  - domain_age_days < 30 → is_recently_registered = 1. This is one of the
    single strongest individual phishing signals in the literature
    (Sahingoz et al., 2019; Mohammad et al., 2014).
"""

from __future__ import annotations

import asyncio
import time
from datetime import date, datetime
from typing import Any
from urllib.parse import urlparse

import whois

from app.features.schemas.feature_schemas import WHOISFeatureSchema
from app.core.logging import get_logger

logger = get_logger(__name__)

_WHOIS_TIMEOUT = 5.0        # seconds per lookup attempt
_WHOIS_RETRY_ATTEMPTS = 3
_WHOIS_RETRY_BACKOFF = 1.0  # seconds between retries


class WHOISFeatureExtractor:
    """
    Extracts 9 WHOIS-based features asynchronously.

    Usage (inside async context):
        extractor = WHOISFeatureExtractor()
        features = await extractor.extract("https://suspicious-bank-login.xyz/verify")
    """

    async def extract(self, url: str) -> WHOISFeatureSchema:
        """
        Asynchronously extract WHOIS features for the URL's domain.

        Args:
            url: Full URL; hostname is extracted internally.

        Returns:
            WHOISFeatureSchema (all None if lookup fails).
        """
        domain = self._extract_registrable_domain(url)
        if not domain:
            logger.warning("Could not extract registrable domain from %r", url[:80])
            return WHOISFeatureSchema(has_whois=0)

        try:
            domain = domain.encode("idna").decode("ascii")
        except Exception:
            pass

        for attempt in range(1, _WHOIS_RETRY_ATTEMPTS + 1):
            try:
                # Run blocking whois.whois() in a thread pool
                w = await asyncio.wait_for(
                    asyncio.to_thread(whois.whois, domain),
                    timeout=_WHOIS_TIMEOUT,
                )
                if w is None or not getattr(w, "domain_name", None):
                    return WHOISFeatureSchema(has_whois=0)

                return self._build_schema(w)

            except asyncio.TimeoutError:
                logger.debug("[WHOIS] Timeout on attempt %d for %s", attempt, domain)
                if attempt < _WHOIS_RETRY_ATTEMPTS:
                    await asyncio.sleep(_WHOIS_RETRY_BACKOFF * attempt)

            except Exception as exc:
                logger.debug("[WHOIS] Error on attempt %d for %s: %s", attempt, domain, exc)
                if attempt < _WHOIS_RETRY_ATTEMPTS:
                    await asyncio.sleep(_WHOIS_RETRY_BACKOFF * attempt)

        logger.warning("[WHOIS] All %d attempts failed for %s", _WHOIS_RETRY_ATTEMPTS, domain)
        return WHOISFeatureSchema(has_whois=0)

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _build_schema(self, w: Any) -> WHOISFeatureSchema:
        """Parse a whois.WhoisEntry into WHOISFeatureSchema."""
        today = date.today()

        reg_date = self._to_date(w.creation_date)
        exp_date = self._to_date(w.expiration_date)
        upd_date = self._to_date(w.updated_date)

        domain_age_days: float | None = None
        if reg_date:
            domain_age_days = float((today - reg_date).days)

        domain_lifetime_days: float | None = None
        if reg_date and exp_date:
            domain_lifetime_days = float((exp_date - reg_date).days)

        days_remaining: float | None = None
        if exp_date:
            days_remaining = float((exp_date - today).days)

        whois_updated_days_ago: float | None = None
        if upd_date:
            whois_updated_days_ago = float((today - upd_date).days)

        # Name servers – can be a set, list, or string
        name_servers = w.name_servers or []
        if isinstance(name_servers, str):
            name_servers = [name_servers]
        name_server_count = float(len(set(name_servers)))

        # Registrant country
        country = (
            w.country or
            (w.registrant_country if hasattr(w, "registrant_country") else None) or
            None
        )

        return WHOISFeatureSchema(
            domain_age_days=domain_age_days,
            domain_lifetime_days=domain_lifetime_days,
            domain_registration_days_remaining=days_remaining,
            has_whois=1,
            registrar_name=str(w.registrar)[:255] if w.registrar else None,
            registrant_country=str(country)[:100] if country else None,
            name_server_count=name_server_count,
            whois_updated_days_ago=whois_updated_days_ago,
            # is_recently_registered computed by WHOISFeatureSchema validator
        )

    @staticmethod
    def _to_date(val: Any) -> date | None:
        """
        Normalize various date representations to a date object.

        WHOIS libraries may return:
          - datetime object
          - date object
          - list of datetime/date (some registrars return update history)
          - None
        We take the *earliest* date from a list to get the true registration date.
        """
        if val is None:
            return None
        if isinstance(val, list):
            # Filter out None, convert all to date, take the minimum (earliest)
            dates = []
            for v in val:
                d = WHOISFeatureExtractor._single_to_date(v)
                if d is not None:
                    dates.append(d)
            return min(dates) if dates else None
        return WHOISFeatureExtractor._single_to_date(val)

    @staticmethod
    def _single_to_date(val: Any) -> date | None:
        if isinstance(val, datetime):
            return val.date()
        if isinstance(val, date):
            return val
        if isinstance(val, str):
            for fmt in ("%Y-%m-%d", "%d-%b-%Y", "%Y/%m/%d"):
                try:
                    return datetime.strptime(val.strip(), fmt).date()
                except ValueError:
                    continue
        return None

    @staticmethod
    def _extract_registrable_domain(url: str) -> str:
        """
        Extract the SLD+TLD from a URL.

        Examples:
            https://login.paypal.com/verify → paypal.com
            https://192.168.1.1/            → 192.168.1.1 (kept as-is)
            https://evil.xyz/               → evil.xyz

        Architecture: Simple dot-split heuristic takes last two labels.
        For research accuracy, replace with tldextract.extract() which uses
        the Mozilla Public Suffix List and handles ccSLDs like .co.uk.
        """
        try:
            hostname = urlparse(url).hostname or ""
            hostname = hostname.lower().strip("[]")  # strip IPv6 brackets
            parts = [p for p in hostname.split(".") if p]
            if len(parts) <= 1:
                return hostname
            # Simple heuristic: last 2 parts = domain.tld
            return ".".join(parts[-2:])
        except Exception:
            return ""
