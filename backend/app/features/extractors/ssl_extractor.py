"""
PhishGuard – SSL Certificate Feature Extractor
================================================
Extracts 8 TLS/SSL features using Python stdlib (ssl + socket).
No third-party certificate library required.

Architecture decisions:
  - asyncio.open_connection() with ssl=True is used instead of blocking
    ssl.wrap_socket() so the coroutine suspends while waiting for the
    TLS handshake rather than blocking the event loop thread.
  - asyncio.wait_for() enforces a hard timeout (default 5 s) on the
    TLS handshake. Phishing pages on shared hosting often take 2–4 s.
  - cert_age_days < 30 is a strong signal: Let's Encrypt automates free
    certs, so phishing pages get valid certs quickly, but they are typically
    issued just days before the campaign starts.
  - Self-signed detection: compare issuer CN to subject CN. This misses
    cases where the self-signer uses a custom CA name, but captures the
    common "self-signed with own domain name" pattern.
  - Wildcard detection: CN starting with '*.' indicates the cert covers all
    subdomains. While legitimate (*.example.com), it is also commonly used
    in phishing-as-a-service infrastructure where one cert serves many
    sub-campaigns on different subdomains.
  - TLS version string: older TLS versions (TLSv1, TLSv1.1) are a weak
    signal of unmaintained / hastily-deployed infrastructure.
"""

from __future__ import annotations

import asyncio
import ssl
import socket
from datetime import date, datetime
from typing import Any
from urllib.parse import urlparse

from app.features.schemas.feature_schemas import SSLFeatureSchema
from app.core.logging import get_logger

logger = get_logger(__name__)

_SSL_TIMEOUT = 5.0           # seconds
_SSL_RETRY_ATTEMPTS = 2
_SSL_RETRY_BACKOFF = 0.5


class SSLFeatureExtractor:
    """
    Extracts 8 SSL/TLS certificate features asynchronously.

    Usage:
        extractor = SSLFeatureExtractor()
        features = await extractor.extract("https://suspicious-site.xyz")
    """

    async def extract(self, url: str) -> SSLFeatureSchema:
        """
        Inspect the TLS certificate for the URL's hostname.

        Non-HTTPS URLs receive ssl_is_valid=0 and all other fields None.
        """
        parsed = urlparse(url)
        if parsed.scheme != "https":
            return SSLFeatureSchema(
                ssl_is_valid=0,
                ssl_is_self_signed=None,
                ssl_is_wildcard=None,
            )

        hostname = parsed.hostname or ""
        try:
            hostname = hostname.encode("idna").decode("ascii")
        except Exception:
            pass
        port = parsed.port or 443

        for attempt in range(1, _SSL_RETRY_ATTEMPTS + 1):
            try:
                cert_info = await asyncio.wait_for(
                    self._fetch_cert(hostname, port),
                    timeout=_SSL_TIMEOUT,
                )
                return self._build_schema(cert_info)

            except asyncio.TimeoutError:
                logger.debug("[SSL] Timeout (attempt %d) for %s:%d", attempt, hostname, port)
                if attempt < _SSL_RETRY_ATTEMPTS:
                    await asyncio.sleep(_SSL_RETRY_BACKOFF)

            except ssl.SSLCertVerificationError as exc:
                # Invalid cert – still extract what we can with unverified context
                logger.debug("[SSL] Cert verification error for %s: %s", hostname, exc)
                try:
                    cert_info = await asyncio.wait_for(
                        self._fetch_cert(hostname, port, verify=False),
                        timeout=_SSL_TIMEOUT,
                    )
                    schema = self._build_schema(cert_info)
                    # Force ssl_is_valid=0 – cert failed chain validation
                    return schema.model_copy(update={"ssl_is_valid": 0})
                except Exception:
                    pass
                break

            except Exception as exc:
                logger.debug("[SSL] Error (attempt %d) for %s: %s", attempt, hostname, exc)
                if attempt < _SSL_RETRY_ATTEMPTS:
                    await asyncio.sleep(_SSL_RETRY_BACKOFF)

        return SSLFeatureSchema(ssl_is_valid=0)

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    async def _fetch_cert(
        self, hostname: str, port: int, verify: bool = True
    ) -> dict[str, Any]:
        """
        Open an async TLS connection and retrieve the peer certificate.

        Returns a dict with keys matching getpeercert() output plus
        'tls_version' from the negotiated protocol.
        """
        ctx = ssl.create_default_context() if verify else self._unverified_context()

        reader, writer = await asyncio.open_connection(
            hostname, port, ssl=ctx, server_hostname=hostname
        )
        try:
            ssl_obj = writer.get_extra_info("ssl_object")
            cert: dict[str, Any] = ssl_obj.getpeercert() or {}
            cert["_tls_version"] = ssl_obj.version()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

        return cert

    @staticmethod
    def _unverified_context() -> ssl.SSLContext:
        """Create an SSL context that skips certificate chain verification."""
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def _build_schema(self, cert: dict[str, Any]) -> SSLFeatureSchema:
        """Parse raw cert dict (from getpeercert()) into SSLFeatureSchema."""
        if not cert:
            return SSLFeatureSchema(ssl_is_valid=0)

        today = date.today()

        # Parse date strings from the cert (format: "Nov 14 12:00:00 2024 GMT")
        not_before = self._parse_cert_date(cert.get("notBefore", ""))
        not_after = self._parse_cert_date(cert.get("notAfter", ""))

        is_valid: int | None = None
        cert_age_days: float | None = None
        days_until_expiry: float | None = None

        if not_before and not_after:
            is_valid = int(not_before <= today <= not_after)
            cert_age_days = float((today - not_before).days)
            days_until_expiry = float((not_after - today).days)

        # Issuer and subject dictionaries
        issuer = self._flatten_cert_dn(cert.get("issuer", []))
        subject = self._flatten_cert_dn(cert.get("subject", []))

        issuer_cn = issuer.get("commonName", "")
        subject_cn = subject.get("commonName", "")
        issuer_org = issuer.get("organizationName", "")

        # Self-signed: issuer CN == subject CN (simple heuristic)
        is_self_signed = int(
            bool(issuer_cn and subject_cn and issuer_cn == subject_cn)
        )

        # Wildcard: CN starts with '*.'
        is_wildcard = int(subject_cn.startswith("*."))

        tls_version = cert.get("_tls_version")

        return SSLFeatureSchema(
            ssl_is_valid=is_valid if is_valid is not None else 0,
            ssl_cert_age_days=cert_age_days,
            ssl_days_until_expiry=days_until_expiry,
            ssl_issuer=subject_cn[:255] if subject_cn else None,
            ssl_issuer_org=issuer_org[:255] if issuer_org else None,
            ssl_tls_version=str(tls_version)[:20] if tls_version else None,
            ssl_is_self_signed=is_self_signed,
            ssl_is_wildcard=is_wildcard,
        )

    @staticmethod
    def _parse_cert_date(date_str: str) -> date | None:
        """Parse SSL cert date string: 'Nov 14 12:00:00 2024 GMT'"""
        if not date_str:
            return None
        try:
            return datetime.strptime(date_str.strip(), "%b %d %H:%M:%S %Y %Z").date()
        except ValueError:
            return None

    @staticmethod
    def _flatten_cert_dn(dn: list) -> dict[str, str]:
        """
        Convert getpeercert() RDN structure to a flat dict.

        Input: [((commonName, example.com),), ((organizationName, ACME),)]
        Output: {commonName: "example.com", organizationName: "ACME"}
        """
        result: dict[str, str] = {}
        for rdn in dn:
            for attr_type, attr_value in rdn:
                result[attr_type] = attr_value
        return result
