from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import socket
import ssl


@dataclass(slots=True)
class SSLResult:
    issuer: str | None = None
    subject: str | None = None
    issuer_country: str | None = None
    issuer_organization: str | None = None
    issuer_common_name: str | None = None
    subject_country: str | None = None
    subject_organization: str | None = None
    subject_common_name: str | None = None
    valid_from: datetime | None = None
    valid_until: datetime | None = None
    days_remaining: int | None = None
    certificate_valid: bool = False
    tls_version: str | None = None
    invalid_reason: str | None = None
    status: str = "success"
    message: str = "OK"


from src.services.website_intelligence.cache_manager import CacheManager
import logging

logger = logging.getLogger(__name__)

class SSLService:
    """Inspect TLS certificates for a hostname."""

    def inspect(self, hostname: str | None, port: int | None, https_enabled: bool) -> SSLResult:
        if not hostname or not https_enabled:
            return SSLResult(invalid_reason="HTTPS is not enabled for this URL")

        try:
            hostname = hostname.encode("idna").decode("ascii")
        except Exception:
            pass

        cache = CacheManager()
        cache_key = f"{hostname}:{port}"
        cached_data = cache.get("ssl", cache_key)
        if cached_data:
            try:
                valid_from = datetime.fromisoformat(cached_data["valid_from"]) if cached_data.get("valid_from") else None
                valid_until = datetime.fromisoformat(cached_data["valid_until"]) if cached_data.get("valid_until") else None
                return SSLResult(
                    issuer=cached_data.get("issuer"),
                    subject=cached_data.get("subject"),
                    issuer_country=cached_data.get("issuer_country"),
                    issuer_organization=cached_data.get("issuer_organization"),
                    issuer_common_name=cached_data.get("issuer_common_name"),
                    subject_country=cached_data.get("subject_country"),
                    subject_organization=cached_data.get("subject_organization"),
                    subject_common_name=cached_data.get("subject_common_name"),
                    valid_from=valid_from,
                    valid_until=valid_until,
                    days_remaining=cached_data.get("days_remaining"),
                    certificate_valid=cached_data.get("certificate_valid", False),
                    tls_version=cached_data.get("tls_version"),
                    invalid_reason=cached_data.get("invalid_reason")
                )
            except Exception as e:
                logger.warning("Failed to decode cached SSL: %s", e)

        target_port = port or 443
        try:
            context = ssl.create_default_context()
            with socket.create_connection((hostname, target_port), timeout=8) as raw_socket:
                with context.wrap_socket(raw_socket, server_hostname=hostname) as tls_socket:
                    certificate = tls_socket.getpeercert()
                    tls_version = tls_socket.version()

            valid_from = self._parse_cert_time(certificate.get("notBefore"))
            valid_until = self._parse_cert_time(certificate.get("notAfter"))
            days_remaining = None
            if valid_until is not None:
                days_remaining = (valid_until - datetime.now(timezone.utc)).days

            issuer = self._format_dn(certificate.get("issuer"))
            subject = self._format_dn(certificate.get("subject"))
            issuer_parts = self._parse_dn_parts(certificate.get("issuer"))
            subject_parts = self._parse_dn_parts(certificate.get("subject"))

            res = SSLResult(
                issuer=issuer,
                subject=subject,
                issuer_country=issuer_parts.get("countryName"),
                issuer_organization=issuer_parts.get("organizationName"),
                issuer_common_name=issuer_parts.get("commonName"),
                subject_country=subject_parts.get("countryName"),
                subject_organization=subject_parts.get("organizationName"),
                subject_common_name=subject_parts.get("commonName"),
                valid_from=valid_from,
                valid_until=valid_until,
                days_remaining=days_remaining,
                certificate_valid=(days_remaining is None or days_remaining >= 0),
                tls_version=tls_version,
            )
        except Exception as exc:
            res = SSLResult(invalid_reason=str(exc))

        try:
            cache.set("ssl", cache_key, {
                "issuer": res.issuer,
                "subject": res.subject,
                "issuer_country": res.issuer_country,
                "issuer_organization": res.issuer_organization,
                "issuer_common_name": res.issuer_common_name,
                "subject_country": res.subject_country,
                "subject_organization": res.subject_organization,
                "subject_common_name": res.subject_common_name,
                "valid_from": res.valid_from.isoformat() if res.valid_from else None,
                "valid_until": res.valid_until.isoformat() if res.valid_until else None,
                "days_remaining": res.days_remaining,
                "certificate_valid": res.certificate_valid,
                "tls_version": res.tls_version,
                "invalid_reason": res.invalid_reason
            })
        except Exception as e:
            logger.warning("Failed to save SSL to cache: %s", e)

        return res

    @staticmethod
    def _format_dn(parts: tuple[tuple[tuple[str, str], ...], ...] | None) -> str | None:
        if not parts:
            return None
        flattened = [f"{key}={value}" for group in parts for key, value in group]
        return ", ".join(flattened) if flattened else None

    @staticmethod
    def _parse_dn_parts(parts: tuple[tuple[tuple[str, str], ...], ...] | None) -> dict[str, str | None]:
        parsed: dict[str, str | None] = {
            "countryName": None,
            "organizationName": None,
            "commonName": None,
        }
        if not parts:
            return parsed

        for group in parts:
            for key, value in group:
                if key in parsed and not parsed[key]:
                    parsed[key] = value
        return parsed

    @staticmethod
    def _parse_cert_time(value: str | None) -> datetime | None:
        if not value:
            return None
        try:
            return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        except ValueError:
            return None