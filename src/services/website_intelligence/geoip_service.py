from __future__ import annotations

from dataclasses import fields
from dataclasses import dataclass
from typing import Any

from src.services.intelligence_v2.http_client import IntelligenceHttpClient


@dataclass(slots=True)
class GeoLocationResult:
    country: str | None = None
    country_code: str | None = None
    region: str | None = None
    city: str | None = None
    latitude: float | None = None
    longitude: float | None = None
    timezone: str | None = None
    isp: str | None = None
    organization: str | None = None
    asn: str | None = None


class GeoIPService:
    """Resolve IP geolocation using a free public GeoIP endpoint."""

    _providers = (
        ("https://ipapi.co/{ip}/json/", "ipapi"),
        ("https://ipwho.is/{ip}", "ipwhois"),
        ("https://freeipapi.com/api/json/{ip}", "freeipapi"),
    )

    def __init__(self) -> None:
        self._http = IntelligenceHttpClient.get_instance()

    def lookup(self, ip_address: str | None) -> GeoLocationResult:
        if not ip_address:
            return GeoLocationResult()

        for endpoint, provider in self._providers:
            payload = self._fetch_payload(endpoint.format(ip=ip_address))
            normalized = self._normalize_payload(payload, provider)
            if any(getattr(normalized, field.name) is not None for field in fields(normalized)):
                return normalized

        return GeoLocationResult()

    def _fetch_payload(self, url: str) -> dict[str, Any]:
        try:
            data = self._http.get_json_sync(url, timeout=8, source="geoip")
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _normalize_payload(self, payload: dict[str, Any], provider: str) -> GeoLocationResult:
        if provider == "ipwhois":
            isp = payload.get("connection", {}).get("isp") if isinstance(payload.get("connection"), dict) else None
            organization = payload.get("connection", {}).get("org") if isinstance(payload.get("connection"), dict) else None
            asn = payload.get("connection", {}).get("asn") if isinstance(payload.get("connection"), dict) else None
            return GeoLocationResult(
                country=payload.get("country"),
                country_code=payload.get("country_code"),
                region=payload.get("region"),
                city=payload.get("city"),
                latitude=payload.get("latitude"),
                longitude=payload.get("longitude"),
                timezone=payload.get("timezone_id") or payload.get("timezone"),
                isp=isp,
                organization=organization,
                asn=str(asn) if asn is not None else None,
            )

        if provider == "freeipapi":
            return GeoLocationResult(
                country=payload.get("countryName") or payload.get("country"),
                country_code=payload.get("countryCode"),
                region=payload.get("regionName") or payload.get("region"),
                city=payload.get("cityName") or payload.get("city"),
                latitude=payload.get("latitude"),
                longitude=payload.get("longitude"),
                timezone=payload.get("timeZone") or payload.get("timezone"),
                isp=payload.get("isp"),
                organization=payload.get("organization") or payload.get("org"),
                asn=str(payload.get("asn")) if payload.get("asn") is not None else None,
            )

        return GeoLocationResult(
            country=payload.get("country_name") or payload.get("country"),
            country_code=payload.get("country_code"),
            region=payload.get("region") or payload.get("region_code"),
            city=payload.get("city"),
            latitude=payload.get("latitude"),
            longitude=payload.get("longitude"),
            timezone=payload.get("timezone"),
            isp=payload.get("org") or payload.get("isp"),
            organization=payload.get("org") or payload.get("organization"),
            asn=str(payload.get("asn")) if payload.get("asn") is not None else None,
        )