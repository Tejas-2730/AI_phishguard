from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

import whois


@dataclass(slots=True)
class WhoisResult:
    registrar: str | None = None
    creation_date: datetime | None = None
    updated_date: datetime | None = None
    expiration_date: datetime | None = None
    domain_age_days: int | None = None
    registrant_country: str | None = None
    status: str = "success"
    message: str = "OK"


from src.services.website_intelligence.cache_manager import CacheManager
import logging

logger = logging.getLogger(__name__)

class WhoisService:
    """Fetch WHOIS metadata for a domain."""

    def lookup(self, domain: str | None) -> WhoisResult:
        if not domain:
            return WhoisResult()

        try:
            domain = domain.encode("idna").decode("ascii")
        except Exception:
            pass

        cache = CacheManager()
        cached_data = cache.get("whois", domain)
        if cached_data:
            try:
                creation_date = datetime.fromisoformat(cached_data["creation_date"]) if cached_data.get("creation_date") else None
                updated_date = datetime.fromisoformat(cached_data["updated_date"]) if cached_data.get("updated_date") else None
                expiration_date = datetime.fromisoformat(cached_data["expiration_date"]) if cached_data.get("expiration_date") else None
                return WhoisResult(
                    registrar=cached_data.get("registrar"),
                    creation_date=creation_date,
                    updated_date=updated_date,
                    expiration_date=expiration_date,
                    domain_age_days=cached_data.get("domain_age_days"),
                    registrant_country=cached_data.get("registrant_country")
                )
            except Exception as e:
                logger.warning("Failed to decode cached WHOIS: %s", e)

        try:
            record = whois.whois(domain)
        except Exception:
            return WhoisResult()

        creation_date = self._first_datetime(record.get("creation_date"))
        updated_date = self._first_datetime(record.get("updated_date"))
        expiration_date = self._first_datetime(record.get("expiration_date"))
        domain_age_days = None
        if creation_date is not None:
            domain_age_days = max((datetime.now(timezone.utc) - creation_date).days, 0)

        res = WhoisResult(
            registrar=self._first_string(record.get("registrar")),
            creation_date=creation_date,
            updated_date=updated_date,
            expiration_date=expiration_date,
            domain_age_days=domain_age_days,
            registrant_country=self._first_string(record.get("country") or record.get("registrant_country")),
        )

        try:
            cache.set("whois", domain, {
                "registrar": res.registrar,
                "creation_date": res.creation_date.isoformat() if res.creation_date else None,
                "updated_date": res.updated_date.isoformat() if res.updated_date else None,
                "expiration_date": res.expiration_date.isoformat() if res.expiration_date else None,
                "domain_age_days": res.domain_age_days,
                "registrant_country": res.registrant_country
            })
        except Exception as e:
            logger.warning("Failed to save WHOIS to cache: %s", e)

        return res

    def _first_datetime(self, value) -> datetime | None:
        if isinstance(value, list):
            for item in value:
                parsed = self._coerce_datetime(item)
                if parsed is not None:
                    return parsed
            return None
        return self._coerce_datetime(value)

    @staticmethod
    def _first_string(value) -> str | None:
        if isinstance(value, list):
            for item in value:
                if item:
                    return str(item)
            return None
        return str(value) if value else None

    @staticmethod
    def _coerce_datetime(value) -> datetime | None:
        if isinstance(value, datetime):
            return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return None