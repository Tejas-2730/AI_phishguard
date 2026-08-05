from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache

import dns.resolver


@dataclass(slots=True)
class DNSResult:
    a_records: list[str] = field(default_factory=list)
    aaaa_records: list[str] = field(default_factory=list)
    mx_records: list[str] = field(default_factory=list)
    ns_records: list[str] = field(default_factory=list)
    txt_records: list[str] = field(default_factory=list)
    cname_records: list[str] = field(default_factory=list)
    status: str = "success"
    message: str = "OK"


from src.services.website_intelligence.cache_manager import CacheManager
import logging

logger = logging.getLogger(__name__)

class DNSService:
    """Resolve standard DNS records for a domain."""

    def lookup(self, domain: str | None) -> DNSResult:
        if not domain:
            return DNSResult()

        try:
            domain = domain.encode("idna").decode("ascii")
        except Exception:
            pass

        cache = CacheManager()
        cached_data = cache.get("dns", domain)
        if cached_data:
            return DNSResult(
                a_records=cached_data.get("a", []),
                aaaa_records=cached_data.get("aaaa", []),
                mx_records=cached_data.get("mx", []),
                ns_records=cached_data.get("ns", []),
                txt_records=cached_data.get("txt", []),
                cname_records=cached_data.get("cname", [])
            )

        resolver = dns.resolver.Resolver()
        resolver.lifetime = 5.0
        resolver.timeout = 5.0

        res = DNSResult(
            a_records=self._resolve_records(resolver, domain, "A"),
            aaaa_records=self._resolve_records(resolver, domain, "AAAA"),
            mx_records=self._resolve_records(resolver, domain, "MX", record_mapper=lambda record: str(record.exchange).rstrip(".")),
            ns_records=self._resolve_records(resolver, domain, "NS", record_mapper=lambda record: str(record.target).rstrip(".")),
            txt_records=self._resolve_records(resolver, domain, "TXT", record_mapper=lambda record: self._truncate_txt(self._join_txt(record.strings))),
            cname_records=self._resolve_records(resolver, domain, "CNAME", record_mapper=lambda record: str(record.target).rstrip(".")),
        )

        try:
            cache.set("dns", domain, {
                "a": res.a_records,
                "aaaa": res.aaaa_records,
                "mx": res.mx_records,
                "ns": res.ns_records,
                "txt": res.txt_records,
                "cname": res.cname_records
            })
        except Exception as e:
            logger.warning("Failed to save DNS to cache: %s", e)

        return res

    def _resolve_records(
        self,
        resolver: dns.resolver.Resolver,
        domain: str,
        record_type: str,
        record_mapper=None,
    ) -> list[str]:
        try:
            answers = resolver.resolve(domain, record_type)
        except Exception:
            return []

        records: list[str] = []
        for record in answers:
            if record_mapper is None:
                records.append(str(record).rstrip("."))
            else:
                records.append(record_mapper(record))
        return records

    @staticmethod
    def _join_txt(parts: tuple[bytes, ...]) -> str:
        return "".join(part.decode("utf-8", errors="ignore") for part in parts).strip()

    @staticmethod
    def _truncate_txt(value: str, limit: int = 120) -> str:
        compact = " ".join(value.split())
        if len(compact) <= limit:
            return compact
        return compact[: limit - 1].rstrip() + "…"