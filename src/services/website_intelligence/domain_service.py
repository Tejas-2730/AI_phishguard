from __future__ import annotations

from dataclasses import dataclass
import ipaddress
from urllib.parse import urlparse

import idna


COMMON_SECOND_LEVEL_SUFFIXES = {
    "ac",
    "co",
    "com",
    "edu",
    "gov",
    "id",
    "mil",
    "net",
    "ne",
    "or",
    "org",
    "sch",
    "go",
}


@dataclass(slots=True)
class DomainResult:
    original_url: str
    protocol: str | None
    domain: str | None
    root_domain: str | None
    subdomain: str | None
    tld: str | None
    port: int | None
    path: str | None
    query_string: str | None
    fragment: str | None
    https_enabled: bool
    unicode_domain: bool
    embedded_ip_address: bool


class DomainService:
    def parse(self, url: str) -> DomainResult:
        parsed = urlparse(url)
        hostname = parsed.hostname.lower() if parsed.hostname else None
        display_hostname = self._display_hostname(hostname)
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        root_domain, subdomain, tld = self._split_domain(hostname)

        embedded_ip_address = False
        if hostname:
            try:
                ipaddress.ip_address(hostname)
                embedded_ip_address = True
            except ValueError:
                embedded_ip_address = False

        unicode_domain = bool(display_hostname and display_hostname != hostname)

        return DomainResult(
            original_url=url,
            protocol=parsed.scheme.lower() or None,
            domain=display_hostname,
            root_domain=self._display_hostname(root_domain),
            subdomain=self._display_hostname(subdomain),
            tld=tld,
            port=port,
            path=parsed.path or None,
            query_string=parsed.query or None,
            fragment=parsed.fragment or None,
            https_enabled=parsed.scheme.lower() == "https",
            unicode_domain=unicode_domain,
            embedded_ip_address=embedded_ip_address,
        )

    def _split_domain(self, hostname: str | None) -> tuple[str | None, str | None, str | None]:
        if not hostname:
            return None, None, None

        try:
            ipaddress.ip_address(hostname)
            return hostname, None, None
        except ValueError:
            pass

        labels = [label for label in hostname.split(".") if label]
        if len(labels) < 2:
            return hostname, None, labels[-1] if labels else None

        if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in COMMON_SECOND_LEVEL_SUFFIXES:
            root_domain = ".".join(labels[-3:])
            subdomain = ".".join(labels[:-3]) or None
            tld = ".".join(labels[-2:])
            return root_domain, subdomain, tld

        root_domain = ".".join(labels[-2:])
        subdomain = ".".join(labels[:-2]) or None
        tld = labels[-1]
        return root_domain, subdomain, tld

    @staticmethod
    def _display_hostname(hostname: str | None) -> str | None:
        if not hostname:
            return None
        try:
            return idna.decode(hostname.encode("ascii")).rstrip(".")
        except Exception:
            return hostname
