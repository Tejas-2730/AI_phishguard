from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import socket


@dataclass(slots=True)
class IPResult:
    ipv4: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)
    reverse_dns: str | None = None
    hostname: str | None = None


class IPService:
    def resolve(self, hostname: str | None) -> IPResult:
        if not hostname:
            return IPResult()

        addresses = self._resolve_addresses(hostname)
        ipv4 = [address for address in addresses if self._is_ipv4(address)]
        ipv6 = [address for address in addresses if self._is_ipv6(address)]
        reverse_dns = self._reverse_lookup(addresses[0] if addresses else None)

        return IPResult(
            ipv4=ipv4,
            ipv6=ipv6,
            reverse_dns=reverse_dns,
            hostname=hostname,
        )

    def _resolve_addresses(self, hostname: str) -> list[str]:
        try:
            infos = socket.getaddrinfo(hostname, None)
        except Exception:
            return []

        resolved: list[str] = []
        for info in infos:
            address = info[4][0]
            if address not in resolved:
                resolved.append(address)
        return resolved

    @staticmethod
    def _reverse_lookup(ip_address: str | None) -> str | None:
        if not ip_address:
            return None
        try:
            hostname, _, _ = socket.gethostbyaddr(ip_address)
            return hostname
        except Exception:
            return None

    @staticmethod
    def _is_ipv4(value: str) -> bool:
        try:
            return isinstance(ipaddress.ip_address(value), ipaddress.IPv4Address)
        except ValueError:
            return False

    @staticmethod
    def _is_ipv6(value: str) -> bool:
        try:
            return isinstance(ipaddress.ip_address(value), ipaddress.IPv6Address)
        except ValueError:
            return False
