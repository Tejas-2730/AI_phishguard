"""Cloudflare-specific data models."""

from dataclasses import dataclass, field
from typing import Optional
from datetime import datetime


@dataclass
class CloudflareZone:
    """Represents a Cloudflare DNS zone."""

    zone_id: str
    name: str
    status: str
    plan: str
    name_servers: list[str] = field(default_factory=list)
    paused: bool = False
    created_at: Optional[str] = None


@dataclass
class CloudflareFirewallRule:
    """Represents a Cloudflare firewall rule."""

    rule_id: str
    zone_id: str
    description: str
    action: str
    expression: str
    status: str
    created_at: Optional[str] = None


@dataclass
class CloudflareDNSRecord:
    """Represents a DNS record in Cloudflare."""

    record_id: str
    zone_id: str
    name: str
    record_type: str
    content: str
    ttl: int = 1
    proxied: bool = False
    created_at: Optional[str] = None


@dataclass
class CloudflareDomainStatus:
    """Result of a domain status check."""

    domain: str
    zone_found: bool
    zone_name: Optional[str] = None
    zone_status: Optional[str] = None
    dns_records: list[CloudflareDNSRecord] = field(default_factory=list)
    firewall_rules: list[CloudflareFirewallRule] = field(default_factory=list)
    blocked: bool = False
    security_level: Optional[str] = None
    ssl_status: Optional[str] = None
