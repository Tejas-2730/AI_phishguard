"""CrowdStrike-specific data models."""

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class CrowdStrikeHost:
    """Represents a CrowdStrike managed host/device."""

    device_id: str
    hostname: str
    status: str
    platform: str
    os_version: str
    mac_address: Optional[str] = None
    ip_address: Optional[str] = None
    containment_status: str = "normal"
    reduced_functionality_mode: bool = False
    last_seen: Optional[str] = None
    first_seen: Optional[str] = None
    tags: list[str] = field(default_factory=list)


@dataclass
class CrowdStrikeHostStatus:
    """Host containment and health status."""

    device_id: str
    hostname: str
    contained: bool
    status: str
    platform: str
    os_version: str
    last_seen: Optional[str] = None
    reduced_functionality_mode: bool = False
    tags: list[str] = field(default_factory=list)
