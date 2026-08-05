"""Microsoft Defender-specific data models."""

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class DefenderDevice:
    """Represents a Microsoft Defender managed device."""

    device_id: str
    device_name: str
    os_platform: str
    os_version: str
    health_status: str
    risk_score: str
    exposure_level: str
    ip_addresses: list[str] = field(default_factory=list)
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    tags: list[str] = field(default_factory=list)
    isolation_status: str = "notIsolated"
    onboarding_status: str = "onboarded"


@dataclass
class DefenderAlert:
    """Represents a Microsoft Defender alert."""

    alert_id: str
    title: str
    description: str
    severity: str
    status: str
    category: str
    created_time: str
    last_update_time: str
    device_id: Optional[str] = None
    device_name: Optional[str] = None
    evidence: list[dict] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)


@dataclass
class DefenderDeviceInfo:
    """Comprehensive device information from Defender."""

    device_id: str
    device_name: str
    os_platform: str
    os_version: str
    health_status: str
    risk_score: str
    exposure_level: str
    ip_addresses: list[str] = field(default_factory=list)
    isolation_status: str = "notIsolated"
    onboarding_status: str = "onboarded"
    last_seen: Optional[str] = None
    total_alerts: int = 0
    critical_alerts: int = 0
