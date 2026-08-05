"""VirusTotal-specific data models for threat intelligence."""

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class VirusTotalAnalysis:
    """Result of a VirusTotal analysis."""

    resource: str
    resource_type: str  # url, domain, ip, hash
    malicious: int = 0
    suspicious: int = 0
    undetected: int = 0
    harmless: int = 0
    total_vendors: int = 0
    scan_date: Optional[str] = None
    permalink: Optional[str] = None
    reputation_score: float = 0.0
    categories: list[str] = field(default_factory=list)
    vendors_analysis: dict[str, dict] = field(default_factory=dict)
    last_analysis_stats: dict[str, int] = field(default_factory=dict)

    @property
    def is_malicious(self) -> bool:
        """Check if this analysis indicates malicious content."""
        return self.malicious > 0


@dataclass
class VirusTotalDomainReport:
    """Complete domain intelligence report."""

    domain: str
    malicious: int = 0
    suspicious: int = 0
    undetected: int = 0
    harmless: int = 0
    categories: list[str] = field(default_factory=list)
    subdomains: list[str] = field(default_factory=list)
    resolutions: list[dict] = field(default_factory=list)
    detected_urls: list[dict] = field(default_factory=list)
    detected_downloaded_files: list[dict] = field(default_factory=list)
    whois: Optional[str] = None
    reputation_score: float = 0.0
    threat_score: str = "unknown"
    is_malicious: bool = False
    vendors_analysis: dict[str, dict] = field(default_factory=dict)


@dataclass
class VirusTotalIPReport:
    """IP address intelligence report."""

    ip_address: str
    malicious: int = 0
    suspicious: int = 0
    undetected: int = 0
    harmless: int = 0
    country: Optional[str] = None
    asn: Optional[str] = None
    detected_urls: list[dict] = field(default_factory=list)
    detected_downloaded_files: list[dict] = field(default_factory=list)
    resolutions: list[dict] = field(default_factory=list)
    reputation_score: float = 0.0
    is_malicious: bool = False
