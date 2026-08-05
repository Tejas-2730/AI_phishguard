"""
PhishGuard AI – Attack Lifecycle Engine
=========================================
Part 4: Model attacks as timelines with lifecycle stages.

Stages:
  Domain Registered → DNS Configured → Hosting Activated →
  Certificate Issued → Website Published → Blacklist Appearance →
  Infrastructure Rotation → Campaign Expansion → Takedown →
  Dormancy → Reappearance

Stages are automatically inferred from scan data.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Set
from enum import Enum

logger = logging.getLogger(__name__)


class LifecycleStage(str, Enum):
    """Possible stages in an attack lifecycle."""
    DOMAIN_REGISTERED = "domain_registered"
    DNS_CONFIGURED = "dns_configured"
    HOSTING_ACTIVATED = "hosting_activated"
    CERTIFICATE_ISSUED = "certificate_issued"
    WEBSITE_PUBLISHED = "website_published"
    BLACKLIST_APPEARANCE = "blacklist_appearance"
    INFRASTRUCTURE_ROTATION = "infrastructure_rotation"
    CAMPAIGN_EXPANSION = "campaign_expansion"
    TAKEDOWN = "takedown"
    DORMANCY = "dormancy"
    REAPPEARANCE = "reappearance"
    UNKNOWN = "unknown"


@dataclass
class LifecycleEvent:
    """A single event in the attack lifecycle."""
    stage: LifecycleStage = LifecycleStage.UNKNOWN
    timestamp: str = ""
    confidence: float = 0.5
    evidence: str = ""
    domain: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "stage": self.stage.value,
            "timestamp": self.timestamp,
            "confidence": round(self.confidence, 3),
            "evidence": self.evidence,
            "domain": self.domain,
        }


@dataclass
class AttackLifecycle:
    """Complete attack lifecycle for a domain."""
    domain: str = ""
    events: List[LifecycleEvent] = field(default_factory=list)
    current_stage: LifecycleStage = LifecycleStage.UNKNOWN
    duration_days: float = 0.0
    stage_count: int = 0
    is_active: bool = True
    first_seen: str = ""
    last_seen: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain,
            "events": [e.to_dict() for e in self.events],
            "current_stage": self.current_stage.value,
            "duration_days": round(self.duration_days, 1),
            "stage_count": self.stage_count,
            "is_active": self.is_active,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        }


class AttackLifecycleEngine:
    """
    Models attacks as timelines with lifecycle stages.

    Stages are automatically inferred from scan data and
    historical patterns. The engine tracks progression through
    the attack lifecycle and identifies where each domain is.
    """

    def __init__(self) -> None:
        self._lifecycles: Dict[str, AttackLifecycle] = {}

    def analyze_domain(
        self,
        domain: str,
        scans: List[Any],
        collector_results: Dict[str, Any],
    ) -> AttackLifecycle:
        """
        Analyze the attack lifecycle for a domain based on its scans.

        Args:
            domain: The domain being analyzed.
            scans: Historical scan records for this domain.
            collector_results: Latest collector outputs.

        Returns:
            AttackLifecycle with inferred stages.
        """
        events: List[LifecycleEvent] = []
        now = datetime.now(timezone.utc).isoformat()

        # Sort scans by timestamp
        scans_sorted = sorted(scans, key=lambda s: s.scan_timestamp) if scans else []

        # Infer stages from scans
        whois = collector_results.get("whois", {})
        ssl = collector_results.get("ssl_certificate", {})
        ti = collector_results.get("threat_intel", {})
        http = collector_results.get("http_response", {})
        dns = collector_results.get("dns_records", {})

        # Stage 1: Domain Registered (from WHOIS creation date)
        creation_date = whois.get("creation_date")
        if creation_date:
            events.append(LifecycleEvent(
                stage=LifecycleStage.DOMAIN_REGISTERED,
                timestamp=str(creation_date) if not isinstance(creation_date, str)
                else creation_date,
                confidence=0.9,
                evidence=f"Domain registered: {whois.get('registrar', 'Unknown registrar')}",
                domain=domain,
            ))

        # Stage 2: DNS Configured (from DNS records)
        if dns.get("ns") or dns.get("a") or dns.get("mx"):
            events.append(LifecycleEvent(
                stage=LifecycleStage.DNS_CONFIGURED,
                timestamp=now,
                confidence=0.8,
                evidence=f"DNS configured: {len(dns.get('ns', []))} name servers",
                domain=domain,
            ))

        # Stage 3: Hosting Activated (from IP/ASN data)
        if collector_results.get("ip_information", {}).get("ipv4"):
            events.append(LifecycleEvent(
                stage=LifecycleStage.HOSTING_ACTIVATED,
                timestamp=now,
                confidence=0.8,
                evidence="Hosting activated with resolved IP addresses",
                domain=domain,
            ))

        # Stage 4: Certificate Issued (from SSL data)
        if ssl.get("certificate_issuer"):
            valid_from = ssl.get("valid_from")
            events.append(LifecycleEvent(
                stage=LifecycleStage.CERTIFICATE_ISSUED,
                timestamp=str(valid_from) if valid_from else now,
                confidence=0.85,
                evidence=f"Certificate issued by: {ssl['certificate_issuer']}",
                domain=domain,
            ))

        # Stage 5: Website Published (from HTTP response)
        if http.get("status_code") and 200 <= http.get("status_code", 0) < 400:
            events.append(LifecycleEvent(
                stage=LifecycleStage.WEBSITE_PUBLISHED,
                timestamp=now,
                confidence=0.9,
                evidence=f"Website accessible (HTTP {http['status_code']})",
                domain=domain,
            ))

        # Stage 6: Blacklist Appearance (from threat intel)
        vt_mal = ti.get("virustotal_malicious", 0)
        gsb = ti.get("gsb_unsafe", False)
        if vt_mal or gsb:
            events.append(LifecycleEvent(
                stage=LifecycleStage.BLACKLIST_APPEARANCE,
                timestamp=now,
                confidence=0.85,
                evidence=f"Blacklisted: VT={vt_mal}, GSB={gsb}",
                domain=domain,
            ))

        # Stage 7: Infrastructure Rotation (from scan changes)
        if len(scans_sorted) >= 2:
            changes = self._detect_infrastructure_changes(scans_sorted)
            if changes:
                events.append(LifecycleEvent(
                    stage=LifecycleStage.INFRASTRUCTURE_ROTATION,
                    timestamp=now,
                    confidence=0.7,
                    evidence=f"Infrastructure changed: {', '.join(changes[:3])}",
                    domain=domain,
                ))

        # Stage 8: Campaign Expansion (from campaign detection)
        if ti.get("threat_count", 0) >= 2:
            events.append(LifecycleEvent(
                stage=LifecycleStage.CAMPAIGN_EXPANSION,
                timestamp=now,
                confidence=0.6,
                evidence=f"Multiple threat intel sources flagging domain ({ti.get('threat_count')})",
                domain=domain,
            ))

        # Sort events by timestamp
        events.sort(key=lambda e: e.timestamp)

        # Determine duration
        first_seen = events[0].timestamp if events else now
        last_seen = events[-1].timestamp if events else now

        def _parse_ts(ts: str) -> datetime:
            try:
                return datetime.fromisoformat(ts)
            except (ValueError, TypeError):
                return datetime.now(timezone.utc)

        duration = (_parse_ts(last_seen) - _parse_ts(first_seen)).total_seconds() / 86400.0

        # Current stage
        current = events[-1].stage if events else LifecycleStage.UNKNOWN

        lifecycle = AttackLifecycle(
            domain=domain,
            events=events,
            current_stage=current,
            duration_days=max(0, duration),
            stage_count=len(set(e.stage for e in events)),
            is_active=current not in (LifecycleStage.TAKEDOWN, LifecycleStage.DORMANCY),
            first_seen=first_seen,
            last_seen=last_seen,
        )

        self._lifecycles[domain] = lifecycle
        return lifecycle

    def get_lifecycle(self, domain: str) -> Optional[AttackLifecycle]:
        return self._lifecycles.get(domain)

    def get_active_lifecycles(self) -> List[AttackLifecycle]:
        return [lc for lc in self._lifecycles.values() if lc.is_active]

    def get_all_lifecycles(self) -> List[AttackLifecycle]:
        return list(self._lifecycles.values())

    def estimate_lifecycle_progress(self, domain: str) -> Dict[str, Any]:
        """Estimate how far through the lifecycle a domain is."""
        lifecycle = self._lifecycles.get(domain)
        if not lifecycle or not lifecycle.events:
            return {"domain": domain, "progress": 0, "estimated_stages_remaining": 0}

        all_stages = list(LifecycleStage)
        completed_stages = set(e.stage for e in lifecycle.events)
        progress = len(completed_stages) / max(len(all_stages), 1)
        remaining = len(all_stages) - len(completed_stages)

        return {
            "domain": domain,
            "progress": round(progress, 3),
            "completed_stages": len(completed_stages),
            "total_stages": len(all_stages),
            "estimated_stages_remaining": max(0, remaining),
            "current_stage": lifecycle.current_stage.value,
        }

    def detect_dormancy(self, domain: str, days_since_last_seen: int = 90) -> bool:
        """Detect if a domain has become dormant."""
        lifecycle = self._lifecycles.get(domain)
        if not lifecycle or not lifecycle.last_seen:
            return False
        try:
            last = datetime.fromisoformat(lifecycle.last_seen)
            return (datetime.now(timezone.utc) - last).days > days_since_last_seen
        except (ValueError, TypeError):
            return False

    @staticmethod
    def _detect_infrastructure_changes(scans: List[Any]) -> List[str]:
        """Detect changes in infrastructure between scans."""
        changes = []
        if len(scans) < 2:
            return changes
        latest = scans[-1].collector_results if hasattr(scans[-1], 'collector_results') else {}
        previous = scans[-2].collector_results if hasattr(scans[-2], 'collector_results') else {}

        # Check IP changes
        prev_ips = set(previous.get("ip_information", {}).get("ipv4", []))
        curr_ips = set(latest.get("ip_information", {}).get("ipv4", []))
        if prev_ips and curr_ips and prev_ips != curr_ips:
            changes.append("ip_address")

        # Check registrar changes
        prev_reg = previous.get("whois", {}).get("registrar", "")
        curr_reg = latest.get("whois", {}).get("registrar", "")
        if prev_reg and curr_reg and prev_reg != curr_reg:
            changes.append("registrar")

        # Check cert changes
        prev_cert = previous.get("ssl_certificate", {}).get("certificate_issuer", "")
        curr_cert = latest.get("ssl_certificate", {}).get("certificate_issuer", "")
        if prev_cert and curr_cert and prev_cert != curr_cert:
            changes.append("certificate")

        return changes
