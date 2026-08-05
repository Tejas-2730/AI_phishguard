"""
PhishGuard AI – Analyst Workbench
===================================
Part 8: Generate investigation-ready intelligence.

Provides:
  - Executive Summary
  - Technical Summary
  - Infrastructure Summary
  - Campaign Summary
  - Threat Actor Summary
  - Attack Timeline
  - Risk Assessment
  - Confidence Assessment
  - Recommended Actions
  - Investigation Priority
  - Evidence Appendix

Human-readable and machine-readable.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.services.global_threat_intelligence.global_intelligence_graph import (
    GlobalIntelligenceGraph,
    GlobalEntityType,
)
from src.services.global_threat_intelligence.threat_actor_model import ThreatActor
from src.services.global_threat_intelligence.attack_lifecycle import AttackLifecycle
from src.services.global_threat_intelligence.ttp_mapping import MITRETechnique, KillChainPhase

logger = logging.getLogger(__name__)


@dataclass
class IntelligenceSummary:
    """A concise intelligence summary for analysts."""
    title: str = ""
    summary_type: str = "general"
    key_findings: List[str] = field(default_factory=list)
    threat_level: str = "unknown"
    confidence: str = "low"
    priority: str = "low"
    timestamp: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "title": self.title,
            "summary_type": self.summary_type,
            "key_findings": self.key_findings[:10],
            "threat_level": self.threat_level,
            "confidence": self.confidence,
            "priority": self.priority,
            "timestamp": self.timestamp,
        }


@dataclass
class InvestigationReport:
    """Complete investigation report for a domain, campaign, or actor."""
    title: str = ""
    investigation_type: str = "domain"
    target: str = ""
    generated_at: str = ""

    # Summaries
    executive_summary: str = ""
    technical_summary: str = ""
    infrastructure_summary: str = ""
    campaign_summary: str = ""
    threat_actor_summary: str = ""

    # Timeline
    attack_timeline: List[Dict[str, Any]] = field(default_factory=list)

    # Assessments
    risk_assessment: Dict[str, Any] = field(default_factory=dict)
    confidence_assessment: Dict[str, Any] = field(default_factory=dict)

    # Actions
    recommended_actions: List[str] = field(default_factory=list)
    investigation_priority: str = "low"

    # Supporting data
    evidence_appendix: List[Dict[str, Any]] = field(default_factory=list)
    ttp_mappings: List[Dict[str, Any]] = field(default_factory=list)
    infrastructure: Dict[str, Any] = field(default_factory=dict)
    key_findings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "title": self.title,
            "investigation_type": self.investigation_type,
            "target": self.target,
            "generated_at": self.generated_at,
            "executive_summary": self.executive_summary,
            "technical_summary": self.technical_summary,
            "infrastructure_summary": self.infrastructure_summary,
            "campaign_summary": self.campaign_summary,
            "threat_actor_summary": self.threat_actor_summary,
            "attack_timeline": self.attack_timeline,
            "risk_assessment": self.risk_assessment,
            "confidence_assessment": self.confidence_assessment,
            "recommended_actions": self.recommended_actions,
            "investigation_priority": self.investigation_priority,
            "key_findings": self.key_findings,
            "ttps": self.ttp_mappings,
            "infrastructure": self.infrastructure,
            "evidence_count": len(self.evidence_appendix),
        }


class AnalystWorkbenchEngine:
    """
    Generates investigation-ready intelligence reports.

    Transforms raw data from all Phases into human-readable
    and machine-readable investigation reports suitable for
    SOC analysts, threat hunters, and decision-makers.
    """

    def __init__(self, global_graph: Optional[GlobalIntelligenceGraph] = None) -> None:
        self.global_graph = global_graph or GlobalIntelligenceGraph()

    def generate_investigation(
        self,
        domain: str,
        collector_results: Dict[str, Any],
        scans: Optional[List[Any]] = None,
        lifecycle: Optional[AttackLifecycle] = None,
        ttps: Optional[List[MITRETechnique]] = None,
        attribution: Optional[Dict[str, Any]] = None,
        actors: Optional[List[ThreatActor]] = None,
    ) -> InvestigationReport:
        """
        Generate a complete investigation report for a domain.

        Args:
            domain: The domain under investigation.
            collector_results: Latest collector outputs.
            scans: Optional historical scans.
            lifecycle: Optional attack lifecycle.
            ttps: Optional MITRE ATT&CK techniques.
            attribution: Optional attribution results.
            actors: Optional threat actors.

        Returns:
            InvestigationReport with all sections.
        """
        now = datetime.now(timezone.utc).isoformat()

        # Determine threat level
        threat_level = self._determine_threat_level(collector_results)

        # Build summaries
        exec_summary = self._build_executive_summary(domain, threat_level, collector_results)
        tech_summary = self._build_technical_summary(domain, collector_results)
        infra_summary = self._build_infrastructure_summary(domain, collector_results)
        campaign_summary = self._build_campaign_summary(domain, collector_results)
        actor_summary = self._build_actor_summary(actors)

        # Attack timeline
        timeline = self._build_timeline(scans, lifecycle)

        # Risk assessment
        risk = self._build_risk_assessment(threat_level, collector_results)

        # Confidence assessment
        confidence = self._build_confidence_assessment(collector_results)

        # Recommended actions
        actions = self._build_recommended_actions(threat_level, collector_results)

        # Priority
        priority = self._determine_priority(threat_level)

        # Key findings
        findings = self._build_key_findings(collector_results)

        # TTPs
        ttp_data = [t.to_dict() for t in ttps] if ttps else []

        # Infrastructure
        infra = self._extract_infrastructure_summary(collector_results)

        return InvestigationReport(
            title=f"Investigation Report: {domain}",
            investigation_type="domain",
            target=domain,
            generated_at=now,
            executive_summary=exec_summary,
            technical_summary=tech_summary,
            infrastructure_summary=infra_summary,
            campaign_summary=campaign_summary,
            threat_actor_summary=actor_summary,
            attack_timeline=timeline,
            risk_assessment=risk,
            confidence_assessment=confidence,
            recommended_actions=actions,
            investigation_priority=priority,
            key_findings=findings,
            ttp_mappings=ttp_data,
            infrastructure=infra,
            evidence_appendix=self._build_evidence_appendix(collector_results),
        )

    def generate_actor_profile(self, actor: ThreatActor) -> InvestigationReport:
        """Generate an investigation report focused on a threat actor."""
        now = datetime.now(timezone.utc).isoformat()
        return InvestigationReport(
            title=f"Threat Actor Profile: {actor.name}",
            investigation_type="threat_actor",
            target=actor.id,
            generated_at=now,
            executive_summary=(
                f"Threat actor '{actor.name}' has been identified through "
                f"infrastructure correlation across {len(actor.observed_domains)} domains "
                f"and {len(actor.observed_ips)} IP addresses. "
                f"Confidence: {actor.confidence:.0%}. Risk rating: {actor.risk_rating}."
            ),
            technical_summary=f"Observed across {len(actor.observed_domains)} domains, {len(actor.observed_ips)} IPs",
            infrastructure_summary=f"Uses {len(actor.observed_registrars)} registrars, {len(actor.observed_certificates)} certificates",
            recommended_actions=[
                f"Monitor all infrastructure associated with {actor.name}",
                "Block known IP ranges and domains",
                "Share indicators with threat intelligence sharing groups",
            ],
            investigation_priority="high" if actor.risk_rating in ("critical", "high") else "medium",
        )

    # ── Internal ────────────────────────────────────────────────────

    def _build_executive_summary(
        self, domain: str, threat_level: str, collector: Dict[str, Any],
    ) -> str:
        whois = collector.get("whois", {})
        ti = collector.get("threat_intel", {})
        age = whois.get("domain_age_days", "unknown")
        vt = ti.get("virustotal_malicious", 0)
        gsb = ti.get("gsb_unsafe", False)

        parts = [f"Domain {domain} is assessed as {threat_level} risk."]
        if age != "unknown":
            parts.append(f"The domain is {age} days old.")
        if vt or gsb:
            parts.append(f"Threat intelligence flags: VirusTotal ({vt}), Google Safe Browsing ({gsb}).")
        return " ".join(parts)

    def _build_technical_summary(self, domain: str, collector: Dict[str, Any]) -> str:
        http = collector.get("http_response", {})
        ssl = collector.get("ssl_certificate", {})
        parts = [f"Technical analysis of {domain}:"]
        if http.get("server"):
            parts.append(f"Server: {http['server']}")
        if ssl.get("certificate_issuer"):
            parts.append(f"SSL: {ssl['certificate_issuer']}")
        if ssl.get("days_remaining") is not None:
            parts.append(f"Certificate expires in {ssl['days_remaining']} days")
        return " | ".join(parts)

    def _build_infrastructure_summary(self, domain: str, collector: Dict[str, Any]) -> str:
        ip_info = collector.get("ip_information", {})
        geo = collector.get("geographic_location", {})
        whois = collector.get("whois", {})

        parts = ["Infrastructure:"]
        if ip_info.get("ipv4"):
            parts.append(f"IP: {', '.join(ip_info['ipv4'][:3])}")
        if geo.get("country"):
            parts.append(f"Country: {geo['country']}")
        if geo.get("asn"):
            parts.append(f"ASN: {geo['asn']}")
        if whois.get("registrar"):
            parts.append(f"Registrar: {whois['registrar']}")
        return " | ".join(parts)

    def _build_campaign_summary(self, domain: str, collector: Dict[str, Any]) -> str:
        ti = collector.get("threat_intel", {})
        threat_count = ti.get("threat_count", 0)
        if threat_count > 0:
            return f"Domain is flagged by {threat_count} threat intelligence sources — possible campaign involvement."
        return "No campaign indicators detected."

    def _build_actor_summary(self, actors: Optional[List[ThreatActor]]) -> str:
        if not actors:
            return "No threat actors associated."
        names = [a.name for a in actors]
        return f"Associated with threat actor(s): {', '.join(names)}"

    def _build_timeline(
        self, scans: Optional[List[Any]], lifecycle: Optional[AttackLifecycle],
    ) -> List[Dict[str, Any]]:
        events = []
        if lifecycle:
            events.extend([e.to_dict() for e in lifecycle.events])
        if scans:
            for s in scans[-10:]:
                ts = s.scan_timestamp.isoformat() if hasattr(s, 'scan_timestamp') else str(datetime.now())
                events.append({"timestamp": ts, "event": "scan", "domain": s.domain if hasattr(s, 'domain') else ""})
        events.sort(key=lambda e: e.get("timestamp", ""))
        return events

    def _build_risk_assessment(self, threat_level: str, collector: Dict[str, Any]) -> Dict[str, Any]:
        ti = collector.get("threat_intel", {})
        return {
            "threat_level": threat_level,
            "virustotal_malicious": ti.get("virustotal_malicious", 0),
            "google_safe_browsing": ti.get("gsb_unsafe", False),
            "risk_score": (0.4 if ti.get("virustotal_malicious", 0) > 0 else 0) +
                          (0.3 if ti.get("gsb_unsafe") else 0),
        }

    def _build_confidence_assessment(self, collector: Dict[str, Any]) -> Dict[str, Any]:
        sources = 0
        if collector.get("whois"):
            sources += 1
        if collector.get("ssl_certificate"):
            sources += 1
        if collector.get("dns_records"):
            sources += 1
        if collector.get("threat_intel"):
            sources += 1
        if collector.get("http_response"):
            sources += 1
        return {
            "data_sources": sources,
            "confidence": "high" if sources >= 4 else ("medium" if sources >= 2 else "low"),
        }

    def _build_recommended_actions(self, threat_level: str, collector: Dict[str, Any]) -> List[str]:
        actions = []
        if threat_level in ("critical", "high"):
            actions.append("BLOCK: Add domain to blocklist immediately")
            actions.append("INVESTIGATE: Full forensic analysis recommended")
            actions.append("NOTIFY: Inform security team and stakeholders")
        if threat_level == "medium":
            actions.append("MONITOR: Closely monitor domain activity")
            actions.append("VERIFY: Check for additional threat indicators")
        else:
            actions.append("OBSERVE: No immediate action required")
        return actions

    def _determine_threat_level(self, collector: Dict[str, Any]) -> str:
        ti = collector.get("threat_intel", {})
        vt = ti.get("virustotal_malicious", 0)
        gsb = ti.get("gsb_unsafe", False)
        if vt >= 3 and gsb:
            return "critical"
        if vt >= 1 or gsb:
            return "high"
        return "low"

    def _determine_priority(self, threat_level: str) -> str:
        mapping = {"critical": "immediate", "high": "high", "medium": "medium", "low": "low"}
        return mapping.get(threat_level, "low")

    def _build_key_findings(self, collector: Dict[str, Any]) -> List[str]:
        findings = []
        ti = collector.get("threat_intel", {})
        brand = collector.get("brand_detection", {})
        whois = collector.get("whois", {})
        ssl = collector.get("ssl_certificate", {})

        if ti.get("virustotal_malicious", 0):
            findings.append(f"Flagged by {ti['virustotal_malicious']} VirusTotal engines")
        if ti.get("gsb_unsafe"):
            findings.append("Flagged by Google Safe Browsing")
        if isinstance(brand, dict) and brand.get("impersonation_detected"):
            findings.append(f"Impersonates '{brand.get('target_brand')}'")
        if isinstance(whois.get("domain_age_days"), (int, float)) and whois["domain_age_days"] < 90:
            findings.append(f"Young domain ({whois['domain_age_days']} days)")
        if not ssl.get("certificate_valid", True):
            findings.append("Invalid SSL certificate")
        return findings

    def _extract_infrastructure_summary(self, collector: Dict[str, Any]) -> Dict[str, Any]:
        ip_info = collector.get("ip_information", {})
        geo = collector.get("geographic_location", {})
        whois = collector.get("whois", {})
        ssl = collector.get("ssl_certificate", {})
        dns = collector.get("dns_records", {})
        return {
            "ip_addresses": ip_info.get("ipv4", [])[:5],
            "country": geo.get("country", "Unknown"),
            "asn": geo.get("asn", "Unknown"),
            "organization": geo.get("organization", "Unknown"),
            "registrar": whois.get("registrar", "Unknown"),
            "domain_age_days": whois.get("domain_age_days", 0),
            "certificate_issuer": ssl.get("certificate_issuer", "Unknown"),
            "name_servers": dns.get("ns", [])[:3],
        }

    def _build_evidence_appendix(self, collector: Dict[str, Any]) -> List[Dict[str, Any]]:
        evidence = []
        for key, value in collector.items():
            if isinstance(value, dict) and value:
                evidence.append({"source": key, "data_type": type(value).__name__, "fields": list(value.keys())[:10]})
        return evidence[:20]
