"""
PhishGuard AI – TTP Mapping
=============================
Part 7: Map observed behavior to MITRE ATT&CK, CAPEC, CWE, and Kill Chain.

Generates:
  - Observed Techniques
  - Likely Techniques
  - Technique Confidence
  - Evidence Supporting Each Technique
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


class KillChainPhase(str, Enum):
    """Lockheed Martin Cyber Kill Chain phases."""
    RECONNAISSANCE = "reconnaissance"
    WEAPONIZATION = "weaponization"
    DELIVERY = "delivery"
    EXPLOITATION = "exploitation"
    INSTALLATION = "installation"
    COMMAND_AND_CONTROL = "command_and_control"
    ACTIONS_ON_OBJECTIVES = "actions_on_objectives"


@dataclass
class MITRETechnique:
    """A MITRE ATT&CK technique mapping."""
    technique_id: str = ""
    technique_name: str = ""
    tactic: str = ""
    confidence: float = 0.5
    kill_chain_phase: Optional[KillChainPhase] = None
    evidence: List[str] = field(default_factory=list)
    mapping_type: str = "observed"  # observed or likely

    def to_dict(self) -> Dict[str, Any]:
        return {
            "technique_id": self.technique_id,
            "technique_name": self.technique_name,
            "tactic": self.tactic,
            "confidence": round(self.confidence, 3),
            "kill_chain_phase": self.kill_chain_phase.value if self.kill_chain_phase else None,
            "evidence": self.evidence[:5],
            "mapping_type": self.mapping_type,
        }


@dataclass
class TTPReference:
    """A reference to an external TTP framework."""
    framework: str = ""  # MITRE_ATT_CK, CAPEC, CWE
    reference_id: str = ""
    reference_name: str = ""
    mapping_confidence: float = 0.5
    evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "framework": self.framework,
            "reference_id": self.reference_id,
            "reference_name": self.reference_name,
            "mapping_confidence": round(self.mapping_confidence, 3),
            "evidence": self.evidence[:3],
        }


# ── MITRE ATT&CK Technique Database (focused on phishing) ──────────

# Pre-built mapping for common phishing TTPs
PHISHING_TTP_MAP: Dict[str, Dict[str, Any]] = {
    # Reconnaissance
    "T1589.001": {
        "name": "Gather Victim Identity Information: Credentials",
        "tactic": "reconnaissance",
        "kill_chain": KillChainPhase.RECONNAISSANCE,
    },
    "T1598.002": {
        "name": "Phishing for Information: Spearphishing Attachment",
        "tactic": "reconnaissance",
        "kill_chain": KillChainPhase.RECONNAISSANCE,
    },
    # Resource Development
    "T1583.001": {
        "name": "Acquire Infrastructure: Domains",
        "tactic": "resource_development",
        "kill_chain": KillChainPhase.WEAPONIZATION,
    },
    "T1583.003": {
        "name": "Acquire Infrastructure: Virtual Private Server",
        "tactic": "resource_development",
        "kill_chain": KillChainPhase.WEAPONIZATION,
    },
    "T1587.001": {
        "name": "Develop Capabilities: Malware",
        "tactic": "resource_development",
        "kill_chain": KillChainPhase.WEAPONIZATION,
    },
    "T1584.001": {
        "name": "Compromise Infrastructure: Domains",
        "tactic": "resource_development",
        "kill_chain": KillChainPhase.WEAPONIZATION,
    },
    # Initial Access
    "T1566.001": {
        "name": "Phishing: Spearphishing Attachment",
        "tactic": "initial_access",
        "kill_chain": KillChainPhase.DELIVERY,
    },
    "T1566.002": {
        "name": "Phishing: Spearphishing Link",
        "tactic": "initial_access",
        "kill_chain": KillChainPhase.DELIVERY,
    },
    "T1566.003": {
        "name": "Phishing: Spearphishing via Service",
        "tactic": "initial_access",
        "kill_chain": KillChainPhase.DELIVERY,
    },
    # Execution
    "T1204.001": {
        "name": "User Execution: Malicious Link",
        "tactic": "execution",
        "kill_chain": KillChainPhase.EXPLOITATION,
    },
    "T1204.002": {
        "name": "User Execution: Malicious File",
        "tactic": "execution",
        "kill_chain": KillChainPhase.EXPLOITATION,
    },
    # Persistence
    "T1078.001": {
        "name": "Valid Accounts: Default Accounts",
        "tactic": "persistence",
        "kill_chain": KillChainPhase.INSTALLATION,
    },
    # Defense Evasion
    "T1027": {
        "name": "Obfuscated Files or Information",
        "tactic": "defense_evasion",
        "kill_chain": KillChainPhase.INSTALLATION,
    },
    "T1055": {
        "name": "Process Injection",
        "tactic": "defense_evasion",
        "kill_chain": KillChainPhase.INSTALLATION,
    },
    "T1070.004": {
        "name": "Indicator Removal: File Deletion",
        "tactic": "defense_evasion",
        "kill_chain": KillChainPhase.ACTIONS_ON_OBJECTIVES,
    },
    # Credential Access
    "T1056.003": {
        "name": "Input Capture: Web Portal Capture",
        "tactic": "credential_access",
        "kill_chain": KillChainPhase.ACTIONS_ON_OBJECTIVES,
    },
    "T1417": {
        "name": "Input Capture: Credential API Hooking",
        "tactic": "credential_access",
        "kill_chain": KillChainPhase.ACTIONS_ON_OBJECTIVES,
    },
    # Collection
    "T1114": {
        "name": "Email Collection",
        "tactic": "collection",
        "kill_chain": KillChainPhase.ACTIONS_ON_OBJECTIVES,
    },
    "T1119": {
        "name": "Automated Collection",
        "tactic": "collection",
        "kill_chain": KillChainPhase.ACTIONS_ON_OBJECTIVES,
    },
    # Command and Control
    "T1071.001": {
        "name": "Application Layer Protocol: Web Protocols",
        "tactic": "command_and_control",
        "kill_chain": KillChainPhase.COMMAND_AND_CONTROL,
    },
    "T1573.001": {
        "name": "Encrypted Channel: Symmetric Cryptography",
        "tactic": "command_and_control",
        "kill_chain": KillChainPhase.COMMAND_AND_CONTROL,
    },
    # Exfiltration
    "T1041": {
        "name": "Exfiltration Over C2 Channel",
        "tactic": "exfiltration",
        "kill_chain": KillChainPhase.ACTIONS_ON_OBJECTIVES,
    },
    "T1567": {
        "name": "Exfiltration Over Web Service",
        "tactic": "exfiltration",
        "kill_chain": KillChainPhase.ACTIONS_ON_OBJECTIVES,
    },
}

# CAPEC mappings for phishing
CAPEC_MAP: Dict[str, Dict[str, Any]] = {
    "CAPEC-98": {"name": "Phishing", "description": "Social engineering attack to acquire sensitive information"},
    "CAPEC-163": {"name": "Spear Phishing", "description": "Targeted phishing attack"},
    "CAPEC-164": {"name": "Mobile Phishing", "description": "Phishing targeting mobile users"},
    "CAPEC-509": {"name": "Web Site Fingerprinting", "description": "Identifying websites through characteristics"},
}


class TTPMappingEngine:
    """
    Maps observed behavior to TTP frameworks.

    Maps to:
    - MITRE ATT&CK
    - CAPEC
    - CWE
    - Lockheed Martin Cyber Kill Chain

    Every mapping includes:
    - Technique confidence
    - Evidence supporting the mapping
    - Mapping type (observed or likely)
    """

    def __init__(self) -> None:
        self._technique_cache: Dict[str, List[MITRETechnique]] = {}

    def map_scan_to_ttps(
        self,
        collector_results: Dict[str, Any],
        verdict: str = "unknown",
    ) -> List[MITRETechnique]:
        """
        Map a single scan's collector results to MITRE ATT&CK techniques.

        Args:
            collector_results: Collector outputs from the scan.
            verdict: The scan's final verdict.

        Returns:
            List of MITRETechnique objects with confidence and evidence.
        """
        techniques: List[MITRETechnique] = []

        # Extract signals
        whois = collector_results.get("whois", {})
        ssl = collector_results.get("ssl_certificate", {})
        ti = collector_results.get("threat_intel", {})
        http = collector_results.get("http_response", {})
        tech = collector_results.get("technology_detection", {})
        brand = collector_results.get("brand_detection", {})

        # T1566.002: Phishing - Spearphishing Link (if domain is phishing)
        if verdict == "phishing" or verdict == "malicious":
            evidence = ["Domain classified as phishing by ML ensemble"]
            if ti.get("virustotal_malicious", 0) > 0:
                evidence.append(f"Flagged by {ti['virustotal_malicious']} VirusTotal engines")
            if ti.get("gsb_unsafe"):
                evidence.append("Flagged by Google Safe Browsing")
            techniques.append(MITRETechnique(
                technique_id="T1566.002",
                technique_name="Phishing: Spearphishing Link",
                tactic="initial_access",
                confidence=0.85 if verdict == "phishing" else 0.5,
                kill_chain_phase=KillChainPhase.DELIVERY,
                evidence=evidence,
                mapping_type="observed",
            ))

        # T1583.001: Acquire Infrastructure - Domains (new domain)
        age = whois.get("domain_age_days", 365)
        if isinstance(age, (int, float)) and age < 90:
            techniques.append(MITRETechnique(
                technique_id="T1583.001",
                technique_name="Acquire Infrastructure: Domains",
                tactic="resource_development",
                confidence=0.7,
                kill_chain_phase=KillChainPhase.WEAPONIZATION,
                evidence=[f"Domain age: {age} days (less than 90 days old)"],
                mapping_type="observed",
            ))

        # T1056.003: Input Capture - Web Portal Capture (brand impersonation)
        if isinstance(brand, dict) and brand.get("impersonation_detected"):
            techniques.append(MITRETechnique(
                technique_id="T1056.003",
                technique_name="Input Capture: Web Portal Capture",
                tactic="credential_access",
                confidence=0.8,
                kill_chain_phase=KillChainPhase.ACTIONS_ON_OBJECTIVES,
                evidence=[f"Impersonates '{brand.get('target_brand', 'unknown')}' brand"],
                mapping_type="observed",
            ))

        # T1071.001: Web Protocols (hosted website)
        if http.get("status_code"):
            techniques.append(MITRETechnique(
                technique_id="T1071.001",
                technique_name="Application Layer Protocol: Web Protocols",
                tactic="command_and_control",
                confidence=0.5,
                kill_chain_phase=KillChainPhase.COMMAND_AND_CONTROL,
                evidence=[f"Website accessible via HTTP (status {http['status_code']})"],
                mapping_type="likely",
            ))

        # T1204.001: User Execution - Malicious Link
        if verdict == "phishing":
            techniques.append(MITRETechnique(
                technique_id="T1204.001",
                technique_name="User Execution: Malicious Link",
                tactic="execution",
                confidence=0.6,
                kill_chain_phase=KillChainPhase.EXPLOITATION,
                evidence=["Phishing classification implies user interaction with malicious link"],
                mapping_type="likely",
            ))

        # T1027: Obfuscated Files or Information (URL entropy)
        stats = collector_results.get("url_statistics", {})
        if stats.get("entropy", 0) > 4.5:
            techniques.append(MITRETechnique(
                technique_id="T1027",
                technique_name="Obfuscated Files or Information",
                tactic="defense_evasion",
                confidence=0.5,
                evidence=[f"High URL entropy: {stats['entropy']:.2f}"],
                mapping_type="likely",
            ))

        # T1587.001: Develop Capabilities (phishing kit detection)
        scam = collector_results.get("scam_pattern_detection", {})
        if isinstance(scam, dict) and scam.get("is_phishing_kit", False):
            techniques.append(MITRETechnique(
                technique_id="T1587.001",
                technique_name="Develop Capabilities: Malware",
                tactic="resource_development",
                confidence=0.75,
                kill_chain_phase=KillChainPhase.WEAPONIZATION,
                evidence=["Phishing kit signatures detected"],
                mapping_type="observed",
            ))

        # T1417: Credential API Hooking (fake login forms)
        if verdict == "phishing":
            techniques.append(MITRETechnique(
                technique_id="T1417",
                technique_name="Input Capture",
                tactic="credential_access",
                confidence=0.6,
                kill_chain_phase=KillChainPhase.ACTIONS_ON_OBJECTIVES,
                evidence=["Phishing classification suggests credential harvesting"],
                mapping_type="likely",
            ))

        # Assign kill chain phases
        for t in techniques:
            if not t.kill_chain_phase:
                t.kill_chain_phase = self._map_tactic_to_kill_chain(t.tactic)

        return techniques

    def map_to_capec(self, collector_results: Dict[str, Any]) -> List[TTPReference]:
        """Map scan results to CAPEC patterns."""
        references: List[TTPReference] = []
        verdict = "unknown"

        # Check for phishing
        ti = collector_results.get("threat_intel", {})
        brand = collector_results.get("brand_detection", {})

        if ti.get("virustotal_malicious", 0) > 0 or ti.get("gsb_unsafe"):
            references.append(TTPReference(
                framework="CAPEC",
                reference_id="CAPEC-98",
                reference_name="Phishing",
                mapping_confidence=0.8,
                evidence=[f"Blacklisted by threat intel sources"],
            ))

        if isinstance(brand, dict) and brand.get("impersonation_detected"):
            references.append(TTPReference(
                framework="CAPEC",
                reference_id="CAPEC-163",
                reference_name="Spear Phishing",
                mapping_confidence=0.7,
                evidence=[f"Impersonates '{brand.get('target_brand')}'"],
            ))

        return references

    def map_to_kill_chain(self, techniques: List[MITRETechnique]) -> Dict[KillChainPhase, List[str]]:
        """Map techniques to kill chain phases."""
        phases: Dict[KillChainPhase, List[str]] = {}
        for t in techniques:
            if t.kill_chain_phase:
                if t.kill_chain_phase not in phases:
                    phases[t.kill_chain_phase] = []
                phases[t.kill_chain_phase].append(f"{t.technique_id}: {t.technique_name}")
        return phases

    def get_kill_chain_summary(self, techniques: List[MITRETechnique]) -> List[Dict[str, Any]]:
        """Generate a kill chain summary with phase completion."""
        phase_map = self.map_to_kill_chain(techniques)
        all_phases = list(KillChainPhase)
        summary = []

        for phase in all_phases:
            techniques_in_phase = phase_map.get(phase, [])
            summary.append({
                "phase": phase.value,
                "phase_display": phase.value.replace("_", " ").title(),
                "technique_count": len(techniques_in_phase),
                "techniques": techniques_in_phase,
                "is_completed": len(techniques_in_phase) > 0,
            })

        return summary

    @staticmethod
    def _map_tactic_to_kill_chain(tactic: str) -> KillChainPhase:
        """Map MITRE ATT&CK tactic to kill chain phase."""
        mapping = {
            "reconnaissance": KillChainPhase.RECONNAISSANCE,
            "resource_development": KillChainPhase.WEAPONIZATION,
            "initial_access": KillChainPhase.DELIVERY,
            "execution": KillChainPhase.EXPLOITATION,
            "persistence": KillChainPhase.INSTALLATION,
            "defense_evasion": KillChainPhase.INSTALLATION,
            "credential_access": KillChainPhase.ACTIONS_ON_OBJECTIVES,
            "collection": KillChainPhase.ACTIONS_ON_OBJECTIVES,
            "command_and_control": KillChainPhase.COMMAND_AND_CONTROL,
            "exfiltration": KillChainPhase.ACTIONS_ON_OBJECTIVES,
        }
        return mapping.get(tactic, KillChainPhase.ACTIONS_ON_OBJECTIVES)
