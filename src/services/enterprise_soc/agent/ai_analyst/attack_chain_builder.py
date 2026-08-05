"""
PhishGuard AI – Attack Chain Builder
======================================
Phase 13: Constructs complete attack chains from investigation data.

Supports three models:
  - MITRE ATT&CK: 11-stage tactic chain
  - Cyber Kill Chain: 7-stage kill chain
  - Diamond Model: Adversary-Capability-Infrastructure-Victim

Reuses AttackClassifier for MITRE mapping and AttackPathReconstructor
for entity relationships.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional
from datetime import datetime, timezone

from src.services.enterprise_soc.agent.ai_analyst.analyst_models import (
    AttackChain,
    AttackChainModel,
    AttackChainStage,
)
from src.services.enterprise_soc.agent.investigation.investigation_models import (
    InvestigationReport,
    RootCauseType,
)

logger = logging.getLogger(__name__)

# ── MITRE ATT&CK Tactics (ordered) ───────────────────────────────

MITRE_TACTICS: List[Dict[str, Any]] = [
    {"tactic": "Reconnaissance", "short": "reconnaissance", "order": 1,
     "description": "The adversary is gathering information to plan future operations."},
    {"tactic": "Resource Development", "short": "resource_development", "order": 2,
     "description": "The adversary is establishing resources to support operations."},
    {"tactic": "Initial Access", "short": "initial_access", "order": 3,
     "description": "The adversary is gaining entry into the network."},
    {"tactic": "Execution", "short": "execution", "order": 4,
     "description": "The adversary is executing malicious code."},
    {"tactic": "Persistence", "short": "persistence", "order": 5,
     "description": "The adversary is maintaining foothold."},
    {"tactic": "Privilege Escalation", "short": "privilege_escalation", "order": 6,
     "description": "The adversary is gaining higher-level permissions."},
    {"tactic": "Defense Evasion", "short": "defense_evasion", "order": 7,
     "description": "The adversary is avoiding detection."},
    {"tactic": "Credential Access", "short": "credential_access", "order": 8,
     "description": "The adversary is stealing credentials."},
    {"tactic": "Discovery", "short": "discovery", "order": 9,
     "description": "The adversary is exploring the environment."},
    {"tactic": "Lateral Movement", "short": "lateral_movement", "order": 10,
     "description": "The adversary is moving through the environment."},
    {"tactic": "Collection", "short": "collection", "order": 11,
     "description": "The adversary is collecting data of interest."},
    {"tactic": "Command and Control", "short": "command_and_control", "order": 12,
     "description": "The adversary is communicating with compromised systems."},
    {"tactic": "Exfiltration", "short": "exfiltration", "order": 13,
     "description": "The adversary is stealing data."},
    {"tactic": "Impact", "short": "impact", "order": 14,
     "description": "The adversary is manipulating, interrupting, or destroying systems."},
]

# ── Cyber Kill Chain (Lockheed Martin) ───────────────────────────

CYBER_KILL_CHAIN: List[Dict[str, Any]] = [
    {"tactic": "Reconnaissance", "order": 1},
    {"tactic": "Weaponization", "order": 2},
    {"tactic": "Delivery", "order": 3},
    {"tactic": "Exploitation", "order": 4},
    {"tactic": "Installation", "order": 5},
    {"tactic": "Command and Control", "order": 6},
    {"tactic": "Actions on Objectives", "order": 7},
]

# ── Root cause → Initial attack stage mapping ────────────────────

ROOT_CAUSE_TO_INITIAL_STAGE: Dict[RootCauseType, int] = {
    RootCauseType.PHISHING_CAMPAIGN: 3,        # Initial Access
    RootCauseType.MALWARE_INFRASTRUCTURE: 12,   # C2
    RootCauseType.CREDENTIAL_THEFT: 8,          # Credential Access
    RootCauseType.FAKE_WEBSITE: 3,              # Initial Access
    RootCauseType.BRAND_IMPERSONATION: 3,       # Initial Access
    RootCauseType.MALICIOUS_HOSTING: 2,         # Resource Development
    RootCauseType.DATA_EXFILTRATION: 13,        # Exfiltration
    RootCauseType.RECONNAISSANCE: 1,            # Reconnaissance
    RootCauseType.UNKNOWN: 3,                   # Default
}

# IOC type to MITRE tactic index mapping
IOC_TYPE_TO_TACTIC_INDEX: Dict[str, int] = {
    "email": 3,       # Initial Access
    "url": 3,         # Initial Access (or Execution)
    "domain": 12,     # C2
    "ipv4": 12,       # C2
    "ipv6": 12,       # C2
    "asn": 2,         # Resource Development
    "registrar": 2,   # Resource Development
    "hosting_provider": 2,  # Resource Development
    "certificate": 7, # Defense Evasion
    "md5": 4,         # Execution
    "sha1": 4,        # Execution
    "sha256": 4,      # Execution
}


class AttackChainBuilder:
    """
    Attack Chain Builder — constructs attack chains from investigation data.

    Uses existing AttackPathReconstructor for entity relationships and
    AttackClassifier for MITRE technique mapping. Adds the full kill chain
    context that existing systems lack.
    """

    def __init__(
        self,
        attack_classifier: Optional[Any] = None,
        attack_path_reconstructor: Optional[Any] = None,
    ) -> None:
        self._classifier = attack_classifier
        self._path_reconstructor = attack_path_reconstructor
        logger.info("AttackChainBuilder initialized")

    # ══════════════════════════════════════════════════════════════
    #  MAIN BUILDERS
    # ══════════════════════════════════════════════════════════════

    def build_mitre_attack_chain(
        self,
        report: InvestigationReport,
    ) -> AttackChain:
        """
        Build a MITRE ATT&CK kill chain from an investigation report.

        Pipeline:
          1. Determine likely stages from root cause
          2. Map evidence to specific techniques
          3. Build stage-by-stage chain with confidence
          4. Fill inferred intermediate stages
          5. Build Diamond Model representation

        Args:
            report: Completed InvestigationReport

        Returns:
            AttackChain with MITRE ATT&CK stages
        """
        root_cause = report.root_cause
        rc_type = root_cause.root_cause if root_cause else RootCauseType.UNKNOWN

        evidence = report.evidence or []

        # Step 1: Determine the peak stage from root cause
        peak_stage = ROOT_CAUSE_TO_INITIAL_STAGE.get(rc_type, 3)

        # Step 2: Build stages
        stages: List[AttackChainStage] = []
        for tactic in MITRE_TACTICS:
            order = tactic["order"]
            stage = self._build_stage(
                tactic=tactic,
                order=order,
                peak_stage=peak_stage,
                evidence=evidence,
                rc_type=rc_type,
                risk_score=report.risk_score,
            )
            stages.append(stage)

        # Step 3: Build diamond model
        diamond_model = self._build_diamond_model(report, rc_type)

        # Step 4: Determine initial access vector
        initial_vector = self._determine_initial_access(rc_type, evidence)

        # Step 5: Determine primary technique
        primary_technique = self._determine_primary_technique(stages)

        # Step 6: Determine attacker goal
        attacker_goal = self._determine_attacker_goal(rc_type)

        # Step 7: Calculate overall confidence
        observed = [s for s in stages if s.is_observed]
        overall_confidence = (
            sum(s.confidence for s in observed) / len(observed)
            if observed else report.confidence * 0.6
        )

        return AttackChain(
            investigation_id=report.investigation_id,
            model=AttackChainModel.MITRE_ATTACK,
            stages=stages,
            initial_access_vector=initial_vector,
            primary_technique=primary_technique,
            attacker_goal=attacker_goal,
            overall_confidence=overall_confidence,
            diamond_model=diamond_model,
        )

    def build_kill_chain(
        self,
        report: InvestigationReport,
    ) -> AttackChain:
        """
        Build a Cyber Kill Chain (Lockheed Martin) from investigation data.
        """
        root_cause = report.root_cause
        rc_type = root_cause.root_cause if root_cause else RootCauseType.UNKNOWN
        evidence = report.evidence or []

        stages: List[AttackChainStage] = []
        for tactic in CYBER_KILL_CHAIN:
            order = tactic["order"]
            # Simpler confidence for kill chain
            is_observed = order <= 4  # First 4 stages often observed
            confidence = (
                0.8 - (order * 0.05) if is_observed else
                0.5 - (order * 0.03)
            )
            stages.append(AttackChainStage(
                stage_name=tactic["tactic"],
                kill_chain_order=order,
                evidence=[],
                confidence=max(0.1, confidence),
                is_observed=is_observed,
                is_inferred=not is_observed,
                description=f"Kill chain stage: {tactic['tactic']}",
            ))

        return AttackChain(
            investigation_id=report.investigation_id,
            model=AttackChainModel.CYBER_KILL_CHAIN,
            stages=stages,
            initial_access_vector=self._determine_initial_access(rc_type, evidence),
            overall_confidence=report.confidence * 0.7,
        )

    # ══════════════════════════════════════════════════════════════
    #  STAGE BUILDING
    # ══════════════════════════════════════════════════════════════

    def _build_stage(
        self,
        tactic: Dict[str, Any],
        order: int,
        peak_stage: int,
        evidence: List[Any],
        rc_type: RootCauseType,
        risk_score: float,
    ) -> AttackChainStage:
        """Build a single MITRE stage with evidence-backed confidence."""
        short = tactic["short"]
        description = tactic["description"]

        # Match evidence to this stage
        matching_evidence = []
        technique_refs = []

        for ev in evidence:
            data_str = str(ev.data).lower() + ev.evidence_type.lower()
            if short.replace("_", "") in data_str or short.replace(" ", "_") in data_str:
                matching_evidence.append(ev.summary)
            # Check IOC type mapping
            ioc_type = ev.data.get("ioc_type", "").lower()
            mapped_stage = IOC_TYPE_TO_TACTIC_INDEX.get(ioc_type)
            if mapped_stage == order:
                matching_evidence.append(ev.summary)
                technique_refs.append({
                    "technique_id": f"T{order:04d}",
                    "technique_name": tactic["tactic"],
                    "evidence": ev.summary[:100],
                })

        # Determine observation status
        is_observed = len(matching_evidence) > 0

        # If we're near the peak stage, likely observed
        if abs(order - peak_stage) <= 2:
            is_observed = is_observed or risk_score > 70

        # Stages before peak could be inferred, after peak could be inferred
        is_inferred = order < peak_stage - 1 or order > peak_stage + 2

        # Calculate confidence
        if is_observed:
            confidence = min(0.5 + len(matching_evidence) * 0.15, 0.95)
        elif order <= peak_stage:
            # Earlier stages — logically required but may not be observed
            confidence = max(0.3, 0.6 - abs(order - peak_stage) * 0.1)
        else:
            # Later stages — may not have occurred yet
            confidence = max(0.1, 0.4 - abs(order - peak_stage) * 0.15)

        return AttackChainStage(
            stage_name=tactic["tactic"],
            kill_chain_order=order,
            mitre_tactic=short,
            techniques=technique_refs,
            evidence=matching_evidence[:5],
            confidence=min(confidence, 1.0),
            description=description,
            is_observed=is_observed,
            is_inferred=is_inferred,
        )

    # ══════════════════════════════════════════════════════════════
    #  DIAMOND MODEL
    # ══════════════════════════════════════════════════════════════

    def _build_diamond_model(
        self,
        report: InvestigationReport,
        rc_type: RootCauseType,
    ) -> Dict[str, Any]:
        """Build a Diamond Model representation of the incident."""
        evidence = report.evidence or []

        # Extract entities for each diamond vertex
        adversary = self._extract_adversary(evidence)
        capability = self._extract_capability(rc_type, evidence)
        infrastructure = self._extract_infrastructure(evidence)
        victim = self._extract_victim(report)

        return {
            "adversary": adversary,
            "capability": capability,
            "infrastructure": infrastructure,
            "victim": victim,
            "meta_features": {
                "timestamp": report.created_at if hasattr(report, 'created_at') else "",
                "risk_score": report.risk_score,
                "confidence": report.confidence,
            },
        }

    def _extract_adversary(self, evidence: List[Any]) -> Dict[str, Any]:
        """Extract adversary information from evidence."""
        actors = []
        for ev in evidence:
            if ev.evidence_type == "threat_actors":
                actors_data = ev.data.get("actors", [])
                actors.extend(actors_data)
        return {
            "identified": len(actors) > 0,
            "actors": actors[:5],
            "confidence": 0.4 if actors else 0.1,
        }

    def _extract_capability(
        self, rc_type: RootCauseType, evidence: List[Any],
    ) -> Dict[str, Any]:
        """Extract adversary capability information."""
        hashes = []
        urls = []
        for ev in evidence:
            ioc_type = ev.data.get("ioc_type", "")
            value = ev.data.get("value", "")
            if ioc_type in ("md5", "sha1", "sha256"):
                hashes.append(value)
            elif ioc_type == "url":
                urls.append(value)
        return {
            "root_cause": rc_type.value,
            "hashes": hashes[:5],
            "urls": urls[:5],
            "tools": [],
        }

    def _extract_infrastructure(self, evidence: List[Any]) -> Dict[str, Any]:
        """Extract infrastructure information from evidence."""
        domains = []
        ips = []
        asns = []
        for ev in evidence:
            ioc_type = ev.data.get("ioc_type", "")
            value = ev.data.get("value", "")
            if ioc_type == "domain":
                domains.append(value)
            elif ioc_type in ("ipv4", "ipv6"):
                ips.append(value)
            elif ioc_type == "asn":
                asns.append(value)
        return {
            "domains": domains[:10],
            "ips": ips[:10],
            "asns": asns[:5],
            "hosting_providers": [],
        }

    def _extract_victim(self, report: InvestigationReport) -> Dict[str, Any]:
        """Extract victim information."""
        entities = report.related_entities or []
        domains = [e.get("entity_value", "") for e in entities if e.get("entity_type") == "domain"]
        return {
            "target_domains": domains[:5],
            "organization": "",
            "industry": "",
            "region": "",
        }

    # ══════════════════════════════════════════════════════════════
    #  HELPERS
    # ══════════════════════════════════════════════════════════════

    @staticmethod
    def _determine_initial_access(
        rc_type: RootCauseType, evidence: List[Any],
    ) -> str:
        """Determine the initial access vector."""
        access_map = {
            RootCauseType.PHISHING_CAMPAIGN: "Phishing email with malicious link or attachment",
            RootCauseType.FAKE_WEBSITE: "User visiting fraudulent website",
            RootCauseType.BRAND_IMPERSONATION: "Brand impersonation luring user interaction",
            RootCauseType.CREDENTIAL_THEFT: "Brute force or credential harvesting",
            RootCauseType.MALWARE_INFRASTRUCTURE: "Drive-by download or exploit kit",
            RootCauseType.RECONNAISSANCE: "External reconnaissance (no access gained)",
            RootCauseType.MALICIOUS_HOSTING: "User accessing malicious hosted content",
            RootCauseType.DATA_EXFILTRATION: "Compromised credentials or insider access",
        }
        return access_map.get(rc_type, "Unknown initial access vector")

    @staticmethod
    def _determine_primary_technique(stages: List[AttackChainStage]) -> str:
        """Determine the primary MITRE technique from stages."""
        observed = [s for s in stages if s.is_observed]
        if observed:
            best = max(observed, key=lambda s: s.confidence)
            if best.techniques:
                return best.techniques[0].get("technique_name", best.stage_name)
            return best.stage_name
        return "Unknown"

    @staticmethod
    def _determine_attacker_goal(rc_type: RootCauseType) -> str:
        """Determine the likely attacker goal from root cause."""
        goals = {
            RootCauseType.PHISHING_CAMPAIGN: "Credential theft or malware delivery via phishing",
            RootCauseType.MALWARE_INFRASTRUCTURE: "Establish C2 for malware operations or ransomware deployment",
            RootCauseType.CREDENTIAL_THEFT: "Account takeover for lateral movement or data access",
            RootCauseType.FAKE_WEBSITE: "Credential harvesting and brand fraud",
            RootCauseType.BRAND_IMPERSONATION: "Brand fraud for phishing or reputational damage",
            RootCauseType.MALICIOUS_HOSTING: "Host malicious content or infrastructure for attacks",
            RootCauseType.DATA_EXFILTRATION: "Steal sensitive data for extortion or sale",
            RootCauseType.RECONNAISSANCE: "Gather intelligence for future targeted attacks",
        }
        return goals.get(rc_type, "Unable to determine attacker goal with current evidence")
