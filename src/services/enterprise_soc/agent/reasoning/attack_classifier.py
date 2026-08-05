"""
PhishGuard AI – Attack Classifier
===================================
Phase 12.3: Classifies attacks according to MITRE ATT&CK framework.

Maps collected evidence to MITRE ATT&CK techniques and tactics.

Categories:
  - Initial Access, Execution, Persistence, Privilege Escalation
  - Credential Access, Discovery, Collection, Exfiltration
  - Command & Control, Impact, Defense Evasion

Rule-based mapping with optional LLM enhancement.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.reasoning.reasoning_models import (
    AttackCategory,
    AttackClassification,
    AttackTechnique,
)
from src.services.enterprise_soc.agent.reasoning.llm_provider import (
    LLMProvider,
    FallbackProvider,
)
from src.services.enterprise_soc.agent.investigation.investigation_models import (
    EvidenceItem,
    EvidenceSource,
    InvestigationReport,
    RootCauseType,
)

logger = logging.getLogger(__name__)

# ── MITRE ATT&CK Technique Catalog ────────────────────────────────
# Static mapping of IOC types and evidence patterns to ATT&CK techniques

IOC_TYPE_TO_TECHNIQUE: Dict[str, List[Dict[str, str]]] = {
    "email": [
        {"id": "T1566.002", "name": "Spearphishing Link", "tactic": "Initial Access"},
        {"id": "T1566.001", "name": "Spearphishing Attachment", "tactic": "Initial Access"},
    ],
    "url": [
        {"id": "T1566.002", "name": "Spearphishing Link", "tactic": "Initial Access"},
        {"id": "T1204.001", "name": "Malicious Link", "tactic": "Execution"},
    ],
    "domain": [
        {"id": "T1568", "name": "Dynamic Resolution", "tactic": "Command and Control"},
        {"id": "T1583.001", "name": "Domains", "tactic": "Resource Development"},
    ],
    "ipv4": [
        {"id": "T1090", "name": "Proxy", "tactic": "Command and Control"},
        {"id": "T1573", "name": "Encrypted Channel", "tactic": "Command and Control"},
    ],
    "ipv6": [
        {"id": "T1090", "name": "Proxy", "tactic": "Command and Control"},
    ],
    "asn": [
        {"id": "T1583", "name": "Acquire Infrastructure", "tactic": "Resource Development"},
    ],
    "sha256": [
        {"id": "T1204.002", "name": "Malicious File", "tactic": "Execution"},
        {"id": "T1027", "name": "Obfuscated Files or Information", "tactic": "Defense Evasion"},
    ],
    "md5": [
        {"id": "T1204.002", "name": "Malicious File", "tactic": "Execution"},
    ],
    "certificate": [
        {"id": "T1587.002", "name": "Code Signing", "tactic": "Resource Development"},
        {"id": "T1553", "name": "Subvert Trust Controls", "tactic": "Defense Evasion"},
    ],
    "hosting_provider": [
        {"id": "T1583.003", "name": "Virtual Private Server", "tactic": "Resource Development"},
    ],
    "registrar": [
        {"id": "T1583.001", "name": "Domains", "tactic": "Resource Development"},
    ],
}

# Root cause to primary ATT&CK category mapping
ROOT_CAUSE_TO_CATEGORY: Dict[RootCauseType, AttackCategory] = {
    RootCauseType.PHISHING_CAMPAIGN: AttackCategory.INITIAL_ACCESS,
    RootCauseType.MALWARE_INFRASTRUCTURE: AttackCategory.COMMAND_AND_CONTROL,
    RootCauseType.CREDENTIAL_THEFT: AttackCategory.CREDENTIAL_ACCESS,
    RootCauseType.FAKE_WEBSITE: AttackCategory.INITIAL_ACCESS,
    RootCauseType.BRAND_IMPERSONATION: AttackCategory.INITIAL_ACCESS,
    RootCauseType.MALICIOUS_HOSTING: AttackCategory.RESOURCE_DEVELOPMENT,
    RootCauseType.DATA_EXFILTRATION: AttackCategory.EXFILTRATION,
    RootCauseType.RECONNAISSANCE: AttackCategory.DISCOVERY,
    RootCauseType.UNKNOWN: AttackCategory.UNKNOWN,
}


class AttackClassifier:
    """
    Attack Classifier — maps evidence to MITRE ATT&CK techniques.

    Two-tier approach:
      1. Rule-based: IOC type → technique mapping (always available)
      2. LLM-enhanced: nuanced technique identification (optional)
    """

    def __init__(self, llm_provider: Optional[LLMProvider] = None) -> None:
        self._llm = llm_provider or FallbackProvider()
        logger.info("AttackClassifier initialized (LLM available: %s)", self._llm.is_available)

    # ══════════════════════════════════════════════════════════════
    #  MAIN CLASSIFICATION
    # ══════════════════════════════════════════════════════════════

    def classify(
        self,
        report: InvestigationReport,
    ) -> AttackClassification:
        """
        Classify the attack according to MITRE ATT&CK framework.

        1. Determine primary category from root cause
        2. Map evidence to specific techniques
        3. Build kill chain stage
        """
        root_cause = report.root_cause
        rc_type = root_cause.root_cause if root_cause else RootCauseType.UNKNOWN

        # Step 1: Primary category
        category = ROOT_CAUSE_TO_CATEGORY.get(rc_type, AttackCategory.UNKNOWN)

        # Step 2: Map evidence to techniques
        techniques = self._map_techniques(report)

        # Step 3: Kill chain stage
        kill_chain = self._determine_kill_chain(category, rc_type)

        # Build reasoning
        reasoning = self._build_reasoning(category, techniques, kill_chain)

        # Calculate confidence
        confidence = self._calculate_confidence(report, techniques)

        return AttackClassification(
            category=category,
            techniques=techniques,
            kill_chain_stage=kill_chain,
            confidence=confidence,
            reasoning=reasoning,
        )

    # ══════════════════════════════════════════════════════════════
    #  TECHNIQUE MAPPING
    # ══════════════════════════════════════════════════════════════

    def _map_techniques(
        self, report: InvestigationReport,
    ) -> List[AttackTechnique]:
        """Map evidence items to MITRE ATT&CK techniques."""
        technique_map: Dict[str, AttackTechnique] = {}

        for ev in report.evidence:
            # Map IOC evidence
            if ev.evidence_type == "ioc_match":
                ioc_type = ev.data.get("ioc_type", "")
                techniques = IOC_TYPE_TO_TECHNIQUE.get(ioc_type, [])
                for tech in techniques:
                    tid = tech["id"]
                    if tid not in technique_map:
                        technique_map[tid] = AttackTechnique(
                            technique_id=tid,
                            technique_name=tech["name"],
                            tactic=tech["tactic"],
                            confidence=ev.confidence * 0.8,
                            evidence=[ev.summary],
                        )
                    else:
                        technique_map[tid].evidence.append(ev.summary)
                        technique_map[tid].confidence = max(
                            technique_map[tid].confidence, ev.confidence * 0.8,
                        )

            # Map infrastructure evidence
            if ev.evidence_type == "related_infrastructure":
                ioc_type = ev.data.get("ioc_type", "")
                techniques = IOC_TYPE_TO_TECHNIQUE.get(ioc_type, [])
                for tech in techniques:
                    tid = tech["id"]
                    if tid not in technique_map:
                        technique_map[tid] = AttackTechnique(
                            technique_id=tid,
                            technique_name=tech["name"],
                            tactic=tech["tactic"],
                            confidence=ev.confidence * 0.6,
                            evidence=[ev.summary],
                        )

        # If root cause gives us additional context, add default techniques
        if not technique_map and report.root_cause:
            rc_type = report.root_cause.root_cause
            default_techniques = self._get_default_techniques(rc_type)
            for tech in default_techniques:
                technique_map[tech.technique_id] = tech

        return list(technique_map.values())

    def _get_default_techniques(
        self, root_cause: RootCauseType,
    ) -> List[AttackTechnique]:
        """Get default techniques based on root cause."""
        defaults = {
            RootCauseType.PHISHING_CAMPAIGN: [
                AttackTechnique(
                    technique_id="T1566", technique_name="Phishing",
                    tactic="Initial Access", confidence=0.6,
                    evidence=["Root cause analysis indicates phishing campaign"],
                ),
            ],
            RootCauseType.MALWARE_INFRASTRUCTURE: [
                AttackTechnique(
                    technique_id="T1583", technique_name="Acquire Infrastructure",
                    tactic="Resource Development", confidence=0.6,
                    evidence=["Malware infrastructure detected"],
                ),
            ],
            RootCauseType.CREDENTIAL_THEFT: [
                AttackTechnique(
                    technique_id="T1556", technique_name="Modify Authentication Process",
                    tactic="Credential Access", confidence=0.5,
                    evidence=["Credential theft indicators"],
                ),
            ],
            RootCauseType.DATA_EXFILTRATION: [
                AttackTechnique(
                    technique_id="T1048", technique_name="Exfiltration Over Alternative Protocol",
                    tactic="Exfiltration", confidence=0.6,
                    evidence=["Data exfiltration detected"],
                ),
            ],
        }
        return defaults.get(root_cause, [])

    # ══════════════════════════════════════════════════════════════
    #  KILL CHAIN DETERMINATION
    # ══════════════════════════════════════════════════════════════

    def _determine_kill_chain(
        self, category: AttackCategory, root_cause: RootCauseType,
    ) -> str:
        """Map to kill chain stage."""
        kill_chain_map = {
            AttackCategory.INITIAL_ACCESS: "Delivery",
            AttackCategory.EXECUTION: "Exploitation",
            AttackCategory.PERSISTENCE: "Installation",
            AttackCategory.CREDENTIAL_ACCESS: "Exploitation",
            AttackCategory.DISCOVERY: "Reconnaissance",
            AttackCategory.COLLECTION: "Collection",
            AttackCategory.EXFILTRATION: "Exfiltration",
            AttackCategory.COMMAND_AND_CONTROL: "Command & Control",
            AttackCategory.IMPACT: "Actions on Objectives",
            AttackCategory.UNKNOWN: "Unknown",
        }
        return kill_chain_map.get(category, "Unknown")

    # ══════════════════════════════════════════════════════════════
    #  REASONING & CONFIDENCE
    # ══════════════════════════════════════════════════════════════

    def _build_reasoning(
        self, category: AttackCategory,
        techniques: List[AttackTechnique],
        kill_chain: str,
    ) -> str:
        """Build reasoning for the classification."""
        parts = [
            f"Attack classified as {category.value.replace('_', ' ').title()} "
            f"(Kill Chain: {kill_chain})."
        ]
        if techniques:
            parts.append(f"Identified {len(techniques)} MITRE ATT&CK techniques:")
            for t in techniques:
                parts.append(f"  - {t.technique_id}: {t.technique_name} ({t.tactic})")
        else:
            parts.append("No specific techniques identified from evidence.")
        return "\n".join(parts)

    def _calculate_confidence(
        self, report: InvestigationReport,
        techniques: List[AttackTechnique],
    ) -> float:
        """Calculate confidence in the classification."""
        base = report.confidence * 0.7

        # Boost with technique count
        if techniques:
            tech_conf = max(t.confidence for t in techniques)
            base = max(base, tech_conf)

        # Boost with evidence count
        evidence_boost = min(len(report.evidence) * 0.05, 0.15)
        base += evidence_boost

        return min(base, 1.0)
