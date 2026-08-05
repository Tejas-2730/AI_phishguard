"""
PhishGuard AI – Threat Analyzer
=================================
Phase 12.3: Analyzes threats to determine attack category, severity,
attacker goal, complexity, and affected assets.

Rule-based analysis with optional LLM enhancement.
When no LLM is configured, rule-based analysis provides
valid results using evidence patterns and root cause data.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.reasoning.reasoning_models import (
    AttackComplexity,
    ThreatAnalysis,
)
from src.services.enterprise_soc.agent.reasoning.llm_provider import (
    LLMProvider,
    FallbackProvider,
)
from src.services.enterprise_soc.agent.investigation.investigation_models import (
    EvidenceItem,
    InvestigationReport,
    RootCause,
    RootCauseType,
)

logger = logging.getLogger(__name__)

# Severity mapping from root cause types
ROOT_CAUSE_SEVERITY = {
    RootCauseType.PHISHING_CAMPAIGN: "high",
    RootCauseType.MALWARE_INFRASTRUCTURE: "critical",
    RootCauseType.CREDENTIAL_THEFT: "critical",
    RootCauseType.FAKE_WEBSITE: "high",
    RootCauseType.BRAND_IMPERSONATION: "high",
    RootCauseType.MALICIOUS_HOSTING: "medium",
    RootCauseType.DATA_EXFILTRATION: "critical",
    RootCauseType.RECONNAISSANCE: "medium",
    RootCauseType.UNKNOWN: "medium",
}

# Attacker goal mapping
ROOT_CAUSE_GOAL = {
    RootCauseType.PHISHING_CAMPAIGN: "Credential theft or malware delivery via social engineering",
    RootCauseType.MALWARE_INFRASTRUCTURE: "Establish persistence and command & control for malware operations",
    RootCauseType.CREDENTIAL_THEFT: "Harvest user credentials for account takeover",
    RootCauseType.FAKE_WEBSITE: "Deceive users into interacting with fraudulent content",
    RootCauseType.BRAND_IMPERSONATION: "Exploit brand trust for phishing or fraud",
    RootCauseType.MALICIOUS_HOSTING: "Host malicious content or infrastructure",
    RootCauseType.DATA_EXFILTRATION: "Steal sensitive data from target systems",
    RootCauseType.RECONNAISSANCE: "Gather intelligence on target for future attacks",
    RootCauseType.UNKNOWN: "Unable to determine attacker goal",
}

# Affected asset templates by root cause
ROOT_CAUSE_ASSETS = {
    RootCauseType.PHISHING_CAMPAIGN: ["User email accounts", "Web browsers", "Credentials"],
    RootCauseType.MALWARE_INFRASTRUCTURE: ["Network infrastructure", "Endpoint devices", "DNS"],
    RootCauseType.CREDENTIAL_THEFT: ["User accounts", "Authentication systems", "Identity provider"],
    RootCauseType.FAKE_WEBSITE: ["Web browsers", "DNS infrastructure", "Brand reputation"],
    RootCauseType.BRAND_IMPERSONATION: ["Brand reputation", "Customer trust", "Web properties"],
    RootCauseType.MALICIOUS_HOSTING: ["Web servers", "DNS", "Network infrastructure"],
    RootCauseType.DATA_EXFILTRATION: ["Sensitive data stores", "Database systems", "File servers"],
    RootCauseType.RECONNAISSANCE: ["Network infrastructure", "DNS records", "SSL certificates"],
    RootCauseType.UNKNOWN: ["Unknown"],
}


class ThreatAnalyzer:
    """
    Threat Analyzer — determines attack category, severity, attacker goal,
    complexity, and affected assets.

    Two-tier approach:
      1. Rule-based analysis (always available)
      2. LLM-enhanced analysis (optional, requires LLM provider)
    """

    def __init__(self, llm_provider: Optional[LLMProvider] = None) -> None:
        self._llm = llm_provider or FallbackProvider()
        logger.info("ThreatAnalyzer initialized (LLM available: %s)", self._llm.is_available)

    # ══════════════════════════════════════════════════════════════
    #  MAIN ANALYSIS
    # ══════════════════════════════════════════════════════════════

    def analyze(
        self,
        report: InvestigationReport,
    ) -> ThreatAnalysis:
        """
        Analyze the threat from an investigation report.

        Uses rule-based analysis for core classification.
        If LLM is available, enhances the analysis with
        more nuanced attacker goal and complexity assessment.
        """
        root_cause = report.root_cause
        rc_type = root_cause.root_cause if root_cause else RootCauseType.UNKNOWN

        # Rule-based: severity, goal, assets
        severity = ROOT_CAUSE_SEVERITY.get(rc_type, "medium")
        attacker_goal = ROOT_CAUSE_GOAL.get(rc_type, "Unknown")
        affected_assets = list(ROOT_CAUSE_ASSETS.get(rc_type, ["Unknown"]))
        complexity = self._assess_complexity(report, rc_type)

        # Build explanation
        explanation = self._build_explanation(rc_type, report, complexity)

        # LLM enhancement (if available)
        if self._llm.is_available and self._llm.name != "fallback":
            try:
                llm_result = self._llm_enhance(report)
                if llm_result.get("attacker_goal"):
                    attacker_goal = llm_result["attacker_goal"]
                if llm_result.get("complexity"):
                    try:
                        complexity = AttackComplexity(llm_result["complexity"])
                    except ValueError:
                        pass
                if llm_result.get("affected_assets"):
                    affected_assets = llm_result["affected_assets"]
                logger.info("Threat analysis enhanced by LLM")
            except Exception as e:
                logger.debug("LLM enhancement failed: %s", e)

        # Calculate confidence
        confidence = self._calculate_confidence(report, rc_type)

        return ThreatAnalysis(
            attack_category=rc_type.value.replace("_", " ").title(),
            severity=severity,
            confidence=confidence,
            explanation=explanation,
            attacker_goal=attacker_goal,
            attack_complexity=complexity,
            affected_assets=affected_assets,
        )

    # ══════════════════════════════════════════════════════════════
    #  RULE-BASED ANALYSIS
    # ══════════════════════════════════════════════════════════════

    def _assess_complexity(
        self, report: InvestigationReport, root_cause: RootCauseType,
    ) -> AttackComplexity:
        """Assess attack complexity from evidence and root cause."""
        evidence_count = len(report.evidence)
        attack_path_len = len(report.attack_path)

        # More evidence + longer path = more complex
        complexity_score = (evidence_count * 0.1) + (attack_path_len * 0.2)

        # Root cause adjustments
        high_complexity = {
            RootCauseType.MALWARE_INFRASTRUCTURE,
            RootCauseType.CREDENTIAL_THEFT,
            RootCauseType.DATA_EXFILTRATION,
        }
        if root_cause in high_complexity:
            complexity_score += 2.0

        if complexity_score >= 4.0:
            return AttackComplexity.VERY_HIGH
        elif complexity_score >= 3.0:
            return AttackComplexity.HIGH
        elif complexity_score >= 2.0:
            return AttackComplexity.MEDIUM
        elif complexity_score >= 1.0:
            return AttackComplexity.LOW
        return AttackComplexity.VERY_LOW

    def _build_explanation(
        self, root_cause: RootCauseType, report: InvestigationReport,
        complexity: AttackComplexity,
    ) -> str:
        """Build a rule-based explanation of the threat."""
        rc_labels = {
            RootCauseType.PHISHING_CAMPAIGN: "phishing campaign",
            RootCauseType.MALWARE_INFRASTRUCTURE: "malware infrastructure",
            RootCauseType.CREDENTIAL_THEFT: "credential theft operation",
            RootCauseType.FAKE_WEBSITE: "fake website operation",
            RootCauseType.BRAND_IMPERSONATION: "brand impersonation attack",
            RootCauseType.MALICIOUS_HOSTING: "malicious hosting operation",
            RootCauseType.DATA_EXFILTRATION: "data exfiltration attempt",
            RootCauseType.RECONNAISSANCE: "reconnaissance activity",
            RootCauseType.UNKNOWN: "unknown threat type",
        }

        label = rc_labels.get(root_cause, "unknown threat")
        evidence_count = len(report.evidence)
        path_nodes = len(report.attack_path)
        risk = report.risk_score

        parts = [
            f"Threat identified as {label}.",
            f"Risk score: {risk:.0f}/100, evidence: {evidence_count} items, attack path: {path_nodes} nodes.",
            f"Complexity assessed as {complexity.value.replace('_', ' ')}.",
        ]

        if risk >= 90:
            parts.append("This is a critical threat requiring immediate analyst attention.")
        elif risk >= 70:
            parts.append("This is a significant threat that warrants investigation.")

        return " ".join(parts)

    def _calculate_confidence(
        self, report: InvestigationReport, root_cause: RootCauseType,
    ) -> float:
        """Calculate confidence in the threat analysis."""
        base = report.confidence

        # Boost if root cause is known
        if root_cause != RootCauseType.UNKNOWN:
            base = max(base, 0.5)

        # Boost with evidence volume
        evidence_boost = min(len(report.evidence) * 0.05, 0.2)
        base += evidence_boost

        # Boost with attack path
        if len(report.attack_path) >= 2:
            base += 0.1

        return min(base, 1.0)

    # ══════════════════════════════════════════════════════════════
    #  LLM ENHANCEMENT
    # ══════════════════════════════════════════════════════════════

    def _llm_enhance(self, report: InvestigationReport) -> Dict[str, Any]:
        """Enhance threat analysis using LLM."""
        # Build context for LLM
        evidence_summary = []
        for ev in report.evidence[:5]:
            evidence_summary.append(f"- [{ev.source.value}] {ev.summary[:200]}")

        root_cause_str = report.root_cause.root_cause.value if report.root_cause else "unknown"
        attack_path_str = " → ".join([
            f"{n.entity_type}:{n.entity_value[:30]}"
            for n in report.attack_path[:5]
        ]) or "None identified"

        prompt = (
            f"Analyze this security investigation:\n\n"
            f"Root Cause: {root_cause_str}\n"
            f"Risk Score: {report.risk_score:.0f}/100\n"
            f"Evidence Count: {len(report.evidence)}\n"
            f"Attack Path: {attack_path_str}\n\n"
            f"Key Evidence:\n" + "\n".join(evidence_summary) + "\n\n"
            f"Based on this evidence, what is the attacker's likely goal, "
            f"attack complexity (very_low, low, medium, high, very_high), "
            f"and affected assets? Respond in JSON format."
        )

        schema = {
            "type": "object",
            "properties": {
                "attacker_goal": {"type": "string"},
                "complexity": {"type": "string"},
                "affected_assets": {"type": "array", "items": {"type": "string"}},
            },
        }

        return self._llm.analyze_structured(prompt, output_schema=schema)
