"""
PhishGuard AI – Explanation Generator
=======================================
Phase 12.3: Generates multi-level explanations for investigation reports.

Produces three tiers of explanation:
  1. Executive Summary — Business-level, non-technical
  2. Technical Explanation — Detailed, evidence-based
  3. Analyst Explanation — Actionable, investigative guidance

Rule-based generation with optional LLM enhancement.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.reasoning.reasoning_models import (
    AttackClassification,
    Explanation,
    ThreatAnalysis,
)
from src.services.enterprise_soc.agent.reasoning.llm_provider import (
    LLMProvider,
    FallbackProvider,
)
from src.services.enterprise_soc.agent.investigation.investigation_models import (
    InvestigationReport,
    RootCauseType,
)

logger = logging.getLogger(__name__)

# Explanation templates for each root cause type
EXECUTIVE_TEMPLATES = {
    RootCauseType.PHISHING_CAMPAIGN: (
        "This investigation identified a phishing campaign targeting the organization. "
        "Attackers are using deceptive messages to trick users into revealing credentials "
        "or installing malware. Immediate user awareness and email filtering review is recommended."
    ),
    RootCauseType.MALWARE_INFRASTRUCTURE: (
        "This investigation identified infrastructure associated with malware operations. "
        "The detected indicators suggest the presence of command and control infrastructure "
        "that could be used to manage compromised systems. Network segmentation and "
        "endpoint detection review is recommended."
    ),
    RootCauseType.CREDENTIAL_THEFT: (
        "This investigation identified indicators of credential theft activity. "
        "Attackers appear to be attempting to harvest user credentials, potentially "
        "for account takeover or lateral movement. Password reset and multi-factor "
        "authentication review is recommended."
    ),
    RootCauseType.FAKE_WEBSITE: (
        "This investigation identified a fraudulent website designed to impersonate "
        "a legitimate service. The site may be used to capture user credentials, "
        "deploy malware, or conduct brand fraud. Takedown procedures and user "
        "notification should be initiated."
    ),
    RootCauseType.BRAND_IMPERSONATION: (
        "This investigation identified a brand impersonation attempt. Attackers "
        "are using domains or content designed to mimic trusted brands to deceive "
        "users. Brand protection measures and domain monitoring should be activated."
    ),
    RootCauseType.MALICIOUS_HOSTING: (
        "This investigation identified malicious hosting infrastructure. The detected "
        "hosting provider or infrastructure is associated with known malicious activity. "
        "Reporting to the hosting provider and blocking associated IP ranges is recommended."
    ),
    RootCauseType.DATA_EXFILTRATION: (
        "This investigation identified potential data exfiltration activity. "
        "Indicators suggest data may be being transferred from internal systems "
        "to external destinations. Data loss prevention and network monitoring "
        "should be escalated."
    ),
    RootCauseType.RECONNAISSANCE: (
        "This investigation identified reconnaissance activity targeting the "
        "organization. Attackers appear to be gathering information about the "
        "network, infrastructure, or personnel. Increased monitoring and "
        "attack surface reduction is recommended."
    ),
    RootCauseType.UNKNOWN: (
        "This investigation identified suspicious activity that could not be "
        "definitively classified. The evidence suggests a security concern "
        "that warrants further investigation by SOC analysts."
    ),
}


class ExplanationGenerator:
    """
    Explanation Generator — produces multi-tier explanations.

    Three tiers:
      1. Executive: Business-level summary for management
      2. Technical: Detailed evidence-based analysis for SOC
      3. Analyst: Actionable guidance for investigating analysts

    Rule-based templates with optional LLM enhancement.
    """

    def __init__(self, llm_provider: Optional[LLMProvider] = None) -> None:
        self._llm = llm_provider or FallbackProvider()
        logger.info("ExplanationGenerator initialized (LLM available: %s)", self._llm.is_available)

    # ══════════════════════════════════════════════════════════════
    #  MAIN GENERATION
    # ══════════════════════════════════════════════════════════════

    def generate(
        self,
        report: InvestigationReport,
        threat_analysis: Optional[ThreatAnalysis] = None,
    ) -> Explanation:
        """
        Generate explanations for an investigation report.

        Args:
            report: The investigation report to explain
            threat_analysis: Optional threat analysis to enrich explanations

        Returns:
            Explanation with executive, technical, and analyst tiers
        """
        root_cause = report.root_cause
        rc_type = root_cause.root_cause if root_cause else RootCauseType.UNKNOWN

        # Generate each tier
        executive = self._generate_executive(report, rc_type, threat_analysis)
        technical = self._generate_technical(report, rc_type, threat_analysis)
        analyst = self._generate_analyst(report, rc_type)

        # Calculate overall confidence
        confidence = self._calculate_confidence(report)

        return Explanation(
            executive_summary=executive,
            technical_explanation=technical,
            analyst_explanation=analyst,
            confidence=confidence,
        )

    # ══════════════════════════════════════════════════════════════
    #  EXECUTIVE SUMMARY
    # ══════════════════════════════════════════════════════════════

    def _generate_executive(
        self, report: InvestigationReport, rc_type: RootCauseType,
        threat_analysis: Optional[ThreatAnalysis],
    ) -> str:
        """Generate executive-level summary (business audience)."""
        template = EXECUTIVE_TEMPLATES.get(rc_type, "Security investigation completed.")

        # Enrich with specific details
        parts = [template]

        if report.risk_score >= 90:
            parts.append(
                f"The assessed risk level is CRITICAL ({report.risk_score:.0f}/100) "
                f"with {report.confidence:.0%} confidence."
            )
        elif report.risk_score >= 70:
            parts.append(
                f"The assessed risk level is HIGH ({report.risk_score:.0f}/100) "
                f"with {report.confidence:.0%} confidence."
            )
        else:
            parts.append(
                f"The assessed risk level is {report.risk_level.value.upper()} "
                f"({report.risk_score:.0f}/100)."
            )

        if threat_analysis and threat_analysis.attacker_goal:
            parts.append(f"Attacker goal appears to be: {threat_analysis.attacker_goal}")

        if report.case_id:
            parts.append(f"An investigation case has been automatically created (Case ID: {report.case_id}).")

        return " ".join(parts)

    # ══════════════════════════════════════════════════════════════
    #  TECHNICAL EXPLANATION
    # ══════════════════════════════════════════════════════════════

    def _generate_technical(
        self, report: InvestigationReport, rc_type: RootCauseType,
        threat_analysis: Optional[ThreatAnalysis],
    ) -> str:
        """Generate technical explanation (SOC analyst audience)."""
        parts = [
            f"Technical Analysis for Investigation {report.investigation_id[:8]}",
            f"",
            f"Event Type: {report.event_id[:16] if report.event_id else 'N/A'}",
            f"Root Cause: {rc_type.value.replace('_', ' ').title()}",
            f"Risk Score: {report.risk_score:.1f}/100",
            f"Confidence: {report.confidence:.1%}",
            f"",
        ]

        # Evidence summary
        if report.evidence:
            parts.append(f"Collected Evidence ({len(report.evidence)} items):")
            for ev in report.evidence[:10]:
                parts.append(f"  - Source: {ev.source.value}")
                parts.append(f"    Type: {ev.evidence_type}")
                parts.append(f"    Confidence: {ev.confidence:.2f}")
                if ev.summary:
                    parts.append(f"    Summary: {ev.summary}")
            if len(report.evidence) > 10:
                parts.append(f"  ... and {len(report.evidence) - 10} more items")
            parts.append(f"")

        # Attack path
        if report.attack_path:
            parts.append(f"Attack Path ({len(report.attack_path)} nodes):")
            for i, node in enumerate(report.attack_path):
                prefix = "  ├── " if i < len(report.attack_path) - 1 else "  └── "
                parts.append(f"{prefix}{node.entity_type}: {node.entity_value[:50]}")
            parts.append(f"")

        # Threat analysis
        if threat_analysis:
            parts.append(f"Threat Assessment:")
            parts.append(f"  Category: {threat_analysis.attack_category}")
            parts.append(f"  Severity: {threat_analysis.severity}")
            parts.append(f"  Complexity: {threat_analysis.attack_complexity.value}")
            parts.append(f"  Goal: {threat_analysis.attacker_goal}")

        return "\n".join(parts)

    # ══════════════════════════════════════════════════════════════
    #  ANALYST EXPLANATION
    # ══════════════════════════════════════════════════════════════

    def _generate_analyst(
        self, report: InvestigationReport, rc_type: RootCauseType,
    ) -> str:
        """Generate analyst explanation (actionable guidance)."""
        parts = [
            f"Analyst Guidance for Investigation {report.investigation_id[:8]}",
            f"",
        ]

        # Key findings
        if report.evidence:
            critical_items = [
                ev for ev in report.evidence if ev.confidence >= 0.7
            ]
            if critical_items:
                parts.append("Key Findings (High Confidence):")
                for ev in critical_items[:5]:
                    parts.append(f"  • {ev.summary}")
                parts.append(f"")

        # Investigation guidance by root cause
        guidance = self._get_analyst_guidance(rc_type)
        if guidance:
            parts.append("Investigation Guidance:")
            for g in guidance:
                parts.append(f"  • {g}")
            parts.append(f"")

        # Recommendation summary
        if report.recommended_actions:
            parts.append("Priority Recommendations:")
            for i, action in enumerate(report.recommended_actions[:5], 1):
                parts.append(f"  {i}. {action}")

        return "\n".join(parts)

    def _get_analyst_guidance(self, rc_type: RootCauseType) -> List[str]:
        """Get investigation guidance specific to root cause."""
        guidance_map = {
            RootCauseType.PHISHING_CAMPAIGN: [
                "Review email logs for related phishing messages",
                "Check for users who may have clicked similar links",
                "Search for related domains registered in same period",
                "Verify if any credentials were compromised",
            ],
            RootCauseType.BRAND_IMPERSONATION: [
                "Search for additional lookalike domains",
                "Check certificate transparency logs for related certs",
                "Monitor for similar domain registrations",
                "Review brand monitoring alerts",
            ],
            RootCauseType.MALWARE_INFRASTRUCTURE: [
                "Search for related malware hashes in threat intel feeds",
                "Check for outbound connections to related IPs",
                "Review endpoint detection alerts for related signatures",
                "Scan network for indicators of compromise",
            ],
        }
        return guidance_map.get(rc_type, [
            "Review all collected evidence in detail",
            "Check for related events in intelligence timeline",
            "Search for similar patterns in past investigations",
            "Document findings and update relevant cases",
        ])

    # ══════════════════════════════════════════════════════════════
    #  CONFIDENCE
    # ══════════════════════════════════════════════════════════════

    def _calculate_confidence(self, report: InvestigationReport) -> float:
        """Calculate overall confidence in the explanation."""
        return report.confidence
