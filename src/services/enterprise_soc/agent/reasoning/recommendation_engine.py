"""
PhishGuard AI – Recommendation Engine
=======================================
Phase 12.3: Generates prioritized, categorized recommendations
based on investigation findings and attack classification.

Three-tier priority:
  - IMMEDIATE: Actions requiring immediate attention (block, isolate)
  - INVESTIGATION: Actions for deeper analysis
  - LONG_TERM: Systemic improvements and monitoring

Rule-based generation with evidence-backed reasoning.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.reasoning.reasoning_models import (
    Recommendation,
    RecommendationCategory,
    RecommendationPriority,
)
from src.services.enterprise_soc.agent.investigation.investigation_models import (
    InvestigationReport,
    RootCauseType,
)

logger = logging.getLogger(__name__)

# ── Recommendation templates by root cause ────────────────────────

RECOMMENDATION_TEMPLATES: Dict[RootCauseType, List[Dict[str, Any]]] = {
    RootCauseType.PHISHING_CAMPAIGN: [
        {
            "action": "Block all associated domains and URLs at the email gateway and web proxy",
            "priority": RecommendationPriority.IMMEDIATE,
            "category": RecommendationCategory.BLOCK,
            "reasoning": "Phishing domains actively target users — immediate blocking prevents compromise",
        },
        {
            "action": "Alert all users about the active phishing campaign with indicators",
            "priority": RecommendationPriority.IMMEDIATE,
            "category": RecommendationCategory.NOTIFY,
            "reasoning": "User awareness is the first line of defense against phishing",
        },
        {
            "action": "Search for additional related domains registered by the same threat actor",
            "priority": RecommendationPriority.INVESTIGATION,
            "category": RecommendationCategory.INVESTIGATE,
            "reasoning": "Attackers often register multiple domains — finding all of them prevents future attacks",
        },
        {
            "action": "Review and update email filtering rules to detect similar patterns",
            "priority": RecommendationPriority.LONG_TERM,
            "category": RecommendationCategory.REMEDIATE,
            "reasoning": "Improving email security posture reduces future phishing risk",
        },
    ],
    RootCauseType.MALWARE_INFRASTRUCTURE: [
        {
            "action": "Block all associated IP addresses and domains at the network perimeter",
            "priority": RecommendationPriority.IMMEDIATE,
            "category": RecommendationCategory.BLOCK,
            "reasoning": "Malware C2 infrastructure must be blocked to prevent data exfiltration",
        },
        {
            "action": "Scan endpoint devices for connections to identified malware infrastructure",
            "priority": RecommendationPriority.IMMEDIATE,
            "category": RecommendationCategory.INVESTIGATE,
            "reasoning": "Detecting compromised endpoints is critical for containment",
        },
        {
            "action": "Add related file hashes and signatures to endpoint detection rules",
            "priority": RecommendationPriority.INVESTIGATION,
            "category": RecommendationCategory.REMEDIATE,
            "reasoning": "Updating detection rules ensures future sightings are caught",
        },
        {
            "action": "Review firewall and proxy logs for historical connections to related IPs",
            "priority": RecommendationPriority.INVESTIGATION,
            "category": RecommendationCategory.INVESTIGATE,
            "reasoning": "Historical log review may reveal previously undetected compromises",
        },
    ],
    RootCauseType.CREDENTIAL_THEFT: [
        {
            "action": "Force password reset for potentially affected accounts",
            "priority": RecommendationPriority.IMMEDIATE,
            "category": RecommendationCategory.REMEDIATE,
            "reasoning": "Compromised credentials must be invalidated immediately",
        },
        {
            "action": "Review authentication logs for unauthorized access attempts",
            "priority": RecommendationPriority.IMMEDIATE,
            "category": RecommendationCategory.INVESTIGATE,
            "reasoning": "Identifying active abuse of stolen credentials is critical",
        },
        {
            "action": "Enable multi-factor authentication on all affected systems",
            "priority": RecommendationPriority.LONG_TERM,
            "category": RecommendationCategory.REMEDIATE,
            "reasoning": "MFA significantly reduces credential theft impact",
        },
    ],
    RootCauseType.FAKE_WEBSITE: [
        {
            "action": "Request immediate takedown of the fraudulent website from hosting provider",
            "priority": RecommendationPriority.IMMEDIATE,
            "category": RecommendationCategory.BLOCK,
            "reasoning": "Taking down the fake site prevents further victim compromise",
        },
        {
            "action": "Block the fraudulent domain at DNS and proxy level",
            "priority": RecommendationPriority.IMMEDIATE,
            "category": RecommendationCategory.BLOCK,
            "reasoning": "DNS blocking prevents users from accessing the fake site",
        },
        {
            "action": "Search certificate transparency logs for related fraudulent certificates",
            "priority": RecommendationPriority.INVESTIGATION,
            "category": RecommendationCategory.INVESTIGATE,
            "reasoning": "Attackers may have obtained TLS certificates for additional fake sites",
        },
    ],
    RootCauseType.BRAND_IMPERSONATION: [
        {
            "action": "Notify brand protection team and initiate takedown process",
            "priority": RecommendationPriority.IMMEDIATE,
            "category": RecommendationCategory.NOTIFY,
            "reasoning": "Brand protection team can coordinate legal takedown",
        },
        {
            "action": "Monitor for additional lookalike domains using brand monitoring tools",
            "priority": RecommendationPriority.INVESTIGATION,
            "category": RecommendationCategory.MONITOR,
            "reasoning": "Attackers often register multiple lookalike domains",
        },
        {
            "action": "Implement proactive domain monitoring for brand-related registrations",
            "priority": RecommendationPriority.LONG_TERM,
            "category": RecommendationCategory.REMEDIATE,
            "reasoning": "Proactive monitoring detects impersonation attempts earlier",
        },
    ],
    RootCauseType.MALICIOUS_HOSTING: [
        {
            "action": "Report abusive infrastructure to hosting provider's abuse department",
            "priority": RecommendationPriority.IMMEDIATE,
            "category": RecommendationCategory.NOTIFY,
            "reasoning": "Hosting providers can terminate abusive accounts",
        },
        {
            "action": "Block all IP ranges associated with the malicious hosting provider",
            "priority": RecommendationPriority.INVESTIGATION,
            "category": RecommendationCategory.BLOCK,
            "reasoning": "Blocking provider IPs prevents access to hosted malicious content",
        },
    ],
    RootCauseType.DATA_EXFILTRATION: [
        {
            "action": "Isolate affected systems from the network immediately",
            "priority": RecommendationPriority.IMMEDIATE,
            "category": RecommendationCategory.BLOCK,
            "reasoning": "Network isolation stops active data exfiltration",
        },
        {
            "action": "Review data access logs for unauthorized transfers",
            "priority": RecommendationPriority.IMMEDIATE,
            "category": RecommendationCategory.INVESTIGATE,
            "reasoning": "Identifying what data was accessed helps assess breach impact",
        },
        {
            "action": "Engage incident response team and legal counsel",
            "priority": RecommendationPriority.IMMEDIATE,
            "category": RecommendationCategory.NOTIFY,
            "reasoning": "Data breaches require coordinated incident response",
        },
        {
            "action": "Review and update Data Loss Prevention (DLP) policies",
            "priority": RecommendationPriority.LONG_TERM,
            "category": RecommendationCategory.REMEDIATE,
            "reasoning": "Strengthening DLP prevents future data loss incidents",
        },
    ],
    RootCauseType.RECONNAISSANCE: [
        {
            "action": "Increase monitoring of affected systems and network segments",
            "priority": RecommendationPriority.INVESTIGATION,
            "category": RecommendationCategory.MONITOR,
            "reasoning": "Reconnaissance often precedes active attacks — increased monitoring is critical",
        },
        {
            "action": "Review and reduce public-facing attack surface",
            "priority": RecommendationPriority.LONG_TERM,
            "category": RecommendationCategory.REMEDIATE,
            "reasoning": "Reducing attack surface limits reconnaissance opportunities",
        },
    ],
    RootCauseType.UNKNOWN: [
        {
            "action": "Escalate to senior SOC analyst for manual review",
            "priority": RecommendationPriority.IMMEDIATE,
            "category": RecommendationCategory.INVESTIGATE,
            "reasoning": "Unclassified threats require human expert analysis",
        },
        {
            "action": "Collect additional intelligence from threat feeds and enrich indicators",
            "priority": RecommendationPriority.INVESTIGATION,
            "category": RecommendationCategory.INVESTIGATE,
            "reasoning": "Additional context may help classify the unknown threat",
        },
    ],
}

# Default recommendations for any threat
DEFAULT_RECOMMENDATIONS: List[Dict[str, Any]] = [
    {
        "action": "Document all findings in the associated investigation case",
        "priority": RecommendationPriority.INVESTIGATION,
        "category": RecommendationCategory.REPORT,
        "reasoning": "Thorough documentation supports audit and compliance requirements",
    },
    {
        "action": "Update threat intelligence feeds with newly identified indicators",
        "priority": RecommendationPriority.LONG_TERM,
        "category": RecommendationCategory.REPORT,
        "reasoning": "Sharing intelligence strengthens collective defense",
    },
]


class RecommendationEngine:
    """
    Recommendation Engine — generates prioritized, categorized recommendations.

    Produces three tiers:
      - IMMEDIATE: Actions requiring immediate attention
      - INVESTIGATION: Actions for deeper analysis
      - LONG_TERM: Systemic improvements
    """

    def __init__(self) -> None:
        logger.info("RecommendationEngine initialized")

    # ══════════════════════════════════════════════════════════════
    #  MAIN GENERATION
    # ══════════════════════════════════════════════════════════════

    def generate(
        self,
        report: InvestigationReport,
    ) -> List[Recommendation]:
        """
        Generate prioritized recommendations for an investigation.

        1. Load root cause-specific templates
        2. Add risk-based universal recommendations
        3. Sort by priority (IMMEDIATE → INVESTIGATION → LONG_TERM)
        4. Add evidence references
        """
        root_cause = report.root_cause
        rc_type = root_cause.root_cause if root_cause else RootCauseType.UNKNOWN

        all_recs: List[Recommendation] = []

        # Step 1: Root cause-specific templates
        templates = RECOMMENDATION_TEMPLATES.get(rc_type, [])
        for tmpl in templates:
            rec = Recommendation(
                action=tmpl["action"],
                priority=tmpl["priority"],
                category=tmpl["category"],
                reasoning=tmpl["reasoning"],
                evidence=self._get_relevant_evidence(report, tmpl["category"]),
            )
            all_recs.append(rec)

        # Step 2: Risk-based universal recommendations
        risk_recs = self._get_risk_based_recommendations(report)
        all_recs.extend(risk_recs)

        # Step 3: Always add default recommendations
        for tmpl in DEFAULT_RECOMMENDATIONS:
            rec = Recommendation(
                action=tmpl["action"],
                priority=tmpl["priority"],
                category=tmpl["category"],
                reasoning=tmpl["reasoning"],
            )
            all_recs.append(rec)

        # Step 4: Sort by priority
        priority_order = {
            RecommendationPriority.IMMEDIATE: 0,
            RecommendationPriority.INVESTIGATION: 1,
            RecommendationPriority.LONG_TERM: 2,
        }
        all_recs.sort(key=lambda r: priority_order.get(r.priority, 99))

        return all_recs

    # ══════════════════════════════════════════════════════════════
    #  RISK-BASED RECOMMENDATIONS
    # ══════════════════════════════════════════════════════════════

    def _get_risk_based_recommendations(
        self, report: InvestigationReport,
    ) -> List[Recommendation]:
        """Generate recommendations based on risk score."""
        recs: List[Recommendation] = []

        if report.risk_score >= 90:
            recs.append(Recommendation(
                action="Initiate formal incident response process",
                priority=RecommendationPriority.IMMEDIATE,
                category=RecommendationCategory.REMEDIATE,
                reasoning=f"CRITICAL risk score ({report.risk_score:.0f}/100) requires formal incident response",
            ))
            recs.append(Recommendation(
                action="Engage senior SOC leadership for threat assessment",
                priority=RecommendationPriority.IMMEDIATE,
                category=RecommendationCategory.NOTIFY,
                reasoning="Critical threats require management awareness and decision-making",
            ))

        if report.risk_score >= 70:
            recs.append(Recommendation(
                action="Conduct thorough review of all related system logs",
                priority=RecommendationPriority.INVESTIGATION,
                category=RecommendationCategory.INVESTIGATE,
                reasoning=f"HIGH risk score ({report.risk_score:.0f}/100) warrants comprehensive log review",
            ))

        return recs

    # ══════════════════════════════════════════════════════════════
    #  EVIDENCE LINKING
    # ══════════════════════════════════════════════════════════════

    def _get_relevant_evidence(
        self, report: InvestigationReport,
        category: RecommendationCategory,
    ) -> List[str]:
        """Find evidence items relevant to a recommendation category."""
        relevant: List[str] = []

        for ev in report.evidence[:5]:
            if category == RecommendationCategory.BLOCK and ev.confidence >= 0.7:
                relevant.append(ev.summary)
            elif category == RecommendationCategory.INVESTIGATE:
                relevant.append(ev.summary)

        return relevant[:3]

    # ══════════════════════════════════════════════════════════════
    #  STATUS MANAGEMENT
    # ══════════════════════════════════════════════════════════════

    @staticmethod
    def get_immediate_recommendations(
        recommendations: List[Recommendation],
    ) -> List[Recommendation]:
        """Get only immediate-priority recommendations."""
        return [r for r in recommendations if r.priority == RecommendationPriority.IMMEDIATE]

    @staticmethod
    def get_recommendations_by_category(
        recommendations: List[Recommendation],
        category: RecommendationCategory,
    ) -> List[Recommendation]:
        """Filter recommendations by category."""
        return [r for r in recommendations if r.category == category]
