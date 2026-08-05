"""
PhishGuard AI – Hypothesis Engine
===================================
Phase 13: Generates multiple competing hypotheses about the nature of an incident.

Each hypothesis is scored with confidence, supporting evidence,
and contradicting evidence. The engine ranks them to determine
the most likely explanation.

Example:
  Hypothesis A: Credential Phishing — 91% confidence
  Hypothesis B: Malware Infection — 74% confidence
  Hypothesis C: Insider Threat   — 14% confidence (rejected)
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional
from datetime import datetime, timezone

from src.services.enterprise_soc.agent.ai_analyst.analyst_models import (
    Hypothesis,
    HypothesisStatus,
)
from src.services.enterprise_soc.agent.investigation.investigation_models import (
    InvestigationReport,
    RootCauseType,
    EvidenceItem,
)

logger = logging.getLogger(__name__)

# ── Hypothesis Templates ──────────────────────────────────────────
# Each template defines how to score a hypothesis based on evidence

HYPOTHESIS_TEMPLATES: List[Dict[str, Any]] = [
    {
        "title": "Credential Phishing",
        "description": "Attackers used phishing emails to steal user credentials, leading to account takeover.",
        "root_cause_match": [RootCauseType.PHISHING_CAMPAIGN, RootCauseType.CREDENTIAL_THEFT],
        "mitre_category": "initial_access",
        "indicators": ["email", "url", "login", "password", "credential", "mfa", "phish"],
        "predicted_impact": "Account compromise, data access, lateral movement potential",
    },
    {
        "title": "Malware Infection",
        "description": "Malicious software was installed on an endpoint, enabling persistence and data collection.",
        "root_cause_match": [RootCauseType.MALWARE_INFRASTRUCTURE],
        "mitre_category": "execution",
        "indicators": ["md5", "sha256", "sha1", "malware", "trojan", "ransomware", "powershell", "download"],
        "predicted_impact": "Endpoint compromise, potential lateral movement, data theft",
    },
    {
        "title": "Brand Impersonation / Fake Website",
        "description": "Attackers registered domains impersonating trusted brands to deceive users.",
        "root_cause_match": [RootCauseType.BRAND_IMPERSONATION, RootCauseType.FAKE_WEBSITE],
        "mitre_category": "initial_access",
        "indicators": ["lookalike", "typosquat", "brand", "imitation", "fake", "spoof"],
        "predicted_impact": "Credential theft, brand damage, customer trust erosion",
    },
    {
        "title": "Data Exfiltration",
        "description": "Sensitive data was transferred from internal systems to external destinations.",
        "root_cause_match": [RootCauseType.DATA_EXFILTRATION],
        "mitre_category": "exfiltration",
        "indicators": ["exfil", "leak", "breach", "stolen", "upload", "transfer", "dump"],
        "predicted_impact": "Data breach, regulatory penalties, reputational damage",
    },
    {
        "title": "Reconnaissance / Scanning",
        "description": "Attackers performed reconnaissance to map infrastructure and identify vulnerabilities.",
        "root_cause_match": [RootCauseType.RECONNAISSANCE],
        "mitre_category": "discovery",
        "indicators": ["scan", "probe", "recon", "enumeration", "fingerprint", "whois", "dns"],
        "predicted_impact": "Preparation for follow-on attack, minimal direct impact",
    },
    {
        "title": "Malicious Hosting / Infrastructure",
        "description": "Attackers are using hosting infrastructure for malicious purposes.",
        "root_cause_match": [RootCauseType.MALICIOUS_HOSTING],
        "mitre_category": "resource_development",
        "indicators": ["hosting", "vps", "bulletproof", "offshore", "datacenter"],
        "predicted_impact": "Sustained attack capability, hosting of malicious content",
    },
    {
        "title": "Insider Threat",
        "description": "A trusted user may be abusing their access privileges for unauthorized purposes.",
        "root_cause_match": [],
        "mitre_category": "privilege_escalation",
        "indicators": ["privilege", "abuse", "unauthorized", "internal", "insider"],
        "predicted_impact": "Data theft, system sabotage, intellectual property loss",
    },
    {
        "title": "Supply Chain Attack",
        "description": "Attackers compromised a trusted third-party to gain access to the organization.",
        "root_cause_match": [],
        "mitre_category": "initial_access",
        "indicators": ["supply", "third_party", "vendor", "partner", "software_update"],
        "predicted_impact": "Broad compromise potential, difficult to detect",
    },
]


class HypothesisEngine:
    """
    Hypothesis Engine — generates, scores, and ranks competing hypotheses.

    For each incident, the engine:
      1. Generates candidate hypotheses from templates
      2. Scores each hypothesis against collected evidence
      3. Ranks by confidence score
      4. Marks rejected hypotheses with explanation
    """

    def __init__(self) -> None:
        self._templates = HYPOTHESIS_TEMPLATES
        logger.info("HypothesisEngine initialized (%d templates)", len(self._templates))

    def generate_hypotheses(
        self,
        report: InvestigationReport,
    ) -> List[Hypothesis]:
        """
        Generate and score competing hypotheses for an investigation.

        Args:
            report: Completed InvestigationReport with evidence

        Returns:
            List of Hypothesis objects sorted by confidence (descending)
        """
        evidence = report.evidence or []
        root_cause = report.root_cause
        rc_type = root_cause.root_cause if root_cause else RootCauseType.UNKNOWN
        evidence_text = self._flatten_evidence(evidence)

        hypotheses: List[Hypothesis] = []

        for template in self._templates:
            hypothesis = self._evaluate_template(
                template=template,
                root_cause=rc_type,
                evidence=evidence,
                evidence_text=evidence_text,
                risk_score=report.risk_score,
                confidence_base=report.confidence,
            )
            hypotheses.append(hypothesis)

        # Sort by confidence descending
        hypotheses.sort(key=lambda h: h.confidence, reverse=True)

        # Mark top hypothesis as LIKELY, bottom as REJECTED if below threshold
        if hypotheses:
            hypotheses[0].status = HypothesisStatus.LIKELY if hypotheses[0].confidence >= 0.5 else HypothesisStatus.ACTIVE
            if len(hypotheses) > 2:
                for h in hypotheses[2:]:
                    if h.confidence < 0.2:
                        h.status = HypothesisStatus.REJECTED

        logger.info(
            "Generated %d hypotheses, top: %s (%.1f%%)",
            len(hypotheses),
            hypotheses[0].title if hypotheses else "none",
            hypotheses[0].confidence * 100 if hypotheses else 0,
        )

        return hypotheses

    # ══════════════════════════════════════════════════════════════
    #  TEMPLATE EVALUATION
    # ══════════════════════════════════════════════════════════════

    def _evaluate_template(
        self,
        template: Dict[str, Any],
        root_cause: RootCauseType,
        evidence: List[EvidenceItem],
        evidence_text: str,
        risk_score: float,
        confidence_base: float,
    ) -> Hypothesis:
        """Evaluate a single template against the evidence."""
        supporting: List[Dict[str, Any]] = []
        contradicting: List[Dict[str, Any]] = []
        score = 0.0
        signals: List[float] = []

        # 1. Root cause match (highest weight)
        if root_cause in template.get("root_cause_match", []):
            signals.append(0.85)
            supporting.append({
                "type": "root_cause_match",
                "detail": f"Root cause {root_cause.value} matches hypothesis",
                "weight": 0.85,
            })
        else:
            signals.append(0.15)
            contradicting.append({
                "type": "root_cause_mismatch",
                "detail": f"Root cause {root_cause.value} does not match hypothesis",
                "weight": 0.15,
            })

        # 2. Indicator keyword matches
        indicators = template.get("indicators", [])
        matched_indicators = []
        for indicator in indicators:
            if indicator.lower() in evidence_text:
                matched_indicators.append(indicator)

        if matched_indicators:
            indicator_score = min(len(matched_indicators) * 0.15, 0.8)
            signals.append(indicator_score)
            supporting.append({
                "type": "indicator_match",
                "detail": f"Matched indicators: {', '.join(matched_indicators[:5])}",
                "indicators": matched_indicators[:10],
                "weight": indicator_score,
            })

        # 3. Evidence volume consideration
        if evidence:
            ev_score = min(len(evidence) * 0.03, 0.3)
            signals.append(ev_score)

        # 4. Risk score contribution
        risk_normalized = risk_score / 100.0
        signals.append(risk_normalized * 0.2)

        # 5. Base confidence from investigation
        signals.append(confidence_base * 0.15)

        # Calculate final score (weighted average)
        if signals:
            # Weight: root_cause 40%, indicators 30%, evidence 15%, risk 10%, base 5%
            weights = [0.40, 0.30, 0.15, 0.10, 0.05]
            score = sum(
                min(s, 1.0) * w
                for s, w in zip(signals[:len(weights)], weights[:len(signals)])
            ) / sum(weights[:len(signals)])
            score = min(max(score, 0.0), 1.0)

        # Build reasoning
        reasoning_parts = []
        for s in supporting:
            reasoning_parts.append(f"✓ {s['detail']}")
        for c in contradicting:
            reasoning_parts.append(f"✗ {c['detail']}")
        reasoning = "; ".join(reasoning_parts) if reasoning_parts else "Insufficient evidence to evaluate hypothesis"

        return Hypothesis(
            title=template["title"],
            description=template["description"],
            confidence=score,
            status=HypothesisStatus.ACTIVE if score >= 0.2 else HypothesisStatus.UNLIKELY,
            supporting_evidence=supporting,
            contradicting_evidence=contradicting,
            reasoning=reasoning,
            mitre_category=template["mitre_category"],
            predicted_impact=template["predicted_impact"],
        )

    # ══════════════════════════════════════════════════════════════
    #  HELPERS
    # ══════════════════════════════════════════════════════════════

    @staticmethod
    def _flatten_evidence(evidence: List[EvidenceItem]) -> str:
        """Flatten all evidence into a single lowercase string for keyword matching."""
        parts = []
        for ev in evidence:
            parts.append(str(ev.data).lower())
            parts.append(ev.summary.lower())
            parts.append(ev.evidence_type.lower())
        return " ".join(parts)

    @staticmethod
    def get_top_hypothesis(hypotheses: List[Hypothesis]) -> Optional[Hypothesis]:
        """Get the highest-ranked hypothesis."""
        if not hypotheses:
            return None
        return hypotheses[0]

    @staticmethod
    def get_confirmed_hypotheses(hypotheses: List[Hypothesis]) -> List[Hypothesis]:
        """Get hypotheses with CONFIDENT or LIKELY status."""
        return [
            h for h in hypotheses
            if h.status in (HypothesisStatus.CONFIRMED, HypothesisStatus.LIKELY)
        ]

    @staticmethod
    def get_rejected_hypotheses(hypotheses: List[Hypothesis]) -> List[Hypothesis]:
        """Get hypotheses that were rejected."""
        return [h for h in hypotheses if h.status == HypothesisStatus.REJECTED]
