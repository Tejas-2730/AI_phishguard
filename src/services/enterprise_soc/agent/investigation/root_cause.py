"""
PhishGuard AI – Root Cause Analyzer
=====================================
Phase 12.2: Determines the most likely root cause of an investigated event.

Possible root causes:
  - phishing campaign
  - malware infrastructure
  - credential theft
  - fake website
  - brand impersonation
  - malicious hosting
  - data exfiltration
  - reconnaissance

Uses rule-based classification based on evidence patterns.
No LLM integration yet — comes in a future phase.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.investigation.investigation_models import (
    EvidenceItem,
    RootCause,
    RootCauseType,
)

logger = logging.getLogger(__name__)


class RootCauseAnalyzer:
    """
    Root Cause Analyzer — determines the most likely root cause category.

    Analyzes collected evidence for patterns that indicate specific
    attack types. Rule-based classification with confidence scoring.

    Output: RootCause with cause type, explanation, supporting evidence,
    and confidence.
    """

    def __init__(self) -> None:
        logger.info("RootCauseAnalyzer initialized (rule-based)")

    # ══════════════════════════════════════════════════════════════
    #  MAIN ANALYSIS
    # ══════════════════════════════════════════════════════════════

    def analyze(
        self,
        domain: str = "",
        ioc_value: str = "",
        ioc_type: str = "",
        evidence: Optional[List[EvidenceItem]] = None,
        risk_score: float = 0.0,
        event_type: str = "",
    ) -> RootCause:
        """
        Analyze evidence to determine the most likely root cause.

        Args:
            domain: Investigated domain
            ioc_value: Investigated IOC value
            ioc_type: IOC type
            evidence: Collected evidence items
            risk_score: Risk score from triage
            event_type: Original event type

        Returns:
            RootCause with type, explanation, and confidence
        """
        evidence = evidence or []

        # Calculate scores for each possible root cause
        scores = {
            RootCauseType.PHISHING_CAMPAIGN: self._score_phishing(
                domain, ioc_value, ioc_type, evidence,
            ),
            RootCauseType.MALWARE_INFRASTRUCTURE: self._score_malware(
                domain, ioc_value, ioc_type, evidence,
            ),
            RootCauseType.CREDENTIAL_THEFT: self._score_credential_theft(
                domain, ioc_value, ioc_type, evidence,
            ),
            RootCauseType.FAKE_WEBSITE: self._score_fake_website(
                domain, ioc_value, ioc_type, evidence,
            ),
            RootCauseType.BRAND_IMPERSONATION: self._score_brand_impersonation(
                domain, ioc_value, ioc_type, evidence,
            ),
            RootCauseType.MALICIOUS_HOSTING: self._score_malicious_hosting(
                domain, ioc_value, ioc_type, evidence,
            ),
            RootCauseType.DATA_EXFILTRATION: self._score_data_exfiltration(
                domain, ioc_value, ioc_type, evidence,
            ),
            RootCauseType.RECONNAISSANCE: self._score_reconnaissance(
                domain, ioc_value, ioc_type, evidence,
            ),
        }

        # Find the best match
        best_cause = max(scores, key=scores.get)
        best_score = scores[best_cause]
        total = sum(scores.values())

        # Calculate normalized confidence
        confidence = best_score / max(total, 1.0) if total > 0 else 0.0

        # If best score is 0, return UNKNOWN
        if best_score <= 0:
            best_cause = RootCauseType.UNKNOWN
            confidence = 0.0

        # Build explanation
        explanation = self._build_explanation(
            best_cause, best_score, confidence, domain, evidence,
        )

        # Collect supporting evidence IDs
        supporting_ids = [
            e.evidence_id for e in evidence if e.confidence >= 0.5
        ]

        # Extract key indicators
        indicators = self._extract_indicators(best_cause, evidence)

        return RootCause(
            root_cause=best_cause,
            explanation=explanation,
            supporting_evidence_ids=supporting_ids[:10],
            confidence=confidence,
            indicators=indicators,
        )

    # ══════════════════════════════════════════════════════════════
    #  SCORING FUNCTIONS
    # ══════════════════════════════════════════════════════════════

    def _score_phishing(
        self, domain: str, ioc_value: str, ioc_type: str,
        evidence: List[EvidenceItem],
    ) -> float:
        """Score for phishing campaign root cause."""
        score = 0.0
        keywords = ["phish", "login", "credential", "bank", "paypal",
                     "apple", "microsoft", "google", "office365", "outlook"]

        if domain:
            domain_lower = domain.lower()
            for kw in keywords:
                if kw in domain_lower:
                    score += 10.0

        if ioc_type == "email":
            score += 20.0
        if ioc_type == "url":
            score += 15.0

        for ev in evidence:
            data_str = str(ev.data).lower()
            for kw in keywords:
                if kw in data_str:
                    score += 5.0

        return min(score, 100.0)

    def _score_malware(
        self, domain: str, ioc_value: str, ioc_type: str,
        evidence: List[EvidenceItem],
    ) -> float:
        """Score for malware infrastructure root cause."""
        score = 0.0
        malware_types = {"md5", "sha1", "sha256"}
        malware_keywords = ["malware", "trojan", "ransomware", "backdoor",
                            "downloader", "botnet", "c2", "command"]

        if ioc_type in malware_types:
            score += 30.0

        if domain:
            domain_lower = domain.lower()
            for kw in malware_keywords:
                if kw in domain_lower:
                    score += 10.0

        for ev in evidence:
            data_str = str(ev.data).lower()
            for kw in malware_keywords:
                if kw in data_str:
                    score += 5.0
            if ev.evidence_type == "threat_actors":
                score += 15.0

        return min(score, 100.0)

    def _score_credential_theft(
        self, domain: str, ioc_value: str, ioc_type: str,
        evidence: List[EvidenceItem],
    ) -> float:
        """Score for credential theft root cause."""
        score = 0.0
        keywords = ["login", "password", "credential", "account", "signin",
                     "verify", "secure", "update", "confirm", "ssn"]

        if domain:
            domain_lower = domain.lower()
            for kw in keywords:
                if kw in domain_lower:
                    score += 12.0

        if ioc_type == "email":
            score += 10.0

        for ev in evidence:
            data_str = str(ev.data).lower()
            for kw in keywords:
                if kw in data_str:
                    score += 6.0
            if ev.evidence_type == "threat_actors":
                score += 5.0

        return min(score, 100.0)

    def _score_fake_website(
        self, domain: str, ioc_value: str, ioc_type: str,
        evidence: List[EvidenceItem],
    ) -> float:
        """Score for fake website root cause."""
        score = 0.0
        keywords = ["fake", "spoof", "clone", "lookalike", "typosquat",
                     "mirror", "imitation", "copy"]

        if domain:
            domain_lower = domain.lower()
            for kw in keywords:
                if kw in domain_lower:
                    score += 15.0

        if ioc_type == "domain":
            # Check for typosquatting patterns
            score += 10.0
            if domain:
                import re
                if re.search(r'(\d)\1{2,}|[-_]{2,}', domain):
                    score += 10.0
                if len([c for c in domain if c.isdigit()]) >= 3:
                    score += 5.0

        for ev in evidence:
            data_str = str(ev.data).lower()
            for kw in keywords:
                if kw in data_str:
                    score += 8.0

        return min(score, 100.0)

    def _score_brand_impersonation(
        self, domain: str, ioc_value: str, ioc_type: str,
        evidence: List[EvidenceItem],
    ) -> float:
        """Score for brand impersonation root cause."""
        score = 0.0
        brands = ["google", "facebook", "apple", "microsoft", "amazon",
                   "netflix", "paypal", "twitter", "instagram", "linkedin",
                   "whatsapp", "dropbox", "adobe", "wordpress"]

        if domain:
            domain_lower = domain.lower()
            for brand in brands:
                if brand in domain_lower and domain_lower != brand:
                    score += 20.0

        if ioc_type == "certificate":
            for ev in evidence:
                data_str = str(ev.data).lower()
                for brand in brands:
                    if brand in data_str:
                        score += 15.0

        for ev in evidence:
            if ev.evidence_type == "ioc_graph":
                score += 10.0

        return min(score, 100.0)

    def _score_malicious_hosting(
        self, domain: str, ioc_value: str, ioc_type: str,
        evidence: List[EvidenceItem],
    ) -> float:
        """Score for malicious hosting root cause."""
        score = 0.0
        hosting_kw = ["hosting", "vps", "dedicated", "bulletproof",
                       "offshore", "datacenter", "colocation"]

        if domain:
            for kw in hosting_kw:
                if kw in domain.lower():
                    score += 10.0

        for ev in evidence:
            if ev.evidence_type in ("related_infrastructure", "infrastructure_graph"):
                ioc_type_val = ev.data.get("ioc_type", "")
                if ioc_type_val in ("hosting_provider", "asn", "registrar"):
                    score += 15.0
                    if ev.data.get("severity") in ("high", "critical"):
                        score += 10.0

        return min(score, 100.0)

    def _score_data_exfiltration(
        self, domain: str, ioc_value: str, ioc_type: str,
        evidence: List[EvidenceItem],
    ) -> float:
        """Score for data exfiltration root cause."""
        score = 0.0
        keywords = ["exfil", "leak", "dump", "breach", "stolen", "export",
                     "upload", "transfer", "phish"]

        if domain:
            for kw in keywords:
                if kw in domain.lower():
                    score += 10.0

        for ev in evidence:
            data_str = str(ev.data).lower()
            for kw in keywords:
                if kw in data_str:
                    score += 5.0
            if ev.evidence_type == "alert_metadata":
                score += 5.0

        return min(score, 100.0)

    def _score_reconnaissance(
        self, domain: str, ioc_value: str, ioc_type: str,
        evidence: List[EvidenceItem],
    ) -> float:
        """Score for reconnaissance root cause."""
        score = 0.0
        keywords = ["scan", "probe", "enumeration", "recon", "discovery",
                     "fingerprint", "whois", "dns", "subdomain"]

        if domain:
            for kw in keywords:
                if kw in domain.lower():
                    score += 8.0

        for ev in evidence:
            data_str = str(ev.data).lower()
            for kw in keywords:
                if kw in data_str:
                    score += 4.0

        # Reconnaissance scores are generally lower unless explicitly found
        return min(score, 60.0)

    # ══════════════════════════════════════════════════════════════
    #  HELPERS
    # ══════════════════════════════════════════════════════════════

    def _build_explanation(
        self,
        cause: RootCauseType,
        score: float,
        confidence: float,
        domain: str,
        evidence: List[EvidenceItem],
    ) -> str:
        """Build a human-readable explanation for the root cause."""
        cause_labels = {
            RootCauseType.PHISHING_CAMPAIGN: "phishing campaign",
            RootCauseType.MALWARE_INFRASTRUCTURE: "malware infrastructure",
            RootCauseType.CREDENTIAL_THEFT: "credential theft operation",
            RootCauseType.FAKE_WEBSITE: "fake or fraudulent website",
            RootCauseType.BRAND_IMPERSONATION: "brand impersonation attack",
            RootCauseType.MALICIOUS_HOSTING: "malicious hosting provider",
            RootCauseType.DATA_EXFILTRATION: "data exfiltration attempt",
            RootCauseType.RECONNAISSANCE: "reconnaissance activity",
            RootCauseType.UNKNOWN: "unknown root cause",
        }

        label = cause_labels.get(cause, "unknown")
        domain_str = f" for {domain}" if domain else ""
        evidence_count = len(evidence)

        parts = [
            f"Root cause identified as {label}{domain_str}.",
            f"Classification confidence: {confidence:.1%} (score: {score:.1f}/100).",
            f"Analysis based on {evidence_count} pieces of collected evidence.",
        ]

        if confidence >= 0.7:
            parts.append("High confidence classification — investigation findings are consistent.")
        elif confidence >= 0.4:
            parts.append("Moderate confidence — additional data may strengthen the classification.")

        return " ".join(parts)

    def _extract_indicators(
        self,
        cause: RootCauseType,
        evidence: List[EvidenceItem],
    ) -> List[str]:
        """Extract key indicators that support the root cause."""
        indicators: List[str] = []

        for ev in evidence:
            if ev.evidence_type == "ioc_match":
                value = ev.data.get("value", "")
                ioc_type = ev.data.get("ioc_type", "")
                severity = ev.data.get("severity", "")
                if severity in ("high", "critical"):
                    indicators.append(f"Malicious {ioc_type}: {value}")
            elif ev.evidence_type == "related_alert":
                title = ev.data.get("title", "")
                indicators.append(f"Alert: {title}")
            elif ev.evidence_type == "threat_actors":
                indicators.append("Known threat actor involvement")

        # Ensure we always have at least one indicator
        if not indicators:
            indicators.append(f"Event pattern consistent with {cause.value}")

        return indicators[:5]
