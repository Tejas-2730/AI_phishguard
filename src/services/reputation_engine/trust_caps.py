"""
PhishGuard – Trust Cap Service
================================
Enforces mandatory trust score caps based on critical signals.

Some conditions MUST cap the maximum Trust Score regardless of
other positive signals. This prevents phishing sites from scoring
high simply because they have HTTPS or long domain age.

Rules:
  - Caps are applied AFTER weighted scoring, as a final clamp
  - Minimum trust floors are applied for known-trusted categories
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# ── Trust Caps (max trust score when condition is true) ──────────────
TRUST_CAPS: List[Dict[str, Any]] = [
    {"condition": "vt_malicious", "cap": 15, "reason": "VirusTotal reports malicious content"},
    {"condition": "gsb_unsafe", "cap": 10, "reason": "Google Safe Browsing flags as unsafe"},
    {"condition": "brand_impersonation", "cap": 10, "reason": "Brand impersonation detected"},
    {"condition": "no_https", "cap": 45, "reason": "No HTTPS encryption"},
    {"condition": "domain_younger_than_30_days", "cap": 65, "reason": "Domain registered less than 30 days ago"},
    {"condition": "ssl_invalid", "cap": 35, "reason": "SSL certificate is invalid or self-signed"},
    {"condition": "fake_payment_gateway", "cap": 20, "reason": "Suspicious payment gateway detected"},
    {"condition": "confirmed_phishing", "cap": 5, "reason": "Confirmed phishing detection from multiple sources"},
]

# ── Trust Floors (minimum trust score for known-trusted categories) ──
TRUST_FLOORS: List[Dict[str, Any]] = [
    {"condition": "government_domain", "floor": 95, "reason": ".gov / .mil TLD — verified government entity"},
    {"condition": "education_domain", "floor": 92, "reason": ".edu TLD — verified educational institution"},
    {"condition": "known_trusted_domain", "floor": 95, "reason": "Globally recognized trusted brand"},
]


class TrustCapService:
    """
    Evaluates trust caps and trust floors for a website.

    Trust caps:  Hard maximums that prevent phishing sites from scoring high.
    Trust floors: Hard minimums that prevent known-good sites from scoring low.

    Caps are applied AFTER the weighted score is computed.
    Floors are applied AFTER caps.
    """

    def apply_caps(
        self,
        trust_score: int,
        signals: Dict[str, Any],
    ) -> Tuple[int, List[Dict[str, Any]]]:
        """
        Apply trust caps based on signals.

        Args:
            trust_score: The computed trust score (0-100)
            signals: Dict of signal booleans:
                - vt_malicious: bool
                - gsb_unsafe: bool
                - brand_impersonation: bool
                - has_https: bool
                - domain_age_days: int
                - ssl_valid: bool
                - fake_payment: bool
                - confirmed_phishing: bool

        Returns:
            Tuple of (capped_score, list of cap_reasons)
        """
        caps_applied: List[Dict[str, Any]] = []
        capped_score = trust_score

        # Check each cap condition
        for cap in TRUST_CAPS:
            condition = cap["condition"]
            cap_value = cap["cap"]
            reason = cap["reason"]

            should_cap = False

            if condition == "vt_malicious" and signals.get("vt_malicious", False):
                should_cap = True
            elif condition == "gsb_unsafe" and signals.get("gsb_unsafe", False):
                should_cap = True
            elif condition == "brand_impersonation" and signals.get("brand_impersonation", False):
                should_cap = True
            elif condition == "no_https" and not signals.get("has_https", True):
                should_cap = True
            elif condition == "domain_younger_than_30_days":
                age = signals.get("domain_age_days", 999)
                if 0 < age < 30:
                    should_cap = True
            elif condition == "ssl_invalid" and not signals.get("ssl_valid", True):
                should_cap = True
            elif condition == "fake_payment_gateway" and signals.get("fake_payment", False):
                should_cap = True
            elif condition == "confirmed_phishing" and signals.get("confirmed_phishing", False):
                should_cap = True

            if should_cap and capped_score > cap_value:
                caps_applied.append({
                    "condition": condition,
                    "capped_from": capped_score,
                    "capped_to": cap_value,
                    "reason": reason,
                    "penalty": capped_score - cap_value,
                })
                capped_score = cap_value

        return capped_score, caps_applied

    def apply_floors(
        self,
        trust_score: int,
        signals: Dict[str, Any],
    ) -> Tuple[int, List[Dict[str, Any]]]:
        """
        Apply trust floors based on signals.

        Args:
            trust_score: The computed trust score (0-100)
            signals: Dict of signal booleans:
                - is_government_domain: bool
                - is_education_domain: bool
                - is_known_trusted_domain: bool

        Returns:
            Tuple of (floored_score, list of floor_reasons)
        """
        floors_applied: List[Dict[str, Any]] = []
        floored_score = trust_score

        for floor in TRUST_FLOORS:
            condition = floor["condition"]
            floor_value = floor["floor"]

            should_floor = False

            if condition == "government_domain" and signals.get("is_government_domain", False):
                should_floor = True
            elif condition == "education_domain" and signals.get("is_education_domain", False):
                should_floor = True
            elif condition == "known_trusted_domain" and signals.get("is_known_trusted_domain", False):
                should_floor = True

            if should_floor and floored_score < floor_value:
                floors_applied.append({
                    "condition": condition,
                    "floored_from": floored_score,
                    "floored_to": floor_value,
                    "reason": floor["reason"],
                    "bonus": floor_value - floored_score,
                })
                floored_score = floor_value

        return floored_score, floors_applied

    def apply_all(
        self,
        trust_score: int,
        signals: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Apply caps first, then floors.

        Returns dict with:
          - final_score: int
          - caps: list of applied caps
          - floors: list of applied floors
          - total_adjustment: int
        """
        capped_score, caps = self.apply_caps(trust_score, signals)
        final_score, floors = self.apply_floors(capped_score, signals)

        return {
            "final_score": max(0, min(100, final_score)),
            "caps": caps,
            "floors": floors,
            "total_adjustment": final_score - trust_score,
        }
