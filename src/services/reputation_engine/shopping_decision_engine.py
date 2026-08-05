"""
PhishGuard – Shopping Decision Engine
=======================================
Evaluates whether a website is safe for shopping.

Produces:
  - Safe to Buy
  - Proceed Carefully
  - Avoid Buying

Each decision is backed by specific evidence and reasons.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


class ShoppingDecisionEngine:
    """
    Evaluates shopping safety for e-commerce websites.

    Uses signals from multiple services:
      - Shopping analysis (refund, return, shipping policies)
      - Business verification (company name, address, contact)
      - Payment methods detected
      - SSL/TLS security
      - Domain age
      - Community reviews
      - Fraud signals (fake store, scam patterns)
    """

    def evaluate(
        self,
        overall_trust: int,
        is_ecommerce: bool,
        shopping_score: int,
        business_score: int,
        privacy_score: int,
        has_ssl: bool,
        domain_age_days: int,
        has_refund_policy: bool = False,
        has_return_policy: bool = False,
        has_shipping_policy: bool = False,
        has_contact_page: bool = False,
        has_about_page: bool = False,
        has_tos: bool = False,
        payment_methods: Optional[Dict[str, bool]] = None,
        has_company_info: bool = False,
        has_owner_visible: bool = False,
        community_reports: int = 0,
        fake_store_detected: bool = False,
        scam_patterns_detected: bool = False,
        review_score: float = 0.0,
    ) -> Dict[str, Any]:
        """
        Evaluate shopping safety.

        Args:
            All signals from the trust analysis pipeline.

        Returns:
            Dict with recommendation, reasons, and evidence.
        """
        payments = payment_methods or {}

        reasons_positive: List[str] = []
        reasons_negative: List[str] = []
        warnings: List[str] = []

        # ── Basic safety checks ─────────────────────────────────────────
        if not is_ecommerce:
            return {
                "shopping_recommendation": "Not Applicable",
                "recommendation_label": "N/A",
                "is_shopping_site": False,
                "positive_factors": [],
                "negative_factors": [],
                "warnings": [],
                "reasoning": "This website is not categorized as an e-commerce site. Shopping evaluation does not apply.",
                "safe_to_buy": False,
                "safe_to_enter_card": False,
            }

        # ── SSL / Security ──────────────────────────────────────────────
        if has_ssl:
            reasons_positive.append("Secure HTTPS connection — payment data encrypted in transit")
        else:
            reasons_negative.append("No HTTPS encryption — NEVER enter payment information")
            warnings.append("Payment information would be sent in plain text")

        # ── Refund & Return Policies ────────────────────────────────────
        if has_refund_policy:
            reasons_positive.append("Refund policy clearly stated — consumer protections in place")
        else:
            reasons_negative.append("No refund policy found — difficult to recover money if order fails")

        if has_return_policy:
            reasons_positive.append("Return policy available — can return unwanted purchases")
        else:
            reasons_negative.append("No return policy — may not be able to return items")

        if has_shipping_policy:
            reasons_positive.append("Shipping policy provides delivery transparency")
        else:
            reasons_negative.append("No shipping policy — delivery expectations unclear")

        # ── Business Verification ───────────────────────────────────────
        if has_company_info:
            reasons_positive.append("Verified business information — company can be held accountable")
        else:
            reasons_negative.append("No verifiable business information — difficult to resolve disputes")

        if has_contact_page:
            reasons_positive.append("Customer support contact available for issue resolution")
        else:
            reasons_negative.append("No customer support contact — hard to get help if problems arise")

        if not has_owner_visible:
            reasons_negative.append("WHOIS owner details hidden — reduces accountability")

        # ── Payment Methods ─────────────────────────────────────────────
        has_secure_payment = payments.get("credit_card") or payments.get("paypal") or payments.get("stripe")
        has_crypto = payments.get("crypto", False)
        has_bank_transfer = payments.get("bank_transfer", False)

        if has_secure_payment:
            reasons_positive.append("Secure payment methods (credit card/PayPal) offer buyer protection")
        else:
            reasons_negative.append("No major credit card or PayPal detected — limited buyer protection")

        if has_crypto and not has_secure_payment:
            warnings.append("Only cryptocurrency accepted — payments are irreversible and untraceable")
            reasons_negative.append("Cryptocurrency-only payments are a common scam indicator")

        if has_bank_transfer:
            warnings.append("Bank transfers offer no buyer protection if order fails")

        # ── Domain Age ──────────────────────────────────────────────────
        if domain_age_days > 730:
            reasons_positive.append(f"Website has been operating for {domain_age_days // 365}+ years — established history")
        elif domain_age_days < 90 and domain_age_days > 0:
            reasons_negative.append(f"Website is only {domain_age_days} days old — very new, high risk for shopping")
            warnings.append("New websites that accept payments should be treated with extreme caution")

        # ── Community Reports ───────────────────────────────────────────
        if community_reports > 0:
            reasons_negative.append(f"{community_reports} community complaint(s) — other users reported issues")
            warnings.append("Community reports indicate potential problems with this seller")

        # ── Fraud Signals ───────────────────────────────────────────────
        if fake_store_detected:
            reasons_negative.append("Fake store pattern detected — this site mimics legitimate retailers")
            warnings.append("This appears to be a fraudulent storefront")
        if scam_patterns_detected:
            reasons_negative.append("Scam patterns detected (fake urgency, fake discounts)")
            warnings.append("Scam tactics detected — do not enter payment information")

        # ── Reviews ─────────────────────────────────────────────────────
        if review_score >= 4.0:
            reasons_positive.append(f"Positive customer reviews ({review_score:.1f}/5.0)")
        elif review_score < 2.0 and review_score > 0:
            reasons_negative.append(f"Poor customer reviews ({review_score:.1f}/5.0)")

        # ── Compute Recommendation ──────────────────────────────────────
        positive_count = len(reasons_positive)
        negative_count = len(reasons_negative)

        if fake_store_detected or scam_patterns_detected:
            recommendation = "Avoid Buying"
            label = "AVOID"
        elif not has_ssl:
            recommendation = "Avoid Buying"
            label = "AVOID"
        elif negative_count >= 4:
            recommendation = "Avoid Buying"
            label = "AVOID"
        elif positive_count >= 4 and negative_count <= 1 and overall_trust >= 70:
            recommendation = "Safe to Buy"
            label = "SAFE"
        elif positive_count >= 2 and overall_trust >= 60:
            recommendation = "Proceed Carefully"
            label = "CAUTION"
        else:
            recommendation = "Proceed Carefully"
            label = "CAUTION"

        # ── Generate reasoning ──────────────────────────────────────────
        if recommendation == "Safe to Buy":
            reasoning = (
                f"This online store appears safe for purchasing. "
                f"Strong positive signals ({positive_count}) outweigh concerns ({negative_count}). "
                f"Secure payment processing, established business, and clear policies provide confidence."
            )
        elif recommendation == "Proceed Carefully":
            reasoning = (
                f"This online store shows mixed signals. "
                f"Positive factors: {positive_count}. Concerns: {negative_count}. "
                f"Consider using a credit card with buyer protection and start with a small test order."
            )
        else:
            reasoning = (
                f"This online store is NOT recommended for purchasing. "
                f"Significant concerns ({negative_count}) outweigh positive factors ({positive_count}). "
                f"Risk of financial loss is high."
            )

        return {
            "shopping_recommendation": recommendation,
            "recommendation_label": label,
            "is_shopping_site": True,
            "positive_factors": reasons_positive,
            "negative_factors": reasons_negative,
            "warnings": warnings,
            "reasoning": reasoning,
            "safe_to_buy": recommendation == "Safe to Buy",
            "safe_to_enter_card": recommendation == "Safe to Buy" or (recommendation == "Proceed Carefully" and has_secure_payment),
        }
