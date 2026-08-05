import logging
from typing import Any, Dict, List

logger = logging.getLogger(__name__)

class BuyingAdvisorService:
    def formulate_advice(
        self,
        overall_score: int,
        whois_days: int,
        business_score: int,
        shopping_score: int,
        privacy_score: int,
        has_ssl: bool,
        has_owner: bool,
        has_refund: bool,
        payment_methods: Dict[str, bool]
    ) -> Dict[str, Any]:
        """
        Formulates clear recommendation verdicts and compiles positives/negatives evidence.
        Phase 6: Enhanced with granular recommendations (browse, login, download, children, business).
        """
        # ── Original Buying Verdict (backward compatible) ─────────────────
        if overall_score >= 85 and whois_days > 365:
            verdict = "Very Safe"
        elif overall_score >= 70:
            verdict = "Safe"
        elif overall_score >= 50:
            verdict = "Proceed Carefully"
        elif overall_score >= 30:
            verdict = "High Risk"
        else:
            verdict = "Avoid Buying"

        positives: List[str] = []
        negatives: List[str] = []

        if has_ssl:
            positives.append("Valid HTTPS/SSL configuration detected.")
        if whois_days > 730:
            positives.append(f"Established domain history (active for {(whois_days // 365)} years).")
        if has_refund:
            positives.append("Transparent refund and return terms stated on the platform.")
        if payment_methods.get("credit_card") or payment_methods.get("paypal"):
            positives.append("Secure checkout gateways (Visa/Mastercard or PayPal) identified.")

        if not has_owner:
            negatives.append("Registrant registry details are redacted or hidden.")
        if whois_days < 90:
            negatives.append("Very new domain name registration profile.")
        if not has_refund:
            negatives.append("No explicit refund policy links identified.")
        if payment_methods.get("crypto") and not payment_methods.get("credit_card"):
            negatives.append("Only irreversible crypto or wire transfers accepted.")

        # Actionable Advice
        advice = "We recommend regular secure checkout operations."
        if verdict in ["Proceed Carefully", "High Risk"]:
            advice = "Verify registrar history and prioritize credit cards or PayPal checkout over manual wire transfers."
        elif verdict == "Avoid Buying":
            advice = "Avoid entering sensitive card numbers or executing payments on this domain."

        # ── Phase 6 Module 8: Granular AI Recommendations ────────────────
        def _rec(condition: bool, safe: str, unsafe: str) -> str:
            return safe if condition else unsafe

        is_known_brand = overall_score >= 80
        is_secure = has_ssl and overall_score >= 60
        is_trusted = overall_score >= 70 and whois_days > 365
        has_privacy = privacy_score >= 60
        has_business = business_score >= 50

        safe_to_browse = is_secure
        safe_to_download = is_secure and is_trusted
        safe_to_login = is_secure and is_trusted and has_privacy
        safe_to_enter_card = is_secure and has_refund and has_business and overall_score >= 70
        safe_to_create_account = is_secure and has_privacy and overall_score >= 60
        safe_for_children = is_trusted and has_privacy and privacy_score >= 80
        safe_for_business = is_trusted and has_business and overall_score >= 75 and whois_days > 730

        granular_recommendations = {
            "safe_to_browse": safe_to_browse,
            "safe_to_browse_reason": _rec(safe_to_browse,
                "Website has valid HTTPS and overall security is adequate.",
                "Avoid browsing without HTTPS or on high-risk sites."),
            "safe_to_download": safe_to_download,
            "safe_to_download_reason": _rec(safe_to_download,
                "Secure connection and established domain make downloads safe.",
                "Downloads may contain malware — avoid on this site."),
            "safe_to_login": safe_to_login,
            "safe_to_login_reason": _rec(safe_to_login,
                "Secure connection with privacy policy — credentials should be safe.",
                "Login credentials may be at risk on this site."),
            "safe_to_enter_card": safe_to_enter_card,
            "safe_to_enter_card_reason": _rec(safe_to_enter_card,
                "Secure payment processing with refund policy and verified business.",
                "Do not enter credit card details — insufficient security guarantees."),
            "safe_to_create_account": safe_to_create_account,
            "safe_to_create_account_reason": _rec(safe_to_create_account,
                "Secure site with privacy policy — account creation is reasonable.",
                "Creating an account may expose personal data."),
            "safe_for_children": safe_for_children,
            "safe_for_children_reason": _rec(safe_for_children,
                "High privacy standards and strong trust signals — appropriate for children.",
                "Not recommended for children due to privacy or security concerns."),
            "safe_for_business": safe_for_business,
            "safe_for_business_reason": _rec(safe_for_business,
                "Verified business with long domain history — suitable for business transactions.",
                "Not suitable for business use — lacks verification or history."),
        }

        return {
            # Original fields (backward compatible)
            "buying_recommendation": verdict,
            "positive_findings": positives,
            "negative_findings": negatives,
            "buying_advice": advice,
            # Phase 6 Module 8: Granular recommendations
            "granular_recommendations": granular_recommendations,
        }
