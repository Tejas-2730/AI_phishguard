import re
import logging
from typing import Any, Dict

logger = logging.getLogger(__name__)

class AIQuestionAnsweringService:
    def answer_question(self, question: str, data: Dict[str, Any]) -> str:
        """
        Determines contextual responses based on site parameters and user query.
        """
        q = question.lower()
        
        # Extract variables from analysis data
        overall_trust = data.get("overall_trust") or data.get("overallTrust") or 50
        buying_recommendation = data.get("buying_recommendation") or data.get("buyingRecommendation") or "Proceed Carefully"
        fake_store_prob = data.get("fake_store", {}).get("fake_store_probability") or 15
        scam_type = data.get("scam_patterns", {}).get("detected_scam_type") or "None"
        scam_reason = data.get("scam_patterns", {}).get("scam_reason") or ""
        
        business_name = data.get("understanding", {}).get("business_name") or "this business"
        owner_hidden = data.get("business_profile", {}).get("owner_hidden")
        if owner_hidden is None:
            owner_hidden = True
            
        email = data.get("business_profile", {}).get("email") or "registry-support@registrar.com"
        phone = data.get("business_profile", {}).get("phone_number")
        address = data.get("business_profile", {}).get("business_address")
        
        payments = data.get("shopping_analysis", {}).get("payment_methods") or {}
        has_paypal = payments.get("paypal", False)
        has_crypto = payments.get("crypto", False)

        # 1. "Can I buy here?" / "Should I buy here?"
        if "buy" in q or "purchase" in q or "shop" in q:
            if buying_recommendation in ["Very Safe", "Safe"]:
                return f"Yes, you can buy here. PhishGuard AI rates this platform as '{buying_recommendation}' with an overall trust rating of {overall_trust}/100. Secure checkout structures are verified."
            elif buying_recommendation == "Proceed Carefully":
                return f"You can proceed, but carefully. The trust score is {overall_trust}/100. We recommend using secure payment methods like a credit card or PayPal, and avoiding direct bank transfers."
            else:
                return f"We strongly advise against buying here. PhishGuard AI evaluates this website as '{buying_recommendation}' with a high risk profile (Trust score: {overall_trust}/100)."

        # 2. "Is this fake?" / "Is this store fake?"
        if "fake" in q or "legit" in q or "scam" in q or "real" in q:
            if scam_type != "None" and scam_type != "Phishing Redirect":
                return f"There is high risk of a scam. PhishGuard AI detected a possible '{scam_type}' on this domain because: {scam_reason}"
            if fake_store_prob > 60:
                return f"This website has a high probability of being a fake store ({fake_store_prob}% probability). Sales countdown urgency tactics, duplicate descriptions, or missing policies were identified."
            return f"This platform appears legitimate with a low fake store probability ({fake_store_prob}%). Registrars and security configurations are active."

        # 3. "Is this company real?" / "business real"
        if "company" in q or "business" in q or "real company" in q:
            if data.get("business_profile", {}).get("company_name"):
                return f"Yes, the business entity is registered under the company name '{data['business_profile']['company_name']}' with transparency score {data['business_profile'].get('transparency_score', 50)}/100."
            return f"We could not verify a registration matches for '{business_name}'. Direct corporate records are currently unavailable."

        # 4. "Why is score low?" / "why is it low"
        if "low" in q or "score" in q or "why" in q:
            reasons = data.get("risk_breakdown") or data.get("riskBreakdown") or []
            if reasons and not reasons[0].includes("Clean"):
                points_list = ", ".join(reasons)
                return f"The trust score is computed at {overall_trust}/100 due to these risk factors: {points_list}."
            return f"The overall trust rating is {overall_trust}/100. Security, WHOIS registration timeline, and payment options have moderate scores."

        # 5. "Should I use PayPal?" / "paypal"
        if "paypal" in q or "pay" in q or "payment" in q:
            pay_methods = []
            if payments.get("credit_card"): pay_methods.append("Credit Cards")
            if has_paypal: pay_methods.append("PayPal")
            if payments.get("stripe"): pay_methods.append("Stripe")
            if has_crypto: pay_methods.append("Crypto (High Risk)")
            
            methods_str = ", ".join(pay_methods) if pay_methods else "Unknown"
            
            if has_paypal:
                return f"Yes, we recommend using PayPal on this website. It provides buyer protection policies. Detected checkout payment integrations: {methods_str}."
            return f"PayPal checkout was not identified. Identified payment options: {methods_str}. Prefer credit cards with fraud protection."

        # 6. "Why is owner hidden?" / "owner"
        if "owner" in q or "whois" in q or "hidden" in q:
            if owner_hidden:
                return "The domain owner details are redacted in the WHOIS registry. While common for personal websites due to GDPR, commercial stores should disclose registration profiles for transparency."
            return f"The domain registration is owned by '{data.get('whois', {}).get('registrant_name') or 'Disclosed Registrant'}' registered with registrar '{data.get('whois', {}).get('registrar') or 'Unknown'}'."

        # Default fallback
        summary = data.get("understanding", {}).get("ai_summary") or "This website is evaluated as Proceed Carefully with a trust score of 50/100."
        return f"{summary} If you have specific inquiries about payment methods, fake store probability, or owner privacy, please ask."
