import re
import logging
from typing import Any, Dict

logger = logging.getLogger(__name__)

class ShoppingAnalysisService:
    def analyze_shopping(self, html_body: str) -> Dict[str, Any]:
        """
        Scans DOM text for return terms, payment processor codes,
        and generates buying protection recommendations.
        """
        # 1. Compliance Page checks
        return_policy = bool(re.search(r"return[\s_\-]?policy", html_body, re.I))
        refund_policy = bool(re.search(r"refund[\s_\-]?policy", html_body, re.I))
        exchange_policy = bool(re.search(r"exchange[\s_\-]?policy", html_body, re.I))
        shipping_policy = bool(re.search(r"(shipping[\s_\-]?policy|delivery[\s_\-]?info)", html_body, re.I))
        order_tracking = bool(re.search(r"(track[\s_\-]order|order[\s_\-]tracking|tracking[\s_\-]?info)", html_body, re.I))
        customer_support = bool(re.search(r"(customer[\s_\-]support|support@|help[\s_\-]center)", html_body, re.I))

        # 2. Delivery time matching
        delivery_time = "Unavailable"
        delivery_match = re.search(r'\b(delivers|ships|delivered|shipping|delivery)\s*in\s*(\d+-?\d*\s*(days|weeks|business\s+days))\b', html_body, re.I)
        if delivery_match:
            delivery_time = f"Estimated: {delivery_match.group(2)}"

        # 3. Payment methods detection
        payments = {
            "credit_card": bool(re.search(r"(credit[\s_\-]?card|visa|mastercard|amex|discover|jcb)", html_body, re.I)),
            "paypal": bool(re.search(r"paypal", html_body, re.I)),
            "stripe": bool(re.search(r"stripe", html_body, re.I)),
            "razorpay": bool(re.search(r"razorpay", html_body, re.I)),
            "upi": bool(re.search(r"upi", html_body, re.I)),
            "apple_pay": bool(re.search(r"apple[\s_\-]?pay", html_body, re.I)),
            "google_pay": bool(re.search(r"google[\s_\-]?pay", html_body, re.I)),
            "bank_transfer": bool(re.search(r"(bank[\s_\-]?transfer|wire[\s_\-]?transfer|direct[\s_\-]debit)", html_body, re.I)),
            "crypto": bool(re.search(r"(bitcoin|ethereum|crypto|wallet|tether|usdt)", html_body, re.I)),
            "cod": bool(re.search(r"(cash\s+on\s+delivery|cod\b)", html_body, re.I))
        }

        # Categorize safety levels
        # Safe: Credit cards, PayPal, Stripe, Apple Pay, Google Pay
        # Moderate: Razorpay, UPI, Cash On Delivery (COD)
        # High Risk: Crypto, Bank Transfer (irreversible settlement)
        risk_profile = {
            "safe": payments["credit_card"] or payments["paypal"] or payments["stripe"] or payments["apple_pay"] or payments["google_pay"],
            "moderate": payments["razorpay"] or payments["upi"] or payments["cod"],
            "high_risk": payments["crypto"] or payments["bank_transfer"]
        }

        # Calculate Shopping Score
        score = 40 # base default
        if return_policy: score += 10
        if refund_policy: score += 10
        if exchange_policy: score += 10
        if shipping_policy: score += 10
        if order_tracking: score += 10
        if customer_support: score += 10

        # Adjust score based on checkout gateways
        if risk_profile["safe"]: score += 10
        if risk_profile["high_risk"] and not risk_profile["safe"]:
            score -= 20 # penalize dangerous payment methods if no safe processors present

        score = max(0, min(100, score))

        # Generate Buying Verdict
        if score >= 85 and not risk_profile["high_risk"]:
            recommendation = "Safe to Buy"
        elif score >= 50:
            recommendation = "Proceed Carefully"
        else:
            recommendation = "Avoid Buying"

        return {
            "return_policy_exists": return_policy,
            "refund_policy_exists": refund_policy,
            "exchange_policy_exists": exchange_policy,
            "shipping_policy_exists": shipping_policy,
            "order_tracking_exists": order_tracking,
            "customer_support_exists": customer_support,
            "delivery_time": delivery_time,
            "payment_methods": payments,
            "payment_safety": {
                "safe_detected": risk_profile["safe"],
                "moderate_detected": risk_profile["moderate"],
                "high_risk_detected": risk_profile["high_risk"]
            },
            "shopping_score": score,
            "buying_recommendation": recommendation
        }
