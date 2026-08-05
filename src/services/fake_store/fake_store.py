import re
import logging
from typing import Any, Dict

logger = logging.getLogger(__name__)

class FakeStoreDetectionService:
    def detect_fake_store(self, html_body: str) -> Dict[str, Any]:
        """
        Scans DOM text for sales urgency, timers, and missing legal page indicators.
        """
        # 1. Countdown timer widgets detection
        has_timers = bool(re.search(r"(countdown|timer|clock|remaining|ends in|hours left|seconds left)", html_body, re.I))

        # 2. Urgency terms
        urgency_terms = re.findall(r"(only today|limit\s*1\s*per|hurry\s*up|last\s*chance|expires\s*soon|claim\s*yours|only\s*\d+\s*left)", html_body, re.I)
        urgency_count = len(urgency_terms)

        # 3. Discount rates checks
        discounts = re.findall(r"(\d+%\s*off|save\s*\d+%)", html_body, re.I)
        has_massive_discounts = False
        for d in discounts:
            digits = re.findall(r"\d+", d)
            if digits and int(digits[0]) >= 70:
                has_massive_discounts = True
                break

        # 4. generic terms or copy paste indicators
        copy_indicators = bool(re.search(r"(Lorem Ipsum|sample text|insert brand name here|placeholder)", html_body, re.I))

        # 5. Missing policy indicators
        missing_refund = not bool(re.search(r"refund[\s_\-]?policy", html_body, re.I))
        missing_tos = not bool(re.search(r"terms[\s_\-]of[\s_\-]service", html_body, re.I))

        # Calculate fake store probability
        prob = 10
        reasons = []

        if has_timers:
            prob += 20
            reasons.append("Urgency countdown widgets identified.")
        if urgency_count > 2:
            prob += 15
            reasons.append("Multiple sales pressure statements matched.")
        if has_massive_discounts:
            prob += 25
            reasons.append("Suspicious clearance discounts (>= 70%) flagged.")
        if copy_indicators:
            prob += 20
            reasons.append("Generic boilerplates or placeholder text detected.")
        if missing_refund and missing_tos:
            prob += 15
            reasons.append("Crucial consumer protection terms pages missing.")

        prob = min(99, prob)

        return {
            "fake_store_probability": prob,
            "has_countdown_timers": has_timers,
            "urgency_count": urgency_count,
            "has_massive_discounts": has_massive_discounts,
            "copy_indicators": copy_indicators,
            "reasons": reasons
        }
